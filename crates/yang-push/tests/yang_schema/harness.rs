// Copyright (C) 2026-present The NetCalyx Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The only place that knows how the YANG schema actor is assembled and
//! how lookups are sent to it and answered. Tests see a [`YangSchema`] that
//! takes lookups and talks NETCONF to devices, and the data that crosses that
//! boundary (re-exported here); whatever sits behind it can be restructured
//! by updating this file alone.

use crate::common::*;
use crate::fake_device::{SshFakeDevice, test_key};
use netcalyx_udp_notif_service::SessionInfo;
use netcalyx_yang_push::ContentId;
use netcalyx_yang_push::yang_schema::actor::{
    YangSchemaActorError, YangSchemaActorHandle, YangSchemaActorHandleError,
    YangSchemaLookupCommand,
};
use netcalyx_yang_push::yang_schema::fetcher::{NetconfYangLibraryFetcher, RetryConfig};
use netcalyx_yang_push::yang_schema::store::YangLibraryReference;
use netcalyx_yang_push::yang_schema::yang_module_cache::YangModuleCache;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

// Data crossing the lookup boundary: the subscription a lookup is keyed by,
// its parts, and the answer.
pub use netcalyx_yang_push::model::yang_push::identities::{Encoding, Transport};
pub use netcalyx_yang_push::model::yang_push::subscription::{
    UpdateTrigger, YangPushModuleVersion,
};
pub use netcalyx_yang_push::model::yang_push::types::CentiSeconds;
pub use netcalyx_yang_push::yang_schema::actor::YangSchemaResponse;
pub use netcalyx_yang_push::yang_schema::store::SubscriptionInfo;

pub type ContentIdResponse = (ContentId, Option<Arc<YangLibraryReference>>);

/// How the YANG schema actor reaches devices.
#[derive(Debug, Clone)]
pub struct YangSchemaActorConfig {
    /// NETCONF port of every device.
    port: u16,
    /// Seed of the SSH client key; devices accept [`KEY_SEED`].
    key_seed: u8,
    /// Bound on connecting to a device.
    connect_timeout: Duration,
    /// Extra attempts after a failed fetch.
    max_retries: u32,
    /// Bound the YANG schema actor puts on a device fetch.
    fetch_timeout: Duration,
    /// A device session with no traffic for this long is dropped.
    inactivity_timeout: Duration,
    /// Shared by every fetch, as in the collector.
    module_cache: YangModuleCache,
}

impl YangSchemaActorConfig {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            key_seed: KEY_SEED,
            connect_timeout: FETCH_TIMEOUT,
            max_retries: 0,
            fetch_timeout: FETCH_TIMEOUT,
            // As configured by the collector.
            inactivity_timeout: Duration::from_secs(60),
            module_cache: YangModuleCache::new(),
        }
    }
    pub fn key_seed(mut self, seed: u8) -> Self {
        self.key_seed = seed;
        self
    }
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
    pub fn max_retries(mut self, retries: u32) -> Self {
        self.max_retries = retries;
        self
    }
    pub fn fetch_timeout(mut self, timeout: Duration) -> Self {
        self.fetch_timeout = timeout;
        self
    }
    pub fn inactivity_timeout(mut self, timeout: Duration) -> Self {
        self.inactivity_timeout = timeout;
        self
    }
}

/// The YANG schema actor under test.
pub struct YangSchemaActor {
    join: JoinHandle<Result<String, YangSchemaActorError>>,
    handle: YangSchemaActorHandle,
    tx: async_channel::Sender<YangSchemaLookupCommand>,
}

impl YangSchemaActor {
    pub fn try_start(
        config: &YangSchemaActorConfig,
        store_dir: &Path,
    ) -> Result<Self, YangSchemaActorHandleError> {
        let fetcher = NetconfYangLibraryFetcher::new(
            USER.to_string(),
            Arc::new(test_key(config.key_seed)),
            russh::client::Config {
                inactivity_timeout: Some(config.inactivity_timeout),
                ..Default::default()
            },
            config.port,
            config.connect_timeout,
            // Backoff is capped at `max_backoff`, keep it short for tests.
            RetryConfig::new(config.max_retries, Duration::from_millis(20)),
            config.module_cache.clone(),
        );
        let (join, handle) = YangSchemaActorHandle::new(
            100,
            either::Right(store_dir.to_path_buf()),
            fetcher,
            config.fetch_timeout,
            config.module_cache.clone(),
            either::Left(opentelemetry::global::meter("yang-schema-it")),
        )?;
        let tx = handle.request_tx();
        Ok(Self { join, handle, tx })
    }

    pub fn start(config: &YangSchemaActorConfig, store_dir: &Path) -> Self {
        Self::try_start(config, store_dir).expect("start YANG schema actor")
    }

    /// YANG schema actor with the default [`YangSchemaActorConfig`] for
    /// `server`'s port.
    pub fn for_server(server: &SshFakeDevice, store_dir: &Path) -> Self {
        Self::start(
            &YangSchemaActorConfig::new(server.local_addr().port()),
            store_dir,
        )
    }

    async fn send(&self, cmd: YangSchemaLookupCommand) {
        within(self.tx.send(cmd))
            .await
            .expect("YANG schema actor alive");
    }

    pub async fn by_info_pending(&self, info: &SubscriptionInfo, session: SessionInfo) -> Pending {
        let (tx, rx) = async_channel::bounded(1);
        self.send_by_info(info, session, tx).await;
        Pending(rx)
    }

    /// Lookup by info answered on `replies`, which other lookups may share.
    pub async fn by_info_shared(
        &self,
        info: &SubscriptionInfo,
        session: SessionInfo,
        replies: &SharedReplies,
    ) {
        let tx = replies.tx.clone().expect("replies still open");
        self.send_by_info(info, session, tx).await;
    }

    async fn send_by_info(
        &self,
        info: &SubscriptionInfo,
        session: SessionInfo,
        tx: async_channel::Sender<YangSchemaResponse>,
    ) {
        self.send(YangSchemaLookupCommand::LookupBySubscriptionInfo {
            subscription_info: info.clone(),
            session,
            tx,
        })
        .await;
    }

    pub async fn by_info(&self, info: &SubscriptionInfo) -> YangSchemaResponse {
        self.by_info_pending(info, session(info.peer_ip()))
            .await
            .answer()
            .await
    }

    pub async fn by_id_pending(&self, id: u32, session: SessionInfo) -> Pending {
        let (tx, rx) = async_channel::bounded(1);
        self.send(YangSchemaLookupCommand::LookupBySubscriptionId {
            subscription_id: id,
            session,
            tx,
        })
        .await;
        Pending(rx)
    }

    pub async fn by_id(&self, peer: IpAddr, id: u32) -> YangSchemaResponse {
        self.by_id_pending(id, session(peer)).await.answer().await
    }

    pub async fn by_info_oneshot(&self, info: &SubscriptionInfo) -> PendingOnce {
        let (tx, rx) = oneshot::channel();
        self.send(YangSchemaLookupCommand::LookupBySubscriptionInfoOneShot {
            subscription_info: info.clone(),
            session: session(info.peer_ip()),
            tx,
        })
        .await;
        PendingOnce(rx)
    }

    pub async fn by_id_oneshot(&self, peer: IpAddr, id: u32) -> PendingOnce {
        let (tx, rx) = oneshot::channel();
        self.send(YangSchemaLookupCommand::LookupBySubscriptionIdOneShot {
            subscription_id: id,
            session: session(peer),
            tx,
        })
        .await;
        PendingOnce(rx)
    }

    pub async fn by_content_id(&self, content_id: &str) -> ContentIdResponse {
        let (tx, rx) = async_channel::bounded(1);
        self.send(YangSchemaLookupCommand::LookupByContentId {
            content_id: content_id.to_string(),
            tx,
        })
        .await;
        recv_once(&rx).await
    }

    pub async fn by_content_id_oneshot(&self, content_id: &str) -> ContentIdResponse {
        let (tx, rx) = oneshot::channel();
        self.send(YangSchemaLookupCommand::LookupByContentIdOneShot {
            content_id: content_id.to_string(),
            tx,
        })
        .await;
        within(rx).await.expect("response")
    }

    /// Shut the YANG schema actor down and wait until it has stopped.
    pub async fn shutdown(self) {
        self.handle.shutdown().await.expect("shutdown command");
        Self::join_task(self.join).await;
    }

    /// Drop every handle to the YANG schema actor (no shutdown command) and
    /// wait until it has stopped.
    pub async fn drop_handles(self) {
        let Self { join, handle, tx } = self;
        drop((handle, tx));
        Self::join_task(join).await;
    }

    async fn join_task(join: JoinHandle<Result<String, YangSchemaActorError>>) {
        let result = within(join)
            .await
            .expect("YANG schema actor task not panicked");
        assert_eq!(result.unwrap(), "YANG schema actor shutdown successful");
    }
}

/// Receive the single response to a lookup: the YANG schema actor must answer
/// exactly once and then let go of the lookup, closing its reply channel.
async fn recv_once<T: std::fmt::Debug>(rx: &async_channel::Receiver<T>) -> T {
    let response = within(rx.recv()).await.expect("response");
    let next = within(rx.recv()).await;
    assert!(
        next.is_err(),
        "expected exactly one response, got {response:?} then {next:?}"
    );
    response
}

/// A lookup in flight.
pub struct Pending(async_channel::Receiver<YangSchemaResponse>);

impl Pending {
    /// The answer, which must be the only one.
    pub async fn answer(&self) -> YangSchemaResponse {
        recv_once(&self.0).await
    }

    /// Assert the lookup is still in flight after `wait`: neither answered
    /// nor dropped by the YANG schema actor.
    pub async fn assert_unanswered_for(&self, wait: Duration) {
        match tokio::time::timeout(wait, self.0.recv()).await {
            Err(_elapsed) => {}
            Ok(Ok(response)) => panic!("expected no answer within {wait:?}, got {response:?}"),
            Ok(Err(_closed)) => {
                panic!("expected the lookup in flight, but it was dropped without an answer")
            }
        }
    }

    /// Assert the YANG schema actor dropped the lookup without answering it.
    pub async fn assert_dropped(&self) {
        let next = within(self.0.recv()).await;
        assert!(next.is_err(), "expected no answer, got {next:?}");
    }
}

/// A one-shot lookup in flight.
pub struct PendingOnce(oneshot::Receiver<YangSchemaResponse>);

impl PendingOnce {
    pub async fn answer(self) -> YangSchemaResponse {
        within(self.0).await.expect("answer")
    }

    /// Assert the YANG schema actor dropped the lookup without answering it.
    pub async fn assert_dropped(self) {
        let result = within(self.0).await;
        assert!(result.is_err(), "expected no answer, got {result:?}");
    }
}

/// Answers of several lookups, delivered in one place with room for
/// `capacity` of them at a time.
pub struct SharedReplies {
    tx: Option<async_channel::Sender<YangSchemaResponse>>,
    rx: async_channel::Receiver<YangSchemaResponse>,
}

impl SharedReplies {
    pub fn new(capacity: usize) -> Self {
        let (tx, rx) = async_channel::bounded(capacity);
        Self { tx: Some(tx), rx }
    }

    /// The next answer, in arrival order.
    pub async fn next(&self) -> YangSchemaResponse {
        within(self.rx.recv()).await.expect("answer")
    }

    /// Assert nothing else arrives: every lookup sent here was answered once
    /// and the YANG schema actor let go of all of them.
    pub async fn assert_done(mut self) {
        drop(self.tx.take());
        let next = within(self.rx.recv()).await;
        assert!(
            next.is_err(),
            "extra answer, or a lookup still held: {next:?}"
        );
    }
}

/// Assert `response` is a hit and return its stored content-id.
pub fn hit(response: &YangSchemaResponse) -> String {
    let lib = response
        .yang_lib_ref()
        .unwrap_or_else(|| panic!("expected a store hit, got {response:?}"));
    let content_id = response.stored_content_id().expect("stored content id");
    assert_eq!(lib.content_id(), content_id);
    content_id.clone()
}

pub fn assert_miss(response: &YangSchemaResponse) {
    assert!(response.yang_lib_ref().is_none(), "{response:?}");
    assert!(response.stored_content_id().is_none(), "{response:?}");
}

/// Names of the schemas in the library of a hit.
pub fn schema_names(response: &YangSchemaResponse) -> std::collections::BTreeSet<String> {
    response
        .yang_lib_ref()
        .expect("hit")
        .load_schemas()
        .unwrap()
        .into_keys()
        .map(String::from)
        .collect()
}

// The store directory's layout, for tests that damage a stored entry. Kept
// here so tests do not depend on it.

/// Overwrite the stored YANG library of entry `content_id` with garbage.
pub fn corrupt_stored_library(store_dir: &Path, content_id: &str) {
    let path = store_dir.join(content_id).join("yang-lib.xml");
    assert!(path.is_file(), "no stored library at {}", path.display());
    std::fs::write(path, b"garbage").unwrap();
}

/// Delete the stored schema of `module` from entry `content_id`.
pub fn remove_stored_schema(store_dir: &Path, content_id: &str, module: &str) {
    let modules = store_dir.join(content_id).join("modules");
    let mut removed = 0;
    for entry in std::fs::read_dir(&modules).unwrap() {
        let path = entry.unwrap().path();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if stem == module || stem.starts_with(&format!("{module}@")) {
            std::fs::remove_file(&path).unwrap();
            removed += 1;
        }
    }
    assert_eq!(
        removed,
        1,
        "no stored schema for {module} in {}",
        modules.display()
    );
}
