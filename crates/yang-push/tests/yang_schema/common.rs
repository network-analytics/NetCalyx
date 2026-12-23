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

//! Shared fixtures: SSH fake devices and the canonical `ietf-interfaces`
//! subscription in both of its encodings (device-side XML and the
//! [`SubscriptionInfo`] a lookup is keyed by).

use crate::fake_device::{
    FakeDevice, Fault, FaultRule, Gate, RpcMatcher, SshFakeDevice, SshServerConfig,
    SubscriptionXml, ietf_interfaces_device, test_key,
};
use crate::harness::{
    CentiSeconds, Encoding, SubscriptionInfo, Transport, UpdateTrigger, YangPushModuleVersion,
};
use netcalyx_udp_notif_service::SessionInfo;
use netcalyx_yang_push::model::notification::Target;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

pub const USER: &str = "netcalyx";
pub const KEY_SEED: u8 = 7;
pub const IF_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-interfaces";
/// `<content-id>` of the `assets/yang/ietf-interfaces` YANG library.
pub const ROUTER_CONTENT_ID: &str = "yp-envelope-ietf-interface";
pub const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Upper bound for a single step; generous so slow CI never flakes.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(20);
/// Default connect and fetch timeout of the YANG schema actor.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// A timeout a test expects to expire (or a wait it expects to outlast):
/// long enough for a healthy fetch from a local device, short enough to keep
/// the test fast.
pub const SHORT_TIMEOUT: Duration = Duration::from_secs(1);

pub async fn within<F: Future>(fut: F) -> F::Output {
    tokio::time::timeout(STEP_TIMEOUT, fut)
        .await
        .expect("step timed out")
}

/// Assert `fut` is still pending after `wait`.
pub async fn assert_pending<F: Future>(fut: F, wait: Duration) {
    assert!(
        tokio::time::timeout(wait, fut).await.is_err(),
        "expected the operation to still be pending after {wait:?}"
    );
}

pub fn server_config() -> SshServerConfig {
    SshServerConfig::with_key(USER, &test_key(KEY_SEED))
}

pub async fn spawn(device: FakeDevice) -> SshFakeDevice {
    SshFakeDevice::spawn(device, "127.0.0.1:0".parse().unwrap(), server_config())
        .await
        .expect("bind SSH fake device")
}

/// Hold every read of the YANG library until the returned gate is released,
/// so concurrent requests deterministically overlap in-flight fetches.
pub fn hold_library(device: FakeDevice) -> (FakeDevice, Gate) {
    let gate = Gate::new();
    let device = device.with_fault(FaultRule::always(
        RpcMatcher::GetYangLibrary,
        Fault::Hold(gate.clone()),
    ));
    (device, gate)
}

/// Release `gate` once `n` held YANG library reads reached `server`.
pub async fn release_after(server: &SshFakeDevice, gate: &Gate, n: usize) {
    server
        .device()
        .wait_for_rpcs(STEP_TIMEOUT, &RpcMatcher::GetYangLibrary, n)
        .await;
    gate.release();
}

/// Session of a UDP-Notif packet received from `peer_ip`.
pub fn session(peer_ip: IpAddr) -> SessionInfo {
    SessionInfo::new(
        SocketAddr::from(([127, 0, 0, 1], 10000)),
        None,
        SocketAddr::new(peer_ip, 40000),
    )
}

/// `module-version` of the canonical `ietf-interfaces` subscription.
pub const INTERFACES_MODULES: &[(&str, Option<&str>)] = &[("ietf-interfaces", Some("2018-02-20"))];

/// Device-side XML of the canonical `ietf-interfaces` subscription.
pub fn interfaces_subscription_xml_with(
    id: u32,
    modules: &[(&str, Option<&str>)],
) -> SubscriptionXml {
    let mut xml =
        SubscriptionXml::datastore_xpath(id, "operational", &[("if", IF_NS)], "/if:interfaces")
            .periodic(6000)
            .json_encoding()
            .udp_notif()
            .purpose("test subscription");
    for (name, revision) in modules {
        xml = xml.module_version(name, *revision);
    }
    xml.yang_library_content_id(ROUTER_CONTENT_ID)
}

/// The [`SubscriptionInfo`] of [`interfaces_subscription_xml_with`], as a
/// `subscription-started` notification describes it. A lookup by
/// subscription id must build the same one, since it is the lookup key.
pub fn interfaces_subscription_info(peer_ip: IpAddr, id: u32) -> SubscriptionInfo {
    interfaces_subscription_info_with(peer_ip, id, INTERFACES_MODULES)
}

pub fn interfaces_subscription_info_with(
    peer_ip: IpAddr,
    id: u32,
    modules: &[(&str, Option<&str>)],
) -> SubscriptionInfo {
    SubscriptionInfo::new(
        peer_ip,
        id,
        Target::new_datastore(
            "ietf-datastores:operational".to_string(),
            either::Right("/ietf-interfaces:interfaces".to_string()),
        ),
        None,
        Some(Transport::UDPNotif),
        Some(Encoding::Json),
        Some("test subscription".into()),
        Some(UpdateTrigger::Periodic {
            period: Some(CentiSeconds::new(6000)),
            anchor_time: None,
        }),
        modules
            .iter()
            .map(|(name, revision)| {
                YangPushModuleVersion::new((*name).into(), revision.map(Into::into), None)
            })
            .collect(),
        ROUTER_CONTENT_ID.to_string(),
    )
}

/// The canonical subscription, but targeting a module the device does not
/// have, so every fetch of it fails before any `<get-schema>`.
pub fn missing_module_subscription_info(peer_ip: IpAddr, id: u32) -> SubscriptionInfo {
    let mut info = interfaces_subscription_info(peer_ip, id);
    info.models = Box::new([YangPushModuleVersion::new(
        "acme-missing".into(),
        None,
        None,
    )]);
    info
}

/// `ietf-interfaces` fixture device with the canonical subscription(s).
pub fn interfaces_device(subscription_ids: &[u32]) -> FakeDevice {
    let device = ietf_interfaces_device();
    for id in subscription_ids {
        let xml = interfaces_subscription_xml_with(*id, INTERFACES_MODULES);
        device.add_subscription(*id, xml.build());
    }
    device
}

/// Wait until every SSH session to `server` has ended, so that the RPC log is
/// complete. Only meaningful once the sessions of interest have started (e.g.
/// after their result was received).
pub async fn settle(server: &SshFakeDevice) {
    server
        .device()
        .wait_for_sessions(STEP_TIMEOUT, |s| s.active == 0)
        .await;
}
