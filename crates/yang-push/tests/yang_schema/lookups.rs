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

//! Lookup semantics of the YANG schema actor: every lookup command, request
//! coalescing, store hits (in memory and from disk), failures, timeouts and
//! shutdown, asserted on responses and on the SSH sessions the fake devices
//! observed.

use crate::common::*;
use crate::fake_device::{Fault, FaultRule, RpcKind, RpcMatcher, SshFakeDevice, spawn_fleet};
use crate::harness::{
    SharedReplies, SubscriptionInfo, YangSchemaActor, YangSchemaActorConfig, assert_miss,
    corrupt_stored_library, hit, remove_stored_schema,
};
use std::net::IpAddr;
use std::time::Duration;

/// How long a lookup whose device is held must stay unanswered. A correct
/// YANG schema actor cannot answer it at all, so this only bounds how long a
/// stray answer from another fetch has to show up.
const QUIET: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------
// lookup by subscription info
// ---------------------------------------------------------------------------

#[tokio::test]
async fn failed_store_write_answers_a_miss_and_is_retried() {
    let server = spawn(interfaces_device(&[])).await;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    std::fs::create_dir(&root).unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, &root);
    let info = interfaces_subscription_info(LOCALHOST, 1);

    // The only black-box way to make storing fail: the store directory turns
    // into a regular file (this fails even when running as root, unlike a
    // read-only directory). Relies on the YANG schema actor writing an entry
    // when it stores it, under the directory it was started with.
    std::fs::remove_dir(&root).unwrap();
    std::fs::write(&root, b"not a directory").unwrap();
    let first = yang_schema_actor.by_info(&info).await;
    assert_miss(&first);
    assert_eq!(first.subscription_info(), &info);
    settle(&server).await;
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 1);

    // Nothing was stored, so the next request fetches again and succeeds.
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    let second = yang_schema_actor.by_info(&info).await;
    let content_id = hit(&second);
    settle(&server).await;
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 2);
    assert!(
        yang_schema_actor
            .by_content_id(&content_id)
            .await
            .1
            .is_some()
    );
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn by_info_miss_fetches_then_hits_from_memory() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);

    let first = yang_schema_actor.by_info(&info).await;
    assert_eq!(first.subscription_info(), &info);
    let content_id = hit(&first);
    let lib = first.yang_lib_ref().unwrap();
    assert!(lib.load_schemas().unwrap().contains_key("ietf-interfaces"));

    let second = yang_schema_actor.by_info(&info).await;
    assert_eq!(hit(&second), content_id);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn concurrent_identical_lookups_share_one_fetch() {
    let (device, gate) = hold_library(interfaces_device(&[]));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);

    let mut receivers = Vec::new();
    for _ in 0..10 {
        receivers.push(
            yang_schema_actor
                .by_info_pending(&info, session(LOCALHOST))
                .await,
        );
    }
    release_after(&server, &gate, 1).await;
    let mut ids = Vec::new();
    for rx in receivers {
        let response = rx.answer().await;
        assert_eq!(response.subscription_info(), &info);
        ids.push(hit(&response));
    }
    ids.dedup();
    assert_eq!(ids.len(), 1);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn different_subscriptions_with_the_same_library_share_one_entry() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let a = interfaces_subscription_info(LOCALHOST, 1);
    let b = interfaces_subscription_info(LOCALHOST, 2);

    let id_a = hit(&yang_schema_actor.by_info(&a).await);
    let response_b = yang_schema_actor.by_info(&b).await;
    assert_eq!(hit(&response_b), id_a);
    // Different key, so it is fetched again, but stored once: both
    // subscriptions are known by id and resolve to that one library.
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
    for info in [&a, &b] {
        let by_id = yang_schema_actor.by_id(LOCALHOST, info.id()).await;
        assert_eq!(by_id.subscription_info(), info);
        assert_eq!(hit(&by_id), id_a);
    }
    assert_eq!(server.stats().connections(), 2);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn modified_subscription_reuses_the_library_and_updates_the_id_mapping() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let original = interfaces_subscription_info(LOCALHOST, 1);
    let mut modified = original.clone();
    modified.purpose = Some("modified".into());

    let content_id = hit(&yang_schema_actor.by_info(&original).await);
    assert_eq!(hit(&yang_schema_actor.by_info(&modified).await), content_id);
    let by_id = yang_schema_actor.by_id(LOCALHOST, 1).await;
    assert_eq!(by_id.subscription_info(), &modified);
    assert_eq!(hit(&by_id), content_id);
    // Both encodings stay valid keys.
    assert_eq!(hit(&yang_schema_actor.by_info(&original).await), content_id);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn concurrent_lookups_for_the_same_id_on_different_peers_do_not_mix() {
    // Same subscription id on two exporters, completed in reverse order:
    // every waiter gets the answer for its own peer.
    let (device_a, gate_a) = hold_library(interfaces_device(&[1]));
    let (device_b, gate_b) = hold_library(interfaces_device(&[1]));
    let fleet = spawn_fleet(vec![device_a, device_b], server_config())
        .await
        .expect("spawn fleet");
    let (peer_a, peer_b) = (fleet[0].local_addr().ip(), fleet[1].local_addr().ip());
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(fleet[0].local_addr().port()),
        dir.path(),
    );

    let info_a = interfaces_subscription_info(peer_a, 1);
    let info_b = interfaces_subscription_info(peer_b, 1);
    let rx_a = yang_schema_actor
        .by_info_pending(&info_a, session(peer_a))
        .await;
    let rx_b = yang_schema_actor
        .by_info_pending(&info_b, session(peer_b))
        .await;
    let rx_b_by_id = yang_schema_actor.by_id_pending(1, session(peer_b)).await;
    let rx_a_by_id = yang_schema_actor.by_id_pending(1, session(peer_a)).await;

    release_after(&fleet[1], &gate_b, 1).await;
    let response_b = rx_b.answer().await;
    assert_eq!(response_b.subscription_info(), &info_b);
    hit(&response_b);
    // Peer A is still held: its waiters must not have been answered by B.
    rx_a.assert_unanswered_for(QUIET).await;
    rx_a_by_id.assert_unanswered_for(QUIET).await;

    release_after(&fleet[0], &gate_a, 1).await;
    let response_a = rx_a.answer().await;
    assert_eq!(response_a.subscription_info(), &info_a);
    hit(&response_a);
    assert_eq!(rx_a_by_id.answer().await.subscription_info(), &info_a);
    assert_eq!(rx_b_by_id.answer().await.subscription_info(), &info_b);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn a_failing_peer_does_not_affect_another_peer_with_the_same_id() {
    let fault = FaultRule::always(
        RpcMatcher::GetSchemaNamed("ietf-ip".into()),
        Fault::RpcError {
            tag: "operation-failed".into(),
            message: "nope".into(),
        },
    );
    let (device_a, gate_a) = hold_library(interfaces_device(&[]).with_fault(fault));
    let (device_b, gate_b) = hold_library(interfaces_device(&[]));
    let fleet = spawn_fleet(vec![device_a, device_b], server_config())
        .await
        .expect("spawn fleet");
    let (peer_a, peer_b) = (fleet[0].local_addr().ip(), fleet[1].local_addr().ip());
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(fleet[0].local_addr().port()),
        dir.path(),
    );
    let info_a = interfaces_subscription_info(peer_a, 1);
    let info_b = interfaces_subscription_info(peer_b, 1);
    let rx_a = yang_schema_actor
        .by_info_pending(&info_a, session(peer_a))
        .await;
    let rx_b = yang_schema_actor
        .by_info_pending(&info_b, session(peer_b))
        .await;

    release_after(&fleet[0], &gate_a, 1).await;
    let response_a = rx_a.answer().await;
    assert_miss(&response_a);
    assert_eq!(response_a.subscription_info(), &info_a);
    // Peer B is still held: its lookup must not get peer A's failure.
    rx_b.assert_unanswered_for(QUIET).await;

    release_after(&fleet[1], &gate_b, 1).await;
    let response_b = rx_b.answer().await;
    assert_eq!(response_b.subscription_info(), &info_b);
    hit(&response_b);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn different_libraries_get_different_content_ids() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let a = interfaces_subscription_info(LOCALHOST, 1);
    let b = interfaces_subscription_info_with(
        LOCALHOST,
        2,
        &[
            ("ietf-interfaces", Some("2018-02-20")),
            ("iana-if-type", None),
        ],
    );
    let content_a = hit(&yang_schema_actor.by_info(&a).await);
    let content_b = hit(&yang_schema_actor.by_info(&b).await);
    assert_ne!(content_a, content_b);

    let lib_a = yang_schema_actor
        .by_content_id(&content_a)
        .await
        .1
        .expect("a stored");
    let lib_b = yang_schema_actor
        .by_content_id(&content_b)
        .await
        .1
        .expect("b stored");
    assert!(!lib_a.load_schemas().unwrap().contains_key("iana-if-type"));
    assert!(lib_b.load_schemas().unwrap().contains_key("iana-if-type"));
    // Each subscription keeps its own library.
    assert_eq!(hit(&yang_schema_actor.by_info(&a).await), content_a);
    assert_eq!(hit(&yang_schema_actor.by_info(&b).await), content_b);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn lookups_sharing_one_reply_channel_are_each_answered_once() {
    // A caller may send many lookups with one reply channel and drain it
    // continuously.
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let replies = SharedReplies::new(1);
    for id in 1..=3 {
        let info = interfaces_subscription_info(LOCALHOST, id);
        yang_schema_actor
            .by_info_shared(&info, session(LOCALHOST), &replies)
            .await;
    }
    let mut ids = Vec::new();
    for _ in 1..=3 {
        let response = replies.next().await;
        hit(&response);
        ids.push(response.subscription_info().id());
    }
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 2, 3]);
    replies.assert_done().await;
    yang_schema_actor.shutdown().await;
}

// TODO(bug): pins that the YANG schema actor delivers each answer inline,
// waiting for room in the caller's reply channel. It is a bug because a caller
// that is slow to drain blocks every other lookup; a caller that both sends
// lookups and drains answers through bounded channels deadlocks with the YANG
// schema actor once both fill up. Once fixed: assert the content-id lookup is
// answered while the reply channel is full.
#[tokio::test]
async fn characterization_full_reply_channel_stalls_every_other_lookup() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    hit(&yang_schema_actor.by_info(&info).await);

    // Two hits into a channel with room for one: the second blocks the YANG
    // schema actor.
    let replies = SharedReplies::new(1);
    yang_schema_actor
        .by_info_shared(&info, session(LOCALHOST), &replies)
        .await;
    yang_schema_actor
        .by_info_shared(&info, session(LOCALHOST), &replies)
        .await;
    assert_pending(yang_schema_actor.by_content_id("anything"), SHORT_TIMEOUT).await;

    // Draining unblocks it.
    hit(&replies.next().await);
    hit(&replies.next().await);
    assert!(
        yang_schema_actor
            .by_content_id("anything")
            .await
            .1
            .is_none()
    );
    replies.assert_done().await;
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn by_info_completion_answers_a_pending_by_id_waiter() {
    // The by-id fetch never gets past reading the subscription, so the by-id
    // waiter can only be answered by the by-info fetch of the same
    // subscription.
    let device = interfaces_device(&[1])
        .with_fault(FaultRule::always(RpcMatcher::GetSubscription, Fault::Hang));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let by_id = yang_schema_actor.by_id_pending(1, session(LOCALHOST)).await;
    let content_id = hit(&yang_schema_actor.by_info(&info).await);
    let response = by_id.answer().await;
    assert_eq!(response.subscription_info(), &info);
    assert_eq!(hit(&response), content_id);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn failed_by_info_fetch_answers_none_and_is_not_stored() {
    let device = interfaces_device(&[]);
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = missing_module_subscription_info(LOCALHOST, 1);

    let response = yang_schema_actor.by_info(&info).await;
    assert_eq!(response.subscription_info(), &info);
    assert_miss(&response);
    // Failures are not stored: the next lookup fetches again.
    assert_miss(&yang_schema_actor.by_info(&info).await);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
    // The missing module is detected from the YANG library alone.
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn concurrent_failed_lookups_are_all_answered() {
    let (device, gate) = hold_library(interfaces_device(&[]));
    let device = device.with_fault(FaultRule::always(
        RpcMatcher::GetSchemaNamed("ietf-interfaces".into()),
        Fault::RpcError {
            tag: "operation-failed".into(),
            message: "nope".into(),
        },
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let mut receivers = Vec::new();
    for _ in 0..5 {
        receivers.push(
            yang_schema_actor
                .by_info_pending(&info, session(LOCALHOST))
                .await,
        );
    }
    release_after(&server, &gate, 1).await;
    for rx in receivers {
        assert_miss(&rx.answer().await);
    }
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

// ---------------------------------------------------------------------------
// lookup by subscription id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn by_id_miss_fetches_then_serves_both_keys() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let expected = interfaces_subscription_info(LOCALHOST, 1);

    let first = yang_schema_actor.by_id(LOCALHOST, 1).await;
    assert_eq!(first.subscription_info(), &expected);
    let content_id = hit(&first);

    let again = yang_schema_actor.by_id(LOCALHOST, 1).await;
    assert_eq!(again.subscription_info(), &expected);
    assert_eq!(hit(&again), content_id);
    // The info a subscription-started would carry hits the same entry.
    assert_eq!(hit(&yang_schema_actor.by_info(&expected).await), content_id);
    let (_, by_content) = yang_schema_actor.by_content_id(&content_id).await;
    assert_eq!(
        by_content.expect("content id hit").content_id(),
        &content_id
    );

    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    assert_eq!(server.device().count(&RpcMatcher::GetSubscription), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn by_info_then_by_id_hits_without_contacting_the_device() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let content_id = hit(&yang_schema_actor.by_info(&info).await);
    let by_id = yang_schema_actor.by_id(LOCALHOST, 1).await;
    assert_eq!(by_id.subscription_info(), &info);
    assert_eq!(hit(&by_id), content_id);
    settle(&server).await;
    assert_eq!(server.device().count(&RpcMatcher::GetSubscription), 0);
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn by_id_is_scoped_to_the_peer() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    hit(&yang_schema_actor.by_id(LOCALHOST, 1).await);
    // Same id from another exporter is a miss. Nothing listens on `::1` at
    // the device port, so that exporter refuses the connection right away.
    let other: IpAddr = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    let response = yang_schema_actor.by_id(other, 1).await;
    assert_eq!(
        response.subscription_info(),
        &SubscriptionInfo::new_empty(other, 1)
    );
    assert_miss(&response);
    // The device was only reached for its own lookup: by-id fetches go to the
    // session peer.
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn concurrent_by_id_lookups_share_one_fetch() {
    let (device, gate) = hold_library(interfaces_device(&[1]));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let mut receivers = Vec::new();
    for _ in 0..10 {
        receivers.push(yang_schema_actor.by_id_pending(1, session(LOCALHOST)).await);
    }
    release_after(&server, &gate, 1).await;
    for rx in receivers {
        let response = rx.answer().await;
        assert_eq!(
            response.subscription_info(),
            &interfaces_subscription_info(LOCALHOST, 1)
        );
        hit(&response);
    }
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn characterization_concurrent_by_id_and_by_info_fetch_twice() {
    // In-flight by-id and by-info fetches are keyed differently, so the same
    // subscription is fetched twice; the first completion answers everyone.
    let (device, gate) = hold_library(interfaces_device(&[1]));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let by_id = yang_schema_actor.by_id_pending(1, session(LOCALHOST)).await;
    let by_info = yang_schema_actor
        .by_info_pending(&info, session(LOCALHOST))
        .await;
    release_after(&server, &gate, 2).await;
    let a = by_id.answer().await;
    let b = by_info.answer().await;
    assert_eq!(a.subscription_info(), &info);
    assert_eq!(b.subscription_info(), &info);
    assert_eq!(hit(&a), hit(&b));
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn failed_by_id_fetch_answers_the_empty_info_and_is_not_stored() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let response = yang_schema_actor.by_id(LOCALHOST, 42).await;
    assert_eq!(
        response.subscription_info(),
        &SubscriptionInfo::new_empty(LOCALHOST, 42)
    );
    assert_miss(&response);
    // Failures are not stored: the next lookup asks again.
    assert_miss(&yang_schema_actor.by_id(LOCALHOST, 42).await);
    settle(&server).await;
    assert_eq!(server.device().count(&RpcMatcher::GetSubscription), 2);
    // Nothing past the failed subscription read is requested.
    assert_eq!(
        server.device().kinds().first(),
        Some(&RpcKind::GetSubscription { id: Some(42) })
    );
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 0);
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn failed_by_id_fetch_answers_every_coalesced_waiter() {
    let gate = crate::fake_device::Gate::new();
    let device = interfaces_device(&[1]).with_fault(FaultRule::always(
        RpcMatcher::GetSubscription,
        Fault::Hold(gate.clone()),
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let mut receivers = Vec::new();
    for _ in 0..3 {
        receivers.push(
            yang_schema_actor
                .by_id_pending(42, session(LOCALHOST))
                .await,
        );
    }
    server
        .device()
        .wait_for_rpcs(STEP_TIMEOUT, &RpcMatcher::GetSubscription, 1)
        .await;
    gate.release();
    for rx in receivers {
        let response = rx.answer().await;
        assert_miss(&response);
        assert_eq!(
            response.subscription_info(),
            &SubscriptionInfo::new_empty(LOCALHOST, 42)
        );
    }
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn by_id_failure_after_the_subscription_read_answers_every_coalesced_waiter() {
    // Waiters of a by-id fetch are keyed by peer and id only. Failures once
    // the subscription is known must still reach them, whatever the RPC.
    let faults = [
        (
            RpcMatcher::GetSchemaNamed("ietf-ip".into()),
            Fault::RpcError {
                tag: "operation-failed".into(),
                message: "nope".into(),
            },
        ),
        (
            RpcMatcher::GetSchemaNamed("ietf-ip".into()),
            Fault::Disconnect,
        ),
        (RpcMatcher::GetYangLibrary, Fault::Disconnect),
    ];
    for (matcher, fault) in faults {
        let gate = crate::fake_device::Gate::new();
        let device = interfaces_device(&[1])
            .with_fault(FaultRule::always(
                RpcMatcher::GetSubscription,
                Fault::Hold(gate.clone()),
            ))
            .with_fault(FaultRule::always(matcher.clone(), fault.clone()));
        let server = spawn(device).await;
        let dir = tempfile::tempdir().unwrap();
        let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
        let mut receivers = Vec::new();
        for _ in 0..3 {
            receivers.push(yang_schema_actor.by_id_pending(1, session(LOCALHOST)).await);
        }
        server
            .device()
            .wait_for_rpcs(STEP_TIMEOUT, &RpcMatcher::GetSubscription, 1)
            .await;
        gate.release();
        for rx in receivers {
            let response = rx.answer().await;
            assert_miss(&response);
            assert_eq!(
                response.subscription_info(),
                &SubscriptionInfo::new_empty(LOCALHOST, 1),
                "{matcher:?} {fault:?}"
            );
        }
        assert!(
            server.device().count(&matcher) >= 1,
            "{matcher:?} not reached"
        );
        yang_schema_actor.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// one-shot lookups
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oneshot_by_info_miss_then_hit() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let first = yang_schema_actor
        .by_info_oneshot(&info)
        .await
        .answer()
        .await;
    assert_eq!(first.subscription_info(), &info);
    let content_id = hit(&first);
    let second = yang_schema_actor
        .by_info_oneshot(&info)
        .await
        .answer()
        .await;
    assert_eq!(hit(&second), content_id);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn oneshot_by_info_failure_answers_none() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = missing_module_subscription_info(LOCALHOST, 1);
    let response = yang_schema_actor
        .by_info_oneshot(&info)
        .await
        .answer()
        .await;
    assert_eq!(response.subscription_info(), &info);
    assert_miss(&response);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn oneshot_completion_answers_pending_streaming_waiters() {
    // A streaming lookup's fetch is stuck on the device when a one-shot for
    // the same key arrives and fetches on its own: the streaming waiter can
    // only be answered by the one-shot's completion.
    let device = interfaces_device(&[]).with_fault(FaultRule::times(
        RpcMatcher::GetYangLibrary,
        Fault::Hang,
        1,
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let streaming = yang_schema_actor
        .by_info_pending(&info, session(LOCALHOST))
        .await;
    server
        .device()
        .wait_for_rpcs(STEP_TIMEOUT, &RpcMatcher::GetYangLibrary, 1)
        .await;
    let oneshot = yang_schema_actor
        .by_info_oneshot(&info)
        .await
        .answer()
        .await;
    let streamed = streaming.answer().await;
    assert_eq!(streamed.subscription_info(), &info);
    assert_eq!(hit(&oneshot), hit(&streamed));
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn oneshot_by_id_hit_is_answered() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let content_id = hit(&yang_schema_actor.by_id(LOCALHOST, 1).await);
    let response = yang_schema_actor
        .by_id_oneshot(LOCALHOST, 1)
        .await
        .answer()
        .await;
    assert_eq!(
        response.subscription_info(),
        &interfaces_subscription_info(LOCALHOST, 1)
    );
    assert_eq!(hit(&response), content_id);
    yang_schema_actor.shutdown().await;
}

// TODO(bug): pins that `LookupBySubscriptionIdOneShot` never replies on a
// store miss, even when the fetch succeeds and the library gets stored. It is a
// bug because the caller awaits the oneshot and only ever sees `RecvError`, so
// it cannot tell a missing library from a dead YANG schema actor. Once fixed:
// assert the one-shot receives a hit for
// `interfaces_subscription_info(LOCALHOST, 1)`.
#[tokio::test]
async fn characterization_oneshot_by_id_miss_never_answers() {
    // On a miss the one-shot by-id lookup fetches and stores the library but
    // drops the reply channel without sending anything.
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    yang_schema_actor
        .by_id_oneshot(LOCALHOST, 1)
        .await
        .assert_dropped()
        .await;
    // ... yet the library is stored.
    let response = yang_schema_actor.by_id(LOCALHOST, 1).await;
    hit(&response);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn oneshot_fetch_of_a_hung_device_is_bounded_by_the_fetch_timeout() {
    let device = interfaces_device(&[])
        .with_fault(FaultRule::always(RpcMatcher::GetYangLibrary, Fault::Hang));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let timeout = SHORT_TIMEOUT;
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).fetch_timeout(timeout),
        dir.path(),
    );
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let started = std::time::Instant::now();
    let response = yang_schema_actor
        .by_info_oneshot(&info)
        .await
        .answer()
        .await;
    assert!(started.elapsed() >= timeout);
    assert_miss(&response);
    assert_eq!(response.subscription_info(), &info);
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 1);
    // The timed-out fetch's session is dropped.
    settle(&server).await;
    yang_schema_actor.shutdown().await;
}

// TODO(bug): pins that `LookupBySubscriptionIdOneShot` drops its sender
// without replying when the fetch fails or times out (same root cause as
// `characterization_oneshot_by_id_miss_never_answers`). It is a bug because
// the caller cannot tell a failed fetch from a dead YANG schema actor. Once
// fixed: assert both one-shots receive a miss for
// `SubscriptionInfo::new_empty`.
#[tokio::test]
async fn characterization_failed_oneshot_by_id_never_answers() {
    let device = interfaces_device(&[1]).with_fault(FaultRule::times(
        RpcMatcher::GetSubscription,
        Fault::Hang,
        1,
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let timeout = SHORT_TIMEOUT;
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).fetch_timeout(timeout),
        dir.path(),
    );
    // The first device session hangs: the fetch times out.
    let started = std::time::Instant::now();
    yang_schema_actor
        .by_id_oneshot(LOCALHOST, 1)
        .await
        .assert_dropped()
        .await;
    assert!(started.elapsed() >= timeout);
    // The device does not know subscription 42: the fetch fails.
    yang_schema_actor
        .by_id_oneshot(LOCALHOST, 42)
        .await
        .assert_dropped()
        .await;
    yang_schema_actor.shutdown().await;
}

// TODO(bug): pins that one-shot lookups are fetched inline by the YANG schema
// actor. It is a bug because one slow device stalls every other lookup, for
// every device and even store hits, for up to the fetch timeout. Once fixed:
// assert the content id lookup is answered well before `timeout`.
#[tokio::test]
async fn characterization_oneshot_fetch_stalls_every_other_lookup() {
    let device = interfaces_device(&[])
        .with_fault(FaultRule::always(RpcMatcher::GetYangLibrary, Fault::Hang));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let timeout = SHORT_TIMEOUT;
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).fetch_timeout(timeout),
        dir.path(),
    );
    let _oneshot = yang_schema_actor
        .by_info_oneshot(&interfaces_subscription_info(LOCALHOST, 1))
        .await;
    server
        .device()
        .wait_for_rpcs(STEP_TIMEOUT, &RpcMatcher::GetYangLibrary, 1)
        .await;
    let started = std::time::Instant::now();
    assert!(
        yang_schema_actor
            .by_content_id("anything")
            .await
            .1
            .is_none()
    );
    // The hung fetch started before `started`, so allow a little slack.
    assert!(started.elapsed() >= timeout / 2, "{:?}", started.elapsed());
    yang_schema_actor.shutdown().await;
}

// ---------------------------------------------------------------------------
// lookup by content id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn content_id_lookups_hit_only_stored_library_ids() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let content_id = hit(&yang_schema_actor
        .by_info(&interfaces_subscription_info(LOCALHOST, 1))
        .await);

    let (id, lib) = yang_schema_actor.by_content_id(&content_id).await;
    assert_eq!(id, content_id);
    assert_eq!(lib.unwrap().content_id(), &content_id);
    let (id, lib) = yang_schema_actor.by_content_id_oneshot(&content_id).await;
    assert_eq!(id, content_id);
    assert_eq!(lib.unwrap().content_id(), &content_id);

    // The router content-id is not a lookup key.
    let (id, lib) = yang_schema_actor.by_content_id(ROUTER_CONTENT_ID).await;
    assert_eq!(id, ROUTER_CONTENT_ID);
    assert!(lib.is_none());
    assert!(
        yang_schema_actor
            .by_content_id_oneshot("unknown")
            .await
            .1
            .is_none()
    );

    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

// ---------------------------------------------------------------------------
// persistence, multiple devices, timeouts, shutdown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn yang_schema_actor_survives_restart_without_contacting_the_device() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let content_id = hit(&yang_schema_actor.by_id(LOCALHOST, 1).await);
    let schemas = yang_schema_actor
        .by_info(&info)
        .await
        .yang_lib_ref()
        .unwrap()
        .load_schemas()
        .unwrap();
    yang_schema_actor.shutdown().await;
    settle(&server).await;
    server.device().reset_log();
    let connections = server.stats().connections();

    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let by_info = yang_schema_actor.by_info(&info).await;
    assert_eq!(hit(&by_info), content_id);
    assert_eq!(
        by_info.yang_lib_ref().unwrap().load_schemas().unwrap(),
        schemas
    );
    let by_id = yang_schema_actor.by_id(LOCALHOST, 1).await;
    assert_eq!(by_id.subscription_info(), &info);
    assert_eq!(hit(&by_id), content_id);
    assert!(
        yang_schema_actor
            .by_content_id(&content_id)
            .await
            .1
            .is_some()
    );
    assert_eq!(server.stats().connections(), connections);
    assert!(server.device().kinds().is_empty());
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn restart_restores_every_stored_entry_from_disk() {
    // Two libraries, one of them shared by two subscriptions. After a
    // restart every subscription, by info and by id, every content id and
    // one-shot lookups are served from disk, without contacting the device.
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let a = interfaces_subscription_info(LOCALHOST, 1);
    let b = interfaces_subscription_info(LOCALHOST, 2);
    let c = interfaces_subscription_info_with(
        LOCALHOST,
        3,
        &[
            ("ietf-interfaces", Some("2018-02-20")),
            ("iana-if-type", None),
        ],
    );
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let shared = hit(&yang_schema_actor.by_id(LOCALHOST, 1).await);
    assert_eq!(hit(&yang_schema_actor.by_info(&b).await), shared);
    let other = hit(&yang_schema_actor.by_info(&c).await);
    assert_ne!(other, shared);
    yang_schema_actor.shutdown().await;
    settle(&server).await;
    server.device().reset_log();
    let connections = server.stats().connections();

    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    for (info, content_id) in [(&a, &shared), (&b, &shared), (&c, &other)] {
        assert_eq!(
            &hit(&yang_schema_actor.by_info(info).await),
            content_id,
            "{info:?}"
        );
        let by_id = yang_schema_actor.by_id(LOCALHOST, info.id()).await;
        assert_eq!(by_id.subscription_info(), info);
        assert_eq!(&hit(&by_id), content_id, "{info:?}");
    }
    let lib = yang_schema_actor
        .by_content_id(&other)
        .await
        .1
        .expect("other stored");
    assert!(lib.load_schemas().unwrap().contains_key("iana-if-type"));
    assert!(
        yang_schema_actor
            .by_content_id_oneshot(&shared)
            .await
            .1
            .is_some()
    );
    let oneshot = yang_schema_actor.by_info_oneshot(&a).await.answer().await;
    assert_eq!(hit(&oneshot), shared);
    assert_eq!(server.stats().connections(), connections);
    assert!(server.device().kinds().is_empty());
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn each_device_of_a_fleet_is_queried_once() {
    let fleet = spawn_fleet(
        vec![interfaces_device(&[1]), interfaces_device(&[1])],
        server_config(),
    )
    .await
    .expect("spawn fleet");
    let port = fleet[0].local_addr().port();
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(&YangSchemaActorConfig::new(port), dir.path());

    let mut content_ids = Vec::new();
    for device in &fleet {
        let peer = device.local_addr().ip();
        let response = yang_schema_actor.by_id(peer, 1).await;
        assert_eq!(
            response.subscription_info(),
            &interfaces_subscription_info(peer, 1)
        );
        content_ids.push(hit(&response));
    }
    assert_eq!(content_ids[0], content_ids[1]);
    for device in &fleet {
        let peer = device.local_addr().ip();
        hit(&yang_schema_actor.by_id(peer, 1).await);
        settle(device).await;
        assert_eq!(device.stats().connections(), 1, "{peer}");
    }
    yang_schema_actor.shutdown().await;
}

// TODO(bug): pins that a lookup whose device stops answering after connect
// is not bounded by the fetch timeout: the fetch timeout does not cover a
// streaming lookup once its fetch has started (src/yang_schema/actor.rs), and
// no timeout covers the NETCONF RPCs. Only the SSH inactivity timeout ends it,
// 60s in the collector (see
// `device_fetch::hung_device_is_dropped_after_the_ssh_inactivity_timeout`).
// It is a bug because one hung device leaves those lookups (and every
// identical lookup sharing the same fetch) waiting far longer than the
// configured fetch timeout. Once fixed: assert the lookup receives a miss
// shortly after `timeout`.
#[tokio::test]
async fn characterization_hung_device_holds_lookups_past_the_fetch_timeout() {
    // The YANG schema actor itself stays responsive meanwhile.
    let device = interfaces_device(&[])
        .with_fault(FaultRule::always(RpcMatcher::GetYangLibrary, Fault::Hang));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let timeout = SHORT_TIMEOUT;
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port())
            .connect_timeout(timeout)
            .fetch_timeout(timeout),
        dir.path(),
    );
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let rx = yang_schema_actor
        .by_info_pending(&info, session(LOCALHOST))
        .await;
    server
        .device()
        .wait_for_rpcs(STEP_TIMEOUT, &RpcMatcher::GetYangLibrary, 1)
        .await;
    assert!(
        yang_schema_actor
            .by_content_id("anything")
            .await
            .1
            .is_none()
    );
    rx.assert_unanswered_for(timeout * 3).await;
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn shutdown_drops_lookups_in_flight_and_ends_their_sessions() {
    let device = interfaces_device(&[])
        .with_fault(FaultRule::always(RpcMatcher::GetYangLibrary, Fault::Hang));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let pending = yang_schema_actor
        .by_info_pending(
            &interfaces_subscription_info(LOCALHOST, 1),
            session(LOCALHOST),
        )
        .await;
    server
        .device()
        .wait_for_sessions(STEP_TIMEOUT, |s| s.hello_completed == 1)
        .await;
    yang_schema_actor.shutdown().await;
    pending.assert_dropped().await;
    // The session of the interrupted fetch ends too.
    settle(&server).await;
}

#[tokio::test]
async fn yang_schema_actor_stops_when_every_handle_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    YangSchemaActor::start(&YangSchemaActorConfig::new(1), dir.path())
        .drop_handles()
        .await;
}

/// Fill `dir` with the library of the canonical subscription, fetched from
/// `server`, and return its content id.
async fn store_one_entry(server: &SshFakeDevice, dir: &std::path::Path) -> String {
    let yang_schema_actor = YangSchemaActor::for_server(server, dir);
    let content_id = hit(&yang_schema_actor
        .by_info(&interfaces_subscription_info(LOCALHOST, 1))
        .await);
    yang_schema_actor.shutdown().await;
    content_id
}

/// A damaged entry in the store directory stops the YANG schema actor from
/// starting, on purpose: at start every stored library and its schemas are
/// verified.
#[tokio::test]
async fn corrupt_stored_library_stops_the_yang_schema_actor_from_starting() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let content_id = store_one_entry(&server, dir.path()).await;
    corrupt_stored_library(dir.path(), &content_id);
    let config = YangSchemaActorConfig::new(server.local_addr().port());
    assert!(YangSchemaActor::try_start(&config, dir.path()).is_err());
}

/// Same as [`corrupt_stored_library_stops_the_yang_schema_actor_from_starting`], for an
/// entry missing one of its schemas.
#[tokio::test]
async fn missing_stored_schema_stops_the_yang_schema_actor_from_starting() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let content_id = store_one_entry(&server, dir.path()).await;
    remove_stored_schema(dir.path(), &content_id, "ietf-ip");
    let config = YangSchemaActorConfig::new(server.local_addr().port());
    assert!(YangSchemaActor::try_start(&config, dir.path()).is_err());
}

#[tokio::test]
async fn invalid_store_directory_fails_to_start() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("does-not-exist");
    assert!(YangSchemaActor::try_start(&YangSchemaActorConfig::new(1), &missing).is_err());
}
