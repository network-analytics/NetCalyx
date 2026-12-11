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

//! What the YANG schema actor fetches from a device on a miss, and how a
//! failing device is handled: the modules and subscription it resolves, the
//! schemas it loads, the NETCONF RPCs and SSH sessions it uses, retries and
//! timeouts. Every case goes through a lookup and is asserted on the
//! response and on what reached the fake device.

use crate::common::*;
use crate::fake_device::{
    FakeDevice, Fault, FaultRule, FiltersXml, RpcKind, RpcMatcher, SshFakeDevice, SubscriptionXml,
    ietf_interfaces_schemas,
};
use crate::harness::{
    CentiSeconds, Encoding, SubscriptionInfo, UpdateTrigger, YangPushModuleVersion,
    YangSchemaActor, YangSchemaActorConfig, YangSchemaResponse, assert_miss, hit, schema_names,
};
use netcalyx_yang_push::model::notification::Target;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

/// Every module loaded for the canonical `ietf-interfaces` subscription: the
/// target, `ietf-subscribed-notifications` and the transitive closure of
/// their imports and of the augmentations the YANG library advertises
/// (`augmented-by`).
const INTERFACES_CLOSURE: &[&str] = &[
    "ietf-inet-types",
    "ietf-interfaces",
    "ietf-ip",
    "ietf-netconf-acm",
    "ietf-network-instance",
    "ietf-restconf",
    "ietf-subscribed-notifications",
    "ietf-yang-schema-mount",
    "ietf-yang-types",
];

fn closure() -> BTreeSet<String> {
    INTERFACES_CLOSURE.iter().map(|s| s.to_string()).collect()
}

fn requested(server: &SshFakeDevice) -> BTreeSet<String> {
    server
        .device()
        .schema_requests()
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

fn models(info: &SubscriptionInfo) -> Vec<(String, Option<String>)> {
    info.models()
        .iter()
        .map(|m| (m.name().to_string(), m.revision().map(str::to_string)))
        .collect()
}

/// Without `module-version`, models are resolved from the filter: they carry
/// the revision from the device's YANG library.
fn resolved(name: &str, revision: &str) -> (String, Option<String>) {
    (name.to_string(), Some(revision.to_string()))
}

/// Look subscription `id` up by id on a fresh YANG schema actor, then wait
/// until the device saw every session end. `dir` must outlive the response.
async fn fetch_by_id(server: &SshFakeDevice, dir: &Path, id: u32) -> YangSchemaResponse {
    let yang_schema_actor = YangSchemaActor::for_server(server, dir);
    let response = yang_schema_actor.by_id(LOCALHOST, id).await;
    yang_schema_actor.shutdown().await;
    settle(server).await;
    response
}

/// Same as [`fetch_by_id`], by subscription info.
async fn fetch_by_info(
    server: &SshFakeDevice,
    dir: &Path,
    info: &SubscriptionInfo,
) -> YangSchemaResponse {
    let yang_schema_actor = YangSchemaActor::for_server(server, dir);
    let response = yang_schema_actor.by_info(info).await;
    yang_schema_actor.shutdown().await;
    settle(server).await;
    response
}

/// Assert `response` is the miss of a by-id lookup of `id`.
fn assert_by_id_miss(response: &YangSchemaResponse, id: u32) {
    assert_miss(response);
    assert_eq!(
        response.subscription_info(),
        &SubscriptionInfo::new_empty(LOCALHOST, id)
    );
}

fn device_with(id: u32, subscription: &SubscriptionXml) -> FakeDevice {
    let device = interfaces_device(&[]);
    device.add_subscription(id, subscription.build());
    device
}

// ---------------------------------------------------------------------------
// fetch by subscription info
// ---------------------------------------------------------------------------

#[tokio::test]
async fn by_info_loads_target_closure_over_one_session() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let response = fetch_by_info(&server, dir.path(), &info).await;

    assert_eq!(
        response.subscription_info(),
        &info,
        "the request key is kept"
    );
    assert_eq!(schema_names(&response), closure());
    // The stored library is a fingerprint of the loaded modules, not the
    // router's content-id.
    let content_id = hit(&response);
    assert_ne!(content_id, ROUTER_CONTENT_ID);
    let lib = response.yang_lib_ref().unwrap().yang_library().unwrap();
    for name in INTERFACES_CLOSURE {
        assert!(
            lib.find_module(name).is_some() || lib.find_import_module(name).is_some(),
            "{name} missing from the stored library"
        );
    }

    // Wire: one SSH session, one library read, each schema fetched once,
    // graceful close.
    assert_eq!(server.stats().connections(), 1);
    let kinds = server.device().kinds();
    assert_eq!(kinds.first(), Some(&RpcKind::GetYangLibrary));
    assert_eq!(kinds.last(), Some(&RpcKind::CloseSession));
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 1);
    let requests = server.device().schema_requests();
    assert_eq!(requests.len(), INTERFACES_CLOSURE.len(), "{requests:?}");
    assert_eq!(requested(&server), closure());
}

#[tokio::test]
async fn oneshot_and_streaming_lookups_fetch_the_same_library() {
    let server = spawn(interfaces_device(&[])).await;
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let streaming_dir = tempfile::tempdir().unwrap();
    let streaming = fetch_by_info(&server, streaming_dir.path(), &info).await;

    let oneshot_dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, oneshot_dir.path());
    let oneshot = yang_schema_actor
        .by_info_oneshot(&info)
        .await
        .answer()
        .await;
    assert_eq!(oneshot.subscription_info(), &info);
    assert_eq!(hit(&oneshot), hit(&streaming));
    assert_eq!(
        oneshot.yang_lib_ref().unwrap().load_schemas().unwrap(),
        streaming.yang_lib_ref().unwrap().load_schemas().unwrap()
    );
    yang_schema_actor.shutdown().await;
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
}

#[tokio::test]
async fn by_info_does_not_duplicate_subscribed_notifications() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let mut info = interfaces_subscription_info(LOCALHOST, 1);
    info.models = Box::new([
        YangPushModuleVersion::new("ietf-subscribed-notifications".into(), None, None),
        YangPushModuleVersion::new("ietf-interfaces".into(), None, None),
    ]);
    let response = fetch_by_info(&server, dir.path(), &info).await;
    assert_eq!(response.subscription_info(), &info);
    assert_eq!(schema_names(&response), closure());
    assert_eq!(
        server.device().schema_requests().len(),
        INTERFACES_CLOSURE.len()
    );
}

// TODO(bug): pins that a fetch never loads the YANG-Push notification
// envelope modules on its own: it loads the subscription's modules plus
// `ietf-subscribed-notifications`, and their imports and augmentations. It
// is a bug because every YANG-Push notification is wrapped in that envelope:
// for a device that reports only its target modules in `module-version` (the
// normal case), the stored schema cannot describe any of its notifications.
// Once fixed: assert the envelope modules are part of the stored library.
#[tokio::test]
async fn characterization_envelope_modules_are_not_loaded() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_info(
        &server,
        dir.path(),
        &interfaces_subscription_info(LOCALHOST, 1),
    )
    .await;
    let loaded = schema_names(&response);
    for envelope in [
        "ietf-yp-notification",
        "ietf-yang-push",
        "ietf-yang-push-revision",
        "ietf-udp-notif-transport",
    ] {
        assert!(!loaded.contains(envelope), "{envelope} loaded");
        assert_eq!(
            server
                .device()
                .count(&RpcMatcher::GetSchemaNamed(envelope.into())),
            0
        );
    }
}

#[tokio::test]
async fn by_info_connects_to_the_subscription_peer_not_the_session_peer() {
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let info = interfaces_subscription_info(LOCALHOST, 1);
    // The UDP-Notif session claims a different (unreachable) exporter.
    let rx = yang_schema_actor
        .by_info_pending(&info, session("192.0.2.1".parse().unwrap()))
        .await;
    hit(&rx.answer().await);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn later_fetches_reuse_already_loaded_schemas() {
    // A second subscription with the same modules is a different lookup key,
    // so the device is contacted again, but no schema is downloaded twice.
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let first = yang_schema_actor
        .by_info(&interfaces_subscription_info(LOCALHOST, 1))
        .await;
    settle(&server).await;
    server.device().reset_log();
    let second = yang_schema_actor
        .by_info(&interfaces_subscription_info(LOCALHOST, 2))
        .await;
    settle(&server).await;
    assert_eq!(hit(&first), hit(&second));
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
    assert_eq!(
        server.device().kinds(),
        vec![RpcKind::GetYangLibrary, RpcKind::CloseSession]
    );
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn concurrent_fetches_download_each_schema_once() {
    // Two sessions are past the library read at the same time; each schema
    // still crosses the wire only once.
    let (device, gate) = hold_library(interfaces_device(&[]));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let rx_a = yang_schema_actor
        .by_info_pending(
            &interfaces_subscription_info(LOCALHOST, 1),
            session(LOCALHOST),
        )
        .await;
    let rx_b = yang_schema_actor
        .by_info_pending(
            &interfaces_subscription_info(LOCALHOST, 2),
            session(LOCALHOST),
        )
        .await;
    release_after(&server, &gate, 2).await;
    let a = rx_a.answer().await;
    let b = rx_b.answer().await;
    settle(&server).await;

    // Each waiter gets its own subscription, sharing one library.
    assert_eq!(
        a.subscription_info(),
        &interfaces_subscription_info(LOCALHOST, 1)
    );
    assert_eq!(
        b.subscription_info(),
        &interfaces_subscription_info(LOCALHOST, 2)
    );
    assert_eq!(hit(&a), hit(&b));
    assert_eq!(server.stats().connections(), 2);
    assert_eq!(schema_names(&a), closure());
    let requests = server.device().schema_requests();
    assert_eq!(requests.len(), INTERFACES_CLOSURE.len(), "{requests:?}");
    assert_eq!(requested(&server), closure());
    yang_schema_actor.shutdown().await;
}

// ---------------------------------------------------------------------------
// fetch by subscription id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn by_id_builds_the_same_info_as_subscription_started() {
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 1).await;
    // This equality is what lets a by-id fetch and a subscription-started
    // lookup share one store entry.
    assert_eq!(
        response.subscription_info(),
        &interfaces_subscription_info(LOCALHOST, 1)
    );
    assert_eq!(response.subscription_info().content_id(), ROUTER_CONTENT_ID);
    assert_eq!(schema_names(&response), closure());
    hit(&response);

    assert_eq!(server.stats().connections(), 1);
    let kinds = server.device().kinds();
    assert_eq!(
        kinds.first(),
        Some(&RpcKind::GetSubscription { id: Some(1) })
    );
    assert_eq!(kinds.last(), Some(&RpcKind::CloseSession));
    assert!(
        kinds[1..kinds.len() - 1]
            .iter()
            .all(|k| matches!(k, RpcKind::GetYangLibrary | RpcKind::GetSchema { .. })),
        "{kinds:?}"
    );
    assert_eq!(
        server.device().schema_requests().len(),
        INTERFACES_CLOSURE.len()
    );
}

#[tokio::test]
async fn characterization_by_id_reads_the_yang_library_twice() {
    // Once for the router content-id and the xpath normalization (the
    // modules come from `module-version`), once more to load the modules.
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    hit(&fetch_by_id(&server, dir.path(), 1).await);
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 2);
}

#[tokio::test]
async fn by_id_and_by_info_fetches_build_the_same_library() {
    let server = spawn(interfaces_device(&[1])).await;
    let by_id_dir = tempfile::tempdir().unwrap();
    let by_id = fetch_by_id(&server, by_id_dir.path(), 1).await;
    let by_info_dir = tempfile::tempdir().unwrap();
    let by_info = fetch_by_info(
        &server,
        by_info_dir.path(),
        &interfaces_subscription_info(LOCALHOST, 1),
    )
    .await;
    assert_eq!(hit(&by_id), hit(&by_info));
    assert_eq!(
        by_id.yang_lib_ref().unwrap().load_schemas().unwrap(),
        by_info.yang_lib_ref().unwrap().load_schemas().unwrap()
    );
}

#[tokio::test]
async fn by_id_resolves_declared_xpath_prefixes_and_normalizes_the_path() {
    let sub = SubscriptionXml::datastore_xpath(
        3,
        "operational",
        &[("if", IF_NS), ("ip", "urn:ietf:params:xml:ns:yang:ietf-ip")],
        "/if:interfaces/if:interface/ip:ipv4",
    )
    .on_change(100);
    let server = spawn(device_with(3, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 3).await;
    let info = response.subscription_info();
    assert_eq!(
        models(info),
        vec![
            resolved("ietf-interfaces", "2018-02-20"),
            resolved("ietf-ip", "2018-02-22"),
        ]
    );
    assert_eq!(
        info.target(),
        &Target::new_datastore(
            "ietf-datastores:operational".to_string(),
            // Canonical form: module-name prefixes, only where the module
            // changes along the path.
            either::Right("/ietf-interfaces:interfaces/interface/ietf-ip:ipv4".to_string()),
        )
    );
    assert!(schema_names(&response).contains("ietf-ip"));
    assert_eq!(info.content_id(), ROUTER_CONTENT_ID);
    assert_eq!(info.transport(), None);
    assert_eq!(info.encoding(), None);
}

#[tokio::test]
async fn by_id_resolves_undeclared_xpath_prefix_as_module_name() {
    let sub = SubscriptionXml::datastore_xpath(4, "running", &[], "/ietf-interfaces:interfaces");
    let server = spawn(device_with(4, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 4).await;
    let info = response.subscription_info();
    assert_eq!(
        models(info),
        vec![resolved("ietf-interfaces", "2018-02-20")]
    );
    assert_eq!(
        info.target(),
        &Target::new_datastore(
            "ietf-datastores:running".to_string(),
            either::Right("/ietf-interfaces:interfaces".to_string()),
        )
    );
    hit(&response);
}

#[tokio::test]
async fn by_id_module_version_takes_precedence_over_the_filter() {
    // The filter names an unknown namespace, but module-version is present so
    // the filter is never resolved.
    let sub = SubscriptionXml::datastore_xpath(5, "operational", &[("x", "urn:unknown")], "/x:y")
        .module_version("ietf-interfaces", None);
    let server = spawn(device_with(5, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 5).await;
    let info = response.subscription_info();
    assert_eq!(models(info), vec![("ietf-interfaces".to_string(), None)]);
    assert!(schema_names(&response).contains("ietf-interfaces"));
    // Unresolvable prefixes are left as they are.
    assert_eq!(
        info.target().datastore_xpath_filter.as_deref(),
        Some("/x:y")
    );
}

#[tokio::test]
async fn by_id_stream_xpath_resolves_modules_by_namespace() {
    let sub = SubscriptionXml::stream_xpath(6, "NETCONF", &[("if", IF_NS)], "/if:interfaces");
    let server = spawn(device_with(6, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 6).await;
    let info = response.subscription_info();
    assert_eq!(
        models(info),
        vec![resolved("ietf-interfaces", "2018-02-20")]
    );
    assert_eq!(info.target().stream.as_deref(), Some("NETCONF"));
    assert_eq!(
        info.target().stream_xpath_filter.as_deref(),
        Some("/if:interfaces"),
        "stream xpath filters are not normalized"
    );
    hit(&response);
}

#[tokio::test]
async fn by_id_datastore_filter_reference_is_resolved_through_filters() {
    let sub = SubscriptionXml::datastore_ref(8, "operational", "IFS");
    let device = device_with(8, &sub).with_filters(
        FiltersXml::new()
            .selection_xpath("IFS", &[("if", IF_NS)], "/if:interfaces")
            .build(),
    );
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 8).await;
    let info = response.subscription_info();
    assert_eq!(
        models(info),
        vec![resolved("ietf-interfaces", "2018-02-20")]
    );
    assert_eq!(
        info.target().datastore_xpath_filter.as_deref(),
        Some("/ietf-interfaces:interfaces")
    );
    assert_eq!(server.device().count(&RpcMatcher::GetFilters), 1);
    hit(&response);
}

#[tokio::test]
async fn by_id_unknown_datastore_filter_reference_fails_without_get_schema() {
    let sub = SubscriptionXml::datastore_ref(8, "operational", "NOPE");
    let device = device_with(8, &sub).with_filters(
        FiltersXml::new()
            .selection_xpath("IFS", &[("if", IF_NS)], "/if:interfaces")
            .build(),
    );
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 8).await, 8);
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
}

#[tokio::test]
async fn characterization_by_id_stream_filter_reference_is_unresolved() {
    // Stream filter references are not resolved, so every subscription using
    // one fails even if the filter exists.
    let sub = SubscriptionXml::stream_ref(9, "NETCONF", "CRIT");
    let device = device_with(9, &sub).with_filters(
        FiltersXml::new()
            .stream_xpath("CRIT", &[("if", IF_NS)], "/if:interfaces")
            .build(),
    );
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 9).await, 9);
    assert_eq!(server.device().count(&RpcMatcher::GetFilters), 0);
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
}

#[tokio::test]
async fn by_id_unknown_declared_namespace_fails_without_get_schema() {
    let sub = SubscriptionXml::datastore_xpath(10, "operational", &[("x", "urn:unknown")], "/x:y");
    let server = spawn(device_with(10, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 10).await, 10);
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
}

#[tokio::test]
async fn by_id_unknown_module_name_prefix_fails_without_get_schema() {
    let sub = SubscriptionXml::datastore_xpath(11, "operational", &[], "/acme:things");
    let server = spawn(device_with(11, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 11).await, 11);
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
}

#[tokio::test]
async fn by_id_prefixless_xpath_fails_without_get_schema() {
    // No prefix, so no target module can be resolved.
    let sub = SubscriptionXml::datastore_xpath(12, "operational", &[], "/interfaces");
    let server = spawn(device_with(12, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 12).await, 12);
    assert_eq!(server.device().count(&RpcMatcher::GetSchema), 0);
}

#[tokio::test]
async fn characterization_by_id_subtree_filters_are_rejected_after_loading() {
    // Subtree filters resolve their modules and the schemas are downloaded,
    // but the subscription target cannot be represented, so all that work is
    // thrown away.
    let sub =
        SubscriptionXml::datastore_subtree(13, "operational", &[("if", IF_NS)], "<if:interfaces/>");
    let server = spawn(device_with(13, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 13).await, 13);
    assert!(server.device().count(&RpcMatcher::GetSchema) > 0);
    // The device work is done before the target is rejected, so the session
    // is still closed gracefully.
    settle(&server).await;
    assert_eq!(server.device().count(&RpcMatcher::CloseSession), 1);

    let sub = SubscriptionXml::stream_subtree(14, "NETCONF", &[("if", IF_NS)], "<if:interfaces/>");
    let server = spawn(device_with(14, &sub)).await;
    let dir = tempfile::tempdir().unwrap();
    assert_by_id_miss(&fetch_by_id(&server, dir.path(), 14).await, 14);
}

#[tokio::test]
async fn by_id_builds_the_subscription_started_info_for_other_shapes() {
    // On-change trigger, XML encoding, stop-time, no purpose: the info built
    // from the device must still equal the one a subscription-started for
    // the same subscription would carry, or the two never share an entry.
    let sub =
        SubscriptionXml::datastore_xpath(2, "operational", &[("if", IF_NS)], "/if:interfaces")
            .on_change(100)
            .xml_encoding()
            .udp_notif()
            .stop_time("2030-01-01T00:00:00Z")
            .module_version("ietf-interfaces", Some("2018-02-20"))
            .yang_library_content_id(ROUTER_CONTENT_ID);
    let server = spawn(device_with(2, &sub)).await;
    let mut expected = interfaces_subscription_info(LOCALHOST, 2);
    expected.update_trigger = Some(UpdateTrigger::OnChange {
        dampening_period: Some(CentiSeconds::new(100)),
        sync_on_start: None,
        excluded_change: None,
    });
    expected.encoding = Some(Encoding::Xml);
    expected.stop_time = Some("2030-01-01T00:00:00Z".parse().unwrap());
    expected.purpose = None;

    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let by_id = yang_schema_actor.by_id(LOCALHOST, 2).await;
    assert_eq!(by_id.subscription_info(), &expected);
    let content_id = hit(&by_id);
    assert_eq!(hit(&yang_schema_actor.by_info(&expected).await), content_id);
    settle(&server).await;
    assert_eq!(server.stats().connections(), 1);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn by_id_rpc_failures_before_loading_are_a_miss() {
    let rpc_error = || Fault::RpcError {
        tag: "operation-failed".into(),
        message: "nope".into(),
    };
    let faults = [
        (RpcMatcher::GetSubscription, rpc_error()),
        (RpcMatcher::GetSubscription, Fault::Disconnect),
        (RpcMatcher::GetFilters, rpc_error()),
        (RpcMatcher::GetFilters, Fault::Disconnect),
    ];
    for (matcher, fault) in faults {
        // A filter reference, so the filters are read too.
        let sub = SubscriptionXml::datastore_ref(8, "operational", "IFS");
        let device = device_with(8, &sub)
            .with_filters(
                FiltersXml::new()
                    .selection_xpath("IFS", &[("if", IF_NS)], "/if:interfaces")
                    .build(),
            )
            .with_fault(FaultRule::always(matcher.clone(), fault.clone()));
        let server = spawn(device).await;
        let dir = tempfile::tempdir().unwrap();
        let response = fetch_by_id(&server, dir.path(), 8).await;
        assert_by_id_miss(&response, 8);
        assert_eq!(server.device().count(&matcher), 1, "{matcher:?} {fault:?}");
        assert_eq!(
            server.device().count(&RpcMatcher::GetSchema),
            0,
            "{matcher:?} {fault:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// connection failures, timeouts and retries
// ---------------------------------------------------------------------------

#[tokio::test]
async fn characterization_wrong_key_is_retried_like_a_transient_failure() {
    // A rejected key cannot succeed on retry, yet it is retried
    // `max_retries` times.
    let server = spawn(interfaces_device(&[1])).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port())
            .key_seed(KEY_SEED + 1)
            .max_retries(2),
        dir.path(),
    );
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let response = yang_schema_actor.by_info(&info).await;
    assert_miss(&response);
    assert_eq!(response.subscription_info(), &info);
    // max_retries = 2: three attempts in total.
    assert_eq!(server.stats().connections(), 3);
    assert_eq!(server.stats().auth_success(), 0);
    assert!(server.stats().auth_rejected() >= 3);
    assert_eq!(server.device().sessions().opened, 0);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn silent_device_hits_the_connect_timeout_on_every_attempt() {
    let device = interfaces_device(&[1]).with_silent_hello();
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port())
            .connect_timeout(Duration::from_millis(300))
            .max_retries(1),
        dir.path(),
    );
    let started = std::time::Instant::now();
    assert_by_id_miss(&yang_schema_actor.by_id(LOCALHOST, 1).await, 1);
    assert!(started.elapsed() >= Duration::from_millis(600));
    assert_eq!(server.stats().connections(), 2);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn transient_failure_is_retried_on_a_new_session() {
    let device = interfaces_device(&[1]).with_fault(FaultRule::times(
        RpcMatcher::GetSubscription,
        Fault::Disconnect,
        1,
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).max_retries(1),
        dir.path(),
    );
    let response = yang_schema_actor.by_id(LOCALHOST, 1).await;
    hit(&response);
    assert_eq!(
        response.subscription_info(),
        &interfaces_subscription_info(LOCALHOST, 1)
    );
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
    assert_eq!(server.device().count(&RpcMatcher::GetSubscription), 2);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn every_attempt_failing_is_a_miss_after_all_retries() {
    let device = interfaces_device(&[1]).with_fault(FaultRule::always(
        RpcMatcher::GetYangLibrary,
        Fault::RpcError {
            tag: "operation-failed".into(),
            message: "busy".into(),
        },
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).max_retries(3),
        dir.path(),
    );
    assert_miss(
        &yang_schema_actor
            .by_info(&interfaces_subscription_info(LOCALHOST, 1))
            .await,
    );
    settle(&server).await;
    assert_eq!(server.stats().connections(), 4);
    assert_eq!(server.device().count(&RpcMatcher::GetYangLibrary), 4);
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn hung_device_is_dropped_after_the_ssh_inactivity_timeout() {
    // The device stops answering mid-load. Nothing bounds the RPC itself;
    // the SSH inactivity timeout (60s in the collector) ends the session.
    let device = interfaces_device(&[]).with_fault(FaultRule::always(
        RpcMatcher::GetSchemaNamed("ietf-interfaces".into()),
        Fault::Hang,
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let inactivity = SHORT_TIMEOUT;
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).inactivity_timeout(inactivity),
        dir.path(),
    );
    let started = std::time::Instant::now();
    assert_miss(
        &yang_schema_actor
            .by_info(&interfaces_subscription_info(LOCALHOST, 1))
            .await,
    );
    assert!(started.elapsed() >= inactivity, "{:?}", started.elapsed());
    settle(&server).await;
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn disconnect_while_loading_schemas_is_a_miss() {
    let device = interfaces_device(&[]).with_fault(FaultRule::always(
        RpcMatcher::GetSchemaNamed("ietf-ip".into()),
        Fault::Disconnect,
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let info = interfaces_subscription_info(LOCALHOST, 1);
    let response = fetch_by_info(&server, dir.path(), &info).await;
    assert_miss(&response);
    assert_eq!(response.subscription_info(), &info);
}

#[tokio::test]
async fn disconnect_while_loading_schemas_is_retried_on_a_new_session() {
    let device = interfaces_device(&[]).with_fault(FaultRule::times(
        RpcMatcher::GetSchemaNamed("ietf-ip".into()),
        Fault::Disconnect,
        1,
    ));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::start(
        &YangSchemaActorConfig::new(server.local_addr().port()).max_retries(1),
        dir.path(),
    );
    let response = yang_schema_actor
        .by_info(&interfaces_subscription_info(LOCALHOST, 1))
        .await;
    hit(&response);
    assert_eq!(schema_names(&response), closure());
    settle(&server).await;
    assert_eq!(server.stats().connections(), 2);
    // Schemas downloaded before the failure are not downloaded again; only
    // the interrupted one is requested twice.
    let requests = server.device().schema_requests();
    assert_eq!(requests.len(), INTERFACES_CLOSURE.len() + 1, "{requests:?}");
    assert_eq!(
        server
            .device()
            .count(&RpcMatcher::GetSchemaNamed("ietf-ip".into())),
        2
    );
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn concurrent_fetch_recovers_when_the_shared_schema_download_fails() {
    // Two fetches overlap and share schema downloads. The session that is
    // downloading `ietf-ip` for both is cut: that fetch fails, the other
    // downloads `ietf-ip` itself and succeeds.
    let (device, gate) = hold_library(interfaces_device(&[]).with_fault(FaultRule::times(
        RpcMatcher::GetSchemaNamed("ietf-ip".into()),
        Fault::Disconnect,
        1,
    )));
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let yang_schema_actor = YangSchemaActor::for_server(&server, dir.path());
    let rx_a = yang_schema_actor
        .by_info_pending(
            &interfaces_subscription_info(LOCALHOST, 1),
            session(LOCALHOST),
        )
        .await;
    let rx_b = yang_schema_actor
        .by_info_pending(
            &interfaces_subscription_info(LOCALHOST, 2),
            session(LOCALHOST),
        )
        .await;
    release_after(&server, &gate, 2).await;
    let responses = [rx_a.answer().await, rx_b.answer().await];
    let hits = responses
        .iter()
        .filter(|r| r.yang_lib_ref().is_some())
        .count();
    assert_eq!(hits, 1, "{responses:?}");
    settle(&server).await;
    assert_eq!(
        server
            .device()
            .count(&RpcMatcher::GetSchemaNamed("ietf-ip".into())),
        2
    );
    yang_schema_actor.shutdown().await;
}

#[tokio::test]
async fn close_session_failures_do_not_fail_the_fetch() {
    let faults = [
        Fault::RpcError {
            tag: "operation-failed".into(),
            message: "nope".into(),
        },
        Fault::Disconnect,
        // Bounded by the connect timeout, which also bounds closing.
        Fault::Hang,
    ];
    for fault in faults {
        let device = interfaces_device(&[])
            .with_fault(FaultRule::always(RpcMatcher::CloseSession, fault.clone()));
        let server = spawn(device).await;
        let dir = tempfile::tempdir().unwrap();
        let yang_schema_actor = YangSchemaActor::start(
            &YangSchemaActorConfig::new(server.local_addr().port()).connect_timeout(SHORT_TIMEOUT),
            dir.path(),
        );
        let response = yang_schema_actor
            .by_info(&interfaces_subscription_info(LOCALHOST, 1))
            .await;
        assert!(response.yang_lib_ref().is_some(), "{fault:?}: {response:?}");
        assert_eq!(schema_names(&response), closure(), "{fault:?}");
        settle(&server).await;
        assert_eq!(
            server.device().count(&RpcMatcher::CloseSession),
            1,
            "{fault:?}"
        );
        yang_schema_actor.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// protocol fidelity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stored_schemas_are_identical_to_what_the_device_sent() {
    // Every schema crosses the wire XML-escaped; the stored text must be
    // byte-for-byte what the device holds.
    let server = spawn(interfaces_device(&[])).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_info(
        &server,
        dir.path(),
        &interfaces_subscription_info(LOCALHOST, 1),
    )
    .await;
    let served = ietf_interfaces_schemas();
    let stored = response.yang_lib_ref().unwrap().load_schemas().unwrap();
    assert_eq!(stored.len(), INTERFACES_CLOSURE.len());
    for (name, text) in &stored {
        let (_, expected) = &served[name.as_ref()];
        assert!(
            text.as_ref() == expected.as_str(),
            "{name}: stored text differs from the device's ({} vs {} bytes)",
            text.len(),
            expected.len()
        );
    }
}

#[tokio::test]
async fn get_schema_requests_the_revision_listed_in_the_yang_library() {
    // The device also has a newer, unlisted revision of `ietf-ip`, which it
    // serves when no `<version>` is given.
    let device = interfaces_device(&[]);
    device.add_schema("ietf-ip", Some("2099-01-01"), "decoy".into());
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_info(
        &server,
        dir.path(),
        &interfaces_subscription_info(LOCALHOST, 1),
    )
    .await;
    let served = ietf_interfaces_schemas();
    for (name, version) in server.device().schema_requests() {
        assert_eq!(version, served[&name].0, "<version> requested for {name}");
    }
    let stored = response.yang_lib_ref().unwrap().load_schemas().unwrap();
    assert_eq!(stored["ietf-ip"].as_ref(), served["ietf-ip"].1.as_str());
}

#[tokio::test]
async fn replies_split_into_many_chunks_are_reassembled() {
    // 61-byte chunks, each in its own write: chunk and SSH packet boundaries
    // fall in the middle of elements, escapes and multi-byte characters.
    let device = interfaces_device(&[1]).with_chunk_size(61);
    let server = spawn(device).await;
    let dir = tempfile::tempdir().unwrap();
    let response = fetch_by_id(&server, dir.path(), 1).await;
    assert_eq!(
        response.subscription_info(),
        &interfaces_subscription_info(LOCALHOST, 1)
    );
    let served = ietf_interfaces_schemas();
    let stored = response.yang_lib_ref().unwrap().load_schemas().unwrap();
    assert_eq!(schema_names(&response), closure());
    for (name, text) in &stored {
        assert!(text.as_ref() == served[name.as_ref()].1.as_str(), "{name}");
    }
}
