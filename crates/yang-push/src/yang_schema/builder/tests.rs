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

use super::*;
use crate::model::notification;
use crate::model::yang_push::subscription::UpdateTrigger;
use crate::model::yang_push::types::CentiSeconds;
use crate::model::yanglib::{Datastore, ModuleSet, Schema};
use netcalyx_netconf_proto::protocol::{NetConfMessage, RpcResponse, WellKnownRpcResponse};

const SN_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";
const YP_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";
const DS_NS: &str = "urn:ietf:params:xml:ns:yang:ietf-datastores";
const ROUTER_CONTENT_ID: &str = "router-content-id";

/// A device answering with canned XML, recording what it was asked.
#[derive(Default)]
struct FakeNetconf {
    /// Content of `<data>` for the YANG Library `<get>`.
    yang_library: String,
    /// Content of `<data>` for any subscription `<get>`.
    subscriptions: String,
    /// Content of `<data>` for the filters `<get>`.
    filters: String,
    /// YANG module texts by name.
    schemas: HashMap<String, String>,
    capabilities: HashSet<Capability>,
    gets: Vec<Box<str>>,
    schema_requests: Vec<(String, Option<String>)>,
}

impl NetconfOps for FakeNetconf {
    type Error = YangLibraryStoreError;

    fn get(
        &mut self,
        filter: Filter,
    ) -> impl Future<Output = Result<Box<str>, Self::Error>> + Send {
        let Filter::Subtree(subtree) = filter else {
            panic!("unexpected filter {filter:?}");
        };
        let reply = if subtree.contains("<yang-library") {
            self.yang_library.clone()
        } else if subtree.contains("<subscriptions") {
            self.subscriptions.clone()
        } else if subtree.contains("<filters") {
            self.filters.clone()
        } else {
            panic!("unexpected subtree filter {subtree}");
        };
        self.gets.push(subtree);
        std::future::ready(Ok(reply.into_boxed_str()))
    }

    fn get_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
    ) -> impl Future<Output = Result<Box<str>, Self::Error>> + Send {
        self.schema_requests
            .push((identifier.to_string(), version.map(str::to_string)));
        let reply = self
            .schemas
            .get(identifier)
            .map(|text| text.clone().into_boxed_str())
            .ok_or_else(|| {
                YangLibraryStoreError::IoError(std::io::Error::other(format!(
                    "no schema {identifier}"
                )))
            });
        std::future::ready(reply)
    }

    fn capabilities(&self) -> &HashSet<Capability> {
        &self.capabilities
    }
}

fn module_xml(name: &str, revision: &str, namespace: &str) -> String {
    format!(
        "<module><name>{name}</name><revision>{revision}</revision><namespace>{namespace}</namespace></module>"
    )
}

fn module_text(name: &str, revision: &str, namespace: &str, imports: &[&str]) -> String {
    let imports = imports
        .iter()
        .map(|import| format!("import {import} {{ prefix {import}; }}"))
        .collect::<String>();
    format!(
        r#"module {name} {{ yang-version 1.1; namespace "{namespace}"; prefix {name}; {imports} revision {revision}; }}"#
    )
}

/// A device with `ex-if`, which imports `ex-types`, and
/// `ietf-subscribed-notifications`, all in the running datastore.
fn device() -> FakeNetconf {
    let modules = [
        ("ex-if", "2020-01-01", "urn:example:if", &["ex-types"][..]),
        ("ex-types", "2020-01-01", "urn:example:types", &[][..]),
        (
            "ietf-subscribed-notifications",
            "2019-09-09",
            SN_NS,
            &[][..],
        ),
    ];
    let module_set = modules
        .iter()
        .map(|(name, revision, ns, _)| module_xml(name, revision, ns))
        .collect::<String>();
    FakeNetconf {
        yang_library: format!(
            r#"<yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library"><module-set><name>all</name>{module_set}</module-set><schema><name>complete</name><module-set>all</module-set></schema><datastore><name xmlns:ds="{DS_NS}">ds:running</name><schema>complete</schema></datastore><content-id>{ROUTER_CONTENT_ID}</content-id></yang-library>"#
        ),
        schemas: modules
            .iter()
            .map(|(name, revision, ns, imports)| {
                (name.to_string(), module_text(name, revision, ns, imports))
            })
            .collect(),
        ..Default::default()
    }
}

fn peer_ip() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

fn interfaces_info(id: SubscriptionId) -> SubscriptionInfo {
    SubscriptionInfo::new(
        peer_ip(),
        id,
        notification::Target::new_datastore(
            "ds:running".to_string(),
            either::Right("/ex-if:interfaces".to_string()),
        ),
        None,
        None,
        None,
        None,
        None,
        Box::new([YangPushModuleVersion::new(
            "ex-if".into(),
            Some("2020-01-01".into()),
            None,
        )]),
        ROUTER_CONTENT_ID.to_string(),
    )
}

fn names(schemas: &HashMap<Box<str>, Box<str>>) -> Vec<&str> {
    let mut names = schemas.keys().map(AsRef::as_ref).collect::<Vec<_>>();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn test_get_yang_library_decodes_the_get_reply() {
    let mut device = device();
    let mut builder = YangSchemaBuilder::new(&mut device, peer_ip(), YangModuleCache::new());

    let yang_lib = builder.get_yang_library().await.unwrap();

    assert_eq!(yang_lib.content_id(), ROUTER_CONTENT_ID);
    let module = yang_lib
        .find_module_by_datastore_and_ns(&DatastoreName::Running, "urn:example:if")
        .expect("ex-if in the running datastore");
    assert_eq!(module.name(), "ex-if");
    assert_eq!(module.revision(), Some("2020-01-01"));
}

#[tokio::test]
async fn test_get_yang_library_with_prefix_declared_on_rpc_reply() {
    // The `ds` prefix of `ds:running` is declared on <rpc-reply>, outside
    // the <data> content handed to the builder.
    let reply = format!(
        r#"<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ds="{DS_NS}" message-id="1"><data><yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library"><module-set><name>all</name>{}</module-set><schema><name>complete</name><module-set>all</module-set></schema><datastore><name>ds:running</name><schema>complete</schema></datastore><content-id>{ROUTER_CONTENT_ID}</content-id></yang-library></data></rpc-reply>"#,
        module_xml("ex-if", "2020-01-01", "urn:example:if"),
    );
    let mut parser = XmlParser::new(NsReader::from_str(&reply)).unwrap();
    let NetConfMessage::RpcReply(reply) = NetConfMessage::xml_deserialize(&mut parser).unwrap()
    else {
        panic!("not an <rpc-reply>");
    };
    let Some(RpcResponse::WellKnown(WellKnownRpcResponse::Data(data))) = reply.reply().responses()
    else {
        panic!("no <data> in {reply:?}");
    };
    let mut device = FakeNetconf {
        yang_library: data.to_string(),
        ..Default::default()
    };

    let yang_lib = YangSchemaBuilder::new(&mut device, peer_ip(), YangModuleCache::new())
        .get_yang_library()
        .await
        .unwrap();

    assert!(
        yang_lib
            .find_module_by_datastore_and_ns(&DatastoreName::Running, "urn:example:if")
            .is_some()
    );
}

#[tokio::test]
async fn test_build_by_info_loads_the_dependency_closure() {
    let mut device = device();
    let info = interfaces_info(1);

    let (built_info, yang_lib, schemas) =
        YangSchemaBuilder::new(&mut device, peer_ip(), YangModuleCache::new())
            .build(BuildRequest::ByInfo(Box::new(info.clone())))
            .await
            .unwrap();

    assert_eq!(built_info, info);
    assert_eq!(
        names(&schemas),
        ["ex-if", "ex-types", "ietf-subscribed-notifications"]
    );
    assert!(yang_lib.find_module("ex-types").is_some());
    assert_eq!(device.gets.len(), 1, "only the YANG Library is read");
}

#[tokio::test]
async fn test_build_reuses_modules_from_the_shared_cache() {
    let module_cache = YangModuleCache::new();
    let mut first = device();
    YangSchemaBuilder::new(&mut first, peer_ip(), module_cache.clone())
        .build(BuildRequest::ByInfo(Box::new(interfaces_info(1))))
        .await
        .unwrap();
    let mut second = device();

    let (_, _, schemas) = YangSchemaBuilder::new(&mut second, peer_ip(), module_cache)
        .build(BuildRequest::ByInfo(Box::new(interfaces_info(2))))
        .await
        .unwrap();

    assert_eq!(first.schema_requests.len(), 3);
    assert_eq!(second.schema_requests, []);
    assert_eq!(schemas.len(), 3);
}

#[tokio::test]
async fn test_build_by_id_resolves_filter_reference_and_normalizes_xpath() {
    let mut device = device();
    device.subscriptions = format!(
        r#"<subscriptions xmlns="{SN_NS}"><subscription><id>7</id><datastore xmlns="{YP_NS}" xmlns:ds="{DS_NS}">ds:running</datastore><selection-filter-ref xmlns="{YP_NS}">f1</selection-filter-ref><periodic xmlns="{YP_NS}"><period>100</period></periodic></subscription></subscriptions>"#
    );
    device.filters = format!(
        r#"<filters xmlns="{SN_NS}"><selection-filter xmlns="{YP_NS}"><filter-id>f1</filter-id><datastore-xpath-filter xmlns:i="urn:example:if">/i:interfaces</datastore-xpath-filter></selection-filter></filters>"#
    );

    let (info, _, schemas) = YangSchemaBuilder::new(&mut device, peer_ip(), YangModuleCache::new())
        .build(BuildRequest::ById {
            peer_ip: peer_ip(),
            subscription_id: 7,
        })
        .await
        .unwrap();

    assert_eq!(info.peer_ip(), peer_ip());
    assert_eq!(info.id(), 7);
    assert_eq!(info.content_id(), ROUTER_CONTENT_ID);
    assert_eq!(
        info.target(),
        &notification::Target::new_datastore(
            "ietf-datastores:running".to_string(),
            either::Right("/ex-if:interfaces".to_string()),
        )
    );
    assert_eq!(
        info.update_trigger(),
        Some(&UpdateTrigger::Periodic {
            period: Some(CentiSeconds::new(100)),
            anchor_time: None,
        })
    );
    assert_eq!(
        info.models(),
        [YangPushModuleVersion::new(
            "ex-if".into(),
            Some("2020-01-01".into()),
            None
        )]
    );
    assert_eq!(
        names(&schemas),
        ["ex-if", "ex-types", "ietf-subscribed-notifications"]
    );
}

#[tokio::test]
async fn test_build_by_id_error_is_keyed_by_peer_and_id() {
    // A device without the subscription answers with an empty `<data/>`.
    let mut device = device();

    let err = YangSchemaBuilder::new(&mut device, peer_ip(), YangModuleCache::new())
        .build(BuildRequest::ById {
            peer_ip: peer_ip(),
            subscription_id: 7,
        })
        .await
        .expect_err("missing subscription");

    assert_eq!(err.0, SubscriptionInfo::new_empty(peer_ip(), 7));
    assert!(
        matches!(err.1, YangLibraryStoreError::ParsingError(_)),
        "{:?}",
        err.1
    );
    assert!(device.schema_requests.is_empty());
}

#[tokio::test]
async fn test_build_by_info_unknown_module_is_a_dependency_error() {
    let mut device = device();
    let mut info = interfaces_info(1);
    info.models = Box::new([YangPushModuleVersion::new("unknown".into(), None, None)]);

    let err = YangSchemaBuilder::new(&mut device, peer_ip(), YangModuleCache::new())
        .build(BuildRequest::ByInfo(Box::new(info.clone())))
        .await
        .expect_err("unknown module");

    assert_eq!(err.0, info);
    assert!(
        matches!(
            err.1,
            YangLibraryStoreError::DependencyError(DependencyError::ModuleNotFound { .. })
        ),
        "{:?}",
        err.1
    );
}

#[test]
fn test_modules_to_load_adds_subscribed_notifications_once() {
    let models = [YangPushModuleVersion::new(
        "ietf-interfaces".into(),
        Some("2018-02-20".into()),
        None,
    )];
    assert_eq!(
        modules_to_load(&models),
        ["ietf-interfaces", "ietf-subscribed-notifications"]
    );

    let models = [YangPushModuleVersion::new(
        "ietf-subscribed-notifications".into(),
        None,
        None,
    )];
    assert_eq!(modules_to_load(&models), ["ietf-subscribed-notifications"]);
}

/// A single-datastore, single-module-set YANG Library fixture.
/// `modules` are `(name, namespace)` pairs.
fn make_yang_library(ds_name: DatastoreName, modules: &[(&str, &str)]) -> YangLibrary {
    let modules = modules
        .iter()
        .map(|(name, ns)| {
            Module::new(
                (*name).into(),
                None,
                (*ns).into(),
                Box::new([]),
                Box::new([]),
                Box::new([]),
                Box::new([]),
                Box::new([]),
            )
        })
        .collect();
    YangLibrary::new(
        "test-content-id".into(),
        vec![ModuleSet::new("modules".into(), modules, vec![])],
        vec![Schema::new("schema".into(), Box::new(["modules".into()]))],
        vec![Datastore::new(ds_name, "schema".into())],
    )
}

fn xpath_filter(namespaces: &[(&str, &str)], path: &str) -> DatastoreXPathFilter {
    DatastoreXPathFilter {
        namespaces: namespaces
            .iter()
            .map(|(p, ns)| ((*p).into(), (*ns).into()))
            .collect(),
        path: path.into(),
    }
}

/// Two datastores, each with its own schema/module-set pinning a
/// different revision of the same module name.
fn make_multi_datastore_yang_library() -> YangLibrary {
    let module = |revision: &str| {
        Module::new(
            "foo-mod".into(),
            Some(revision.into()),
            "urn:example:foo".into(),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
            Box::new([]),
        )
    };
    YangLibrary::new(
        "test-content-id".into(),
        vec![
            ModuleSet::new("operational-set".into(), vec![module("2020-01-01")], vec![]),
            ModuleSet::new("running-set".into(), vec![module("2023-01-01")], vec![]),
        ],
        vec![
            Schema::new("op-schema".into(), Box::new(["operational-set".into()])),
            Schema::new("run-schema".into(), Box::new(["running-set".into()])),
        ],
        vec![
            Datastore::new(DatastoreName::Operational, "op-schema".into()),
            Datastore::new(DatastoreName::Running, "run-schema".into()),
        ],
    )
}

#[test]
fn test_resolve_by_namespaces_resolves_each_namespace_to_a_module() {
    let yang_lib = make_yang_library(
        DatastoreName::Running,
        &[("if-mod", "urn:example:interfaces")],
    );
    let namespaces: Box<[(Box<str>, Box<str>)]> =
        Box::new([("if".into(), "urn:example:interfaces".into())]);

    let result = resolve_by_namespaces(&yang_lib, &DatastoreName::Running, &namespaces)
        .expect("namespace should resolve to a module");

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].name(), "if-mod");
}

#[test]
fn test_resolve_by_namespaces_dedups_same_module_seen_twice() {
    // Two distinct namespace bindings resolving to the same module must
    // only appear once in the result (push_module dedup).
    let yang_lib = make_yang_library(
        DatastoreName::Running,
        &[("if-mod", "urn:example:interfaces")],
    );
    let namespaces: Box<[(Box<str>, Box<str>)]> = Box::new([
        ("a".into(), "urn:example:interfaces".into()),
        ("b".into(), "urn:example:interfaces".into()),
    ]);

    let result = resolve_by_namespaces(&yang_lib, &DatastoreName::Running, &namespaces)
        .expect("namespaces should resolve");

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].name(), "if-mod");
}

#[test]
fn test_resolve_by_namespaces_unknown_namespace_is_a_hard_error() {
    let yang_lib = make_yang_library(DatastoreName::Running, &[]);
    let namespaces: Box<[(Box<str>, Box<str>)]> =
        Box::new([("if".into(), "urn:example:unknown".into())]);

    let err = resolve_by_namespaces(&yang_lib, &DatastoreName::Running, &namespaces)
        .expect_err("unknown namespace must not resolve");

    assert!(matches!(
        err,
        YangLibraryStoreError::ModuleNamespaceNotFound { .. }
    ));
}

/// Cisco IOS-XR style: no `xmlns` binding declared, prefix equals the
/// YANG module name directly (RFC 8641 base XPath context).
#[test]
fn test_resolve_by_xpath_falls_back_to_module_name_when_undeclared() {
    let yang_lib = make_yang_library(
        DatastoreName::Running,
        &[(
            "Cisco-IOS-XR-procmem-oper",
            "urn:cisco:params:xml:ns:yang:procmem-oper",
        )],
    );
    let filter = xpath_filter(
        &[],
        "/Cisco-IOS-XR-procmem-oper:processes-memory/nodes/node",
    );

    let result = resolve_by_xpath(&yang_lib, &DatastoreName::Running, &filter)
        .expect("undeclared prefix should resolve as a module name");

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].name(), "Cisco-IOS-XR-procmem-oper");
}

/// The module-name fallback must scope its lookup to the target
/// datastore, the same as the declared-namespace path does — not return
/// whichever module-set happens to be first in the library. Regression
/// test for a module name present, at different revisions, in two
/// datastores' module sets.
#[test]
fn test_resolve_by_xpath_module_name_fallback_is_scoped_by_datastore() {
    let yang_lib = make_multi_datastore_yang_library();
    let filter = xpath_filter(&[], "/foo-mod:thing");

    let result = resolve_by_xpath(&yang_lib, &DatastoreName::Running, &filter)
        .expect("module name should resolve within the running datastore");

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].name(), "foo-mod");
    assert_eq!(result[0].revision(), Some("2023-01-01"));
}

/// Huawei style: `xmlns` binding declared on the filter takes precedence
/// over treating the prefix as a module name.
#[test]
fn test_resolve_by_xpath_prefers_declared_namespace_binding() {
    let yang_lib = make_yang_library(
        DatastoreName::Running,
        &[("huawei-devm", "urn:huawei:yang:huawei-devm")],
    );
    let filter = xpath_filter(
        &[("devm", "urn:huawei:yang:huawei-devm")],
        "/devm:devm/devm:chassis",
    );

    let result = resolve_by_xpath(&yang_lib, &DatastoreName::Running, &filter)
        .expect("declared xmlns binding should resolve the module");

    assert_eq!(result.len(), 1);
    assert_eq!(result[0].name(), "huawei-devm");
}

/// `hw-hwt` appears only inside the predicate literal, never as a
/// node-name prefix; its module must still resolve into the fetch list.
#[test]
fn test_resolve_by_xpath_resolves_module_referenced_only_in_predicate_literal() {
    let yang_lib = make_yang_library(
        DatastoreName::Operational,
        &[
            ("ietf-hardware", "urn:ietf:params:xml:ns:yang:ietf-hardware"),
            ("huawei-hardware", "urn:huawei:yang:huawei-hardware"),
            (
                "huawei-hardware-types",
                "urn:huawei:yang:huawei-hardware-types",
            ),
            (
                "bbf-hardware-transceivers",
                "urn:bbf:yang:bbf-hardware-transceivers",
            ),
        ],
    );
    let filter = xpath_filter(
        &[
            ("hw", "urn:ietf:params:xml:ns:yang:ietf-hardware"),
            ("hw-hw", "urn:huawei:yang:huawei-hardware"),
            ("hw-hwt", "urn:huawei:yang:huawei-hardware-types"),
            ("bbf-hw-xcvr", "urn:bbf:yang:bbf-hardware-transceivers"),
        ],
        "/hw:hardware/hw:component[hw-hw:sub-class='hw-hwt:ethernetCsmacd-xcvr-link']/bbf-hw-xcvr:transceiver-link",
    );

    let mut result = resolve_by_xpath(&yang_lib, &DatastoreName::Operational, &filter)
        .expect("all modules, including the predicate-literal one, should resolve")
        .into_iter()
        .map(|m| m.name().to_string())
        .collect::<Vec<_>>();
    result.sort_unstable();

    assert_eq!(
        result,
        vec![
            "bbf-hardware-transceivers",
            "huawei-hardware",
            "huawei-hardware-types",
            "ietf-hardware",
        ]
    );
}

/// A literal that merely looks like a QName (e.g. an interface name
/// `'ge:0'`) but has no declared `xmlns` binding must not be treated as
/// a required module, or resolution fails just because no `ge` module
/// exists.
#[test]
fn test_resolve_by_xpath_ignores_undeclared_literal_shaped_value() {
    let yang_lib = make_yang_library(
        DatastoreName::Operational,
        &[(
            "ietf-interfaces",
            "urn:ietf:params:xml:ns:yang:ietf-interfaces",
        )],
    );
    let filter = xpath_filter(
        &[("if", "urn:ietf:params:xml:ns:yang:ietf-interfaces")],
        "/if:interfaces/if:interface[if:name='ge:0']",
    );

    let result = resolve_by_xpath(&yang_lib, &DatastoreName::Operational, &filter)
        .expect("undeclared literal-shaped value must not fail resolution")
        .into_iter()
        .map(|m| m.name().to_string())
        .collect::<Vec<_>>();

    assert_eq!(result, vec!["ietf-interfaces"]);
}

#[test]
fn test_resolve_by_xpath_multiple_distinct_prefixes_resolve_independently() {
    let yang_lib = make_yang_library(
        DatastoreName::Running,
        &[
            ("if-mod", "urn:example:interfaces"),
            ("rt-mod", "urn:example:routing"),
        ],
    );
    let filter = xpath_filter(
        &[
            ("if", "urn:example:interfaces"),
            ("rt", "urn:example:routing"),
        ],
        "/if:interfaces/if:interface | /rt:routing/rt:ribs",
    );

    let mut result = resolve_by_xpath(&yang_lib, &DatastoreName::Running, &filter)
        .expect("both prefixes should resolve")
        .into_iter()
        .map(|m| m.name().to_string())
        .collect::<Vec<_>>();
    result.sort_unstable();

    assert_eq!(result, vec!["if-mod", "rt-mod"]);
}

#[test]
fn test_resolve_by_xpath_declared_namespace_not_in_library_is_a_hard_error() {
    let yang_lib = make_yang_library(DatastoreName::Running, &[]);
    let filter = xpath_filter(&[("devm", "urn:huawei:yang:huawei-devm")], "/devm:devm");

    let err = resolve_by_xpath(&yang_lib, &DatastoreName::Running, &filter)
        .expect_err("declared namespace missing from library must fail");

    assert!(matches!(
        err,
        YangLibraryStoreError::ModuleNamespaceNotFound { .. }
    ));
}

#[test]
fn test_resolve_by_xpath_undeclared_prefix_not_a_module_name_is_a_hard_error() {
    let yang_lib = make_yang_library(DatastoreName::Running, &[]);
    let filter = xpath_filter(&[], "/bogus:interfaces");

    let err = resolve_by_xpath(&yang_lib, &DatastoreName::Running, &filter)
        .expect_err("prefix with no binding and no matching module must fail");

    assert!(matches!(
        err,
        YangLibraryStoreError::ModulePrefixNotFound(ref p) if p.as_ref() == "bogus"
    ));
}
