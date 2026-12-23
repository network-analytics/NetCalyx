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

//! Builds the YANG Library and schemas a subscription needs, by asking a
//! device.
//!
//! The builder decides *what* to ask and *what the answer means*: it reads
//! the subscription (when only its id is known), reads the device YANG
//! Library, resolves the target modules, walks their dependencies and fetches
//! every schema. It talks to the device only through [`NetconfOps`], so it
//! knows nothing about SSH sessions, timeouts or retries.
//!
//! - [`NetconfOps`]: the NETCONF operations the builder needs
//! - [`YangSchemaBuilder`]: the builder itself
//! - [`BuildRequest`]: what to build, by subscription info or by id

use crate::model::yang_push::SUBSCRIBED_NOTIFICATIONS_NS;
use crate::model::yang_push::filters::{
    DatastoreFilterSpec, DatastoreXPathFilter, Filters, StreamSelectionFilterObjects,
};
use crate::model::yang_push::subscription::{
    DatastoreSelectionFilterObjects, Subscription, Target, YangPushModuleVersion,
};
use crate::model::yang_push::types::SubscriptionId;
use crate::model::yanglib::{
    BackwardCompatibilityChecker, DatastoreName, DependencyError, ImportOnlyModule, Module,
    ModuleSetBuilder, PermissiveVersionChecker, Submodule, YANG_LIBRARY_AUGMENTED_BY_MODULE,
    YangLibrary,
};
use crate::model::yangparser::extract_yang_dependencies;
use crate::yang_schema::store::{SubscriptionInfo, YangLibraryStoreError};
use crate::yang_schema::yang_module_cache::{ModuleFetch, YangModuleCache};
use netcalyx_netconf_proto::capabilities::Capability;
use netcalyx_netconf_proto::client::{NetConfSshClient, NetConfSshClientError};
use netcalyx_netconf_proto::protocol::Filter;
use netcalyx_netconf_proto::xml_utils::{ParsingError, XmlDeserialize, XmlParser};
use quick_xml::NsReader;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, error, info, trace, warn};

/// Subtree filter of the `<get>` that reads the device YANG Library.
const YANG_LIBRARY_FILTER: &str = r#"<yang-library xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library">
                    </yang-library>
                    <modules-state xmlns="urn:ietf:params:xml:ns:yang:ietf-yang-library">
                    </modules-state>"#;

/// Subtree filter of the `<get>` that reads the YANG-Push filters configured
/// on the device.
const YANG_PUSH_FILTERS_FILTER: &str =
    r#"<filters xmlns="urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications" />"#;

/// The subscription info, YANG Library and schemas built for a request, or
/// the error keyed by [`BuildRequest::key`].
pub type BuildResult = Result<
    (SubscriptionInfo, YangLibrary, HashMap<Box<str>, Box<str>>),
    Box<(SubscriptionInfo, YangLibraryStoreError)>,
>;

/// The NETCONF operations the builder needs from a device. Replies are
/// returned as raw XML or text; the builder decodes them.
pub trait NetconfOps {
    type Error: Into<YangLibraryStoreError>;

    /// `<get>` with `filter`, returning the content of `<data>`.
    fn get(&mut self, filter: Filter)
    -> impl Future<Output = Result<Box<str>, Self::Error>> + Send;

    /// `<get-schema>` in YANG format, returning the schema text.
    fn get_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
    ) -> impl Future<Output = Result<Box<str>, Self::Error>> + Send;

    /// Capabilities the device announced in its `<hello>`.
    fn capabilities(&self) -> &HashSet<Capability>;
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> NetconfOps for NetConfSshClient<T> {
    type Error = NetConfSshClientError;

    fn get(
        &mut self,
        filter: Filter,
    ) -> impl Future<Output = Result<Box<str>, Self::Error>> + Send {
        NetConfSshClient::get(self, filter)
    }

    fn get_schema(
        &mut self,
        identifier: &str,
        version: Option<&str>,
    ) -> impl Future<Output = Result<Box<str>, Self::Error>> + Send {
        NetConfSshClient::get_schema(self, identifier, version)
    }

    fn capabilities(&self) -> &HashSet<Capability> {
        self.peer_caps()
    }
}

/// What to build.
#[derive(Debug, Clone)]
pub enum BuildRequest {
    /// The subscription is known (e.g. from a subscription-started
    /// notification), only its modules are loaded from the device.
    ByInfo(Box<SubscriptionInfo>),
    /// Only the subscription id is known: the subscription is read from the
    /// device first, then its modules are loaded.
    ById {
        peer_ip: IpAddr,
        subscription_id: SubscriptionId,
    },
}

impl BuildRequest {
    pub fn peer_ip(&self) -> IpAddr {
        match self {
            Self::ByInfo(info) => info.peer_ip(),
            Self::ById { peer_ip, .. } => *peer_ip,
        }
    }

    pub fn subscription_id(&self) -> SubscriptionId {
        match self {
            Self::ByInfo(info) => info.id(),
            Self::ById {
                subscription_id, ..
            } => *subscription_id,
        }
    }

    /// The key errors are reported under: the subscription info, or an empty
    /// one with the peer and subscription id when only the id is known.
    pub fn key(&self) -> SubscriptionInfo {
        match self {
            Self::ByInfo(info) => info.as_ref().clone(),
            Self::ById {
                peer_ip,
                subscription_id,
            } => SubscriptionInfo::new_empty(*peer_ip, *subscription_id),
        }
    }
}

/// Builds the YANG Library and schemas of a subscription from one device.
pub struct YangSchemaBuilder<'a, C> {
    netconf: &'a mut C,
    peer_ip: IpAddr,
    /// Shared across devices, see [`YangSchemaBuilder::get_yang_module`].
    module_cache: YangModuleCache,
    /// Whether the subscription modules have been loaded from the device.
    modules_loaded: bool,
}

impl<'a, C: NetconfOps + Send> YangSchemaBuilder<'a, C> {
    pub fn new(netconf: &'a mut C, peer_ip: IpAddr, module_cache: YangModuleCache) -> Self {
        Self {
            netconf,
            peer_ip,
            module_cache,
            modules_loaded: false,
        }
    }

    /// Whether [`Self::build`] got as far as loading the subscription modules
    /// from the device. After that the build only works on what it already
    /// read, so the session is done with even if the build then fails.
    pub fn modules_loaded(&self) -> bool {
        self.modules_loaded
    }

    /// Build the subscription info, YANG Library and schemas for `request`.
    ///
    /// When only the subscription id is known, the subscription is read from
    /// the device first to resolve its target modules; both requests then
    /// load the modules the same way.
    pub async fn build(&mut self, request: BuildRequest) -> BuildResult {
        let key = request.key();
        self.build_inner(request)
            .await
            .map_err(|err| Box::new((key, err)))
    }

    async fn build_inner(
        &mut self,
        request: BuildRequest,
    ) -> Result<(SubscriptionInfo, YangLibrary, HashMap<Box<str>, Box<str>>), YangLibraryStoreError>
    {
        let (subscription_info, yang_lib, schemas) = match request {
            BuildRequest::ByInfo(subscription_info) => {
                let (yang_lib, schemas) = self
                    .load_subscription_modules(subscription_info.id(), subscription_info.models())
                    .await?;
                (*subscription_info, yang_lib, schemas)
            }
            BuildRequest::ById {
                subscription_id, ..
            } => {
                let subscription = self
                    .get_yang_push_subscription_by_id(subscription_id)
                    .await?;
                let router_yang_library = self.get_yang_library().await?;
                let modules = self.resolve_target_modules(
                    subscription_id,
                    &subscription,
                    &router_yang_library,
                )?;
                let (yang_lib, schemas) = self
                    .load_subscription_modules(subscription_id, &modules)
                    .await?;
                let subscription_info = self.subscription_info(
                    subscription_id,
                    subscription,
                    &router_yang_library,
                    modules,
                )?;
                (subscription_info, yang_lib, schemas)
            }
        };
        info!(
            peer_ip=%self.peer_ip,
            subscription_id=subscription_info.id(),
            router_content_id=subscription_info.content_id(),
            target=%subscription_info.target(),
            stored_content_id=yang_lib.content_id(),
            schema_count=schemas.len(),
            "YANG Library fetched from device",
        );
        Ok((subscription_info, yang_lib, schemas))
    }

    /// Load `models` and their dependencies from the device, together with
    /// `ietf-subscribed-notifications`.
    async fn load_subscription_modules(
        &mut self,
        subscription_id: SubscriptionId,
        models: &[YangPushModuleVersion],
    ) -> Result<(YangLibrary, HashMap<Box<str>, Box<str>>), YangLibraryStoreError> {
        let module_names = modules_to_load(models);
        debug!(
            peer_ip=%self.peer_ip,
            subscription_id,
            module_names=?module_names,
            "final module list requested from device for subscription",
        );
        let loaded = self
            .load_from_modules(&module_names, &PermissiveVersionChecker)
            .await?;
        self.modules_loaded = true;
        Ok(loaded)
    }

    /// The target modules of `subscription`: its `module-version` when the
    /// device reports it, otherwise the modules its filter refers to in the
    /// device YANG Library.
    fn resolve_target_modules(
        &self,
        subscription_id: SubscriptionId,
        subscription: &Subscription,
        router_yang_library: &YangLibrary,
    ) -> Result<Vec<YangPushModuleVersion>, YangLibraryStoreError> {
        let modules = if let Some(modules) = &subscription.module_version {
            debug!(
                peer_ip=%self.peer_ip,
                subscription_id,
                module_count = modules.len(),
                "device reported module-version for subscription, using it to resolve target modules",
            );
            modules.clone().to_vec()
        } else {
            let (ds_name, modules) = match &subscription.target {
                Target::Stream(stream_target) => match &stream_target.filter {
                    StreamSelectionFilterObjects::ByReference(name) => {
                        // references are resolved when reading the
                        // subscription, if we reach this point, there must be
                        // a misconfigured router
                        error!(
                            %name,
                            subscription_id,
                            "stream selection filter reached builder unresolved by reference, likely a misconfigured router",
                        );
                        return Err(YangLibraryStoreError::UnresolvedFilterReference(
                            name.clone(),
                        ));
                    }
                    StreamSelectionFilterObjects::WithInSubscription(filter) => {
                        let ds_name = DatastoreName::Running;
                        let modules = resolve_by_namespaces(
                            router_yang_library,
                            &ds_name,
                            filter.namespaces(),
                        )?;
                        (ds_name, modules)
                    }
                },
                Target::Datastore(datastore_target) => match &datastore_target.selection {
                    DatastoreSelectionFilterObjects::ByReference(name) => {
                        error!(
                            %name,
                            subscription_id,
                            "datastore selection filter reached builder unresolved by reference, likely a misconfigured router",
                        );
                        return Err(YangLibraryStoreError::UnresolvedFilterReference(
                            name.clone(),
                        ));
                    }
                    DatastoreSelectionFilterObjects::WithInSubscription(filter) => {
                        let ds_name = datastore_target.datastore.clone();
                        let modules = match filter {
                            DatastoreFilterSpec::Xpath(xpath) => {
                                resolve_by_xpath(router_yang_library, &ds_name, xpath)?
                            }
                            DatastoreFilterSpec::Subtree(subtree) => resolve_by_namespaces(
                                router_yang_library,
                                &ds_name,
                                &subtree.namespaces,
                            )?,
                        };
                        (ds_name, modules)
                    }
                },
            };
            if modules.is_empty() {
                error!(
                    peer_ip=%self.peer_ip,
                    subscription_id,
                    %ds_name,
                    "no target modules could be resolved from subscription filter",
                );
                return Err(YangLibraryStoreError::NoTargetModulesResolved {
                    subscription_id,
                    datastore: ds_name.to_string().into_boxed_str(),
                });
            }
            debug!(
                peer_ip=%self.peer_ip,
                subscription_id,
                %ds_name,
                modules = ?modules.iter().map(|m| m.name()).collect::<Vec<_>>(),
                "resolved target modules from subscription filter",
            );
            modules
        };
        Ok(modules)
    }

    /// Build the [`SubscriptionInfo`] of `subscription` read from the device,
    /// keyed by the device YANG Library content-id.
    fn subscription_info(
        &self,
        subscription_id: SubscriptionId,
        mut subscription: Subscription,
        router_yang_library: &YangLibrary,
        modules: Vec<YangPushModuleVersion>,
    ) -> Result<SubscriptionInfo, YangLibraryStoreError> {
        // Normalize the target xpath filter to the canonical module-name,
        // prefix-on-change form so the downstream pipeline sees one encoding
        // regardless of how the device reported it (xmlns-declared prefixes vs
        // module-name base context).
        if let Target::Datastore(datastore_target) = &mut subscription.target
            && let DatastoreSelectionFilterObjects::WithInSubscription(DatastoreFilterSpec::Xpath(
                xpath,
            )) = &mut datastore_target.selection
        {
            match xpath.normalize_path(|uri| {
                router_yang_library
                    .find_module_by_datastore_and_ns(&datastore_target.datastore, uri)
                    .map(|m| m.name().into())
            }) {
                Some(normalized) => {
                    if normalized.as_str() != xpath.path.as_ref() {
                        debug!(
                            subscription_id,
                            from = %xpath.path,
                            to = %normalized,
                            "normalized target xpath filter",
                        );
                    }
                    xpath.path = normalized.into_boxed_str();
                    xpath.namespaces = Box::new([]);
                }
                None => warn!(
                    subscription_id,
                    path = %xpath.path,
                    "could not normalize target xpath filter, keeping original",
                ),
            }
        }
        let subscription_target = subscription.target.try_into().map_err(|err| {
            YangLibraryStoreError::InvalidSubscriptionTarget(format!("{err}").into_boxed_str())
        })?;
        Ok(SubscriptionInfo::new(
            self.peer_ip,
            subscription_id,
            subscription_target,
            subscription.stop_time,
            subscription.transport,
            subscription.encoding,
            subscription.purpose,
            subscription.update_trigger,
            modules.into_boxed_slice(),
            router_yang_library.content_id().to_string(),
        ))
    }

    /// Get the YANG Library of the device.
    pub async fn get_yang_library(&mut self) -> Result<Arc<YangLibrary>, YangLibraryStoreError> {
        let data = self
            .netconf
            .get(Filter::Subtree(YANG_LIBRARY_FILTER.into()))
            .await
            .map_err(Into::into)?;
        let mut parser = xml_parser(&data)?;
        Ok(Arc::new(YangLibrary::xml_deserialize(&mut parser)?))
    }

    /// Fetch a YANG module from the device via the NETCONF `get-schema` RPC,
    /// consulting the shared module cache first.
    ///
    /// Caching requires a `version`: the shared cache is keyed by
    /// `(name, revision)`, so only modules that carry a revision are cached.
    /// When `version` is `Some`, a cache hit skips the RPC entirely and a miss
    /// populates the cache for all future calls.  When `version` is `None` the
    /// module is fetched straight from the device on every call, bypassing the
    /// cache.
    ///
    /// Concurrent fetches of the same `(name, revision)` across devices are
    /// de-duplicated via [`YangModuleCache::begin_fetch`]: only one builder
    /// (the leader) issues the RPC while the others await its result. This is
    /// sound because a given `(name, revision)` identifies stable content
    /// regardless of which device served it ([RFC 7950] §11).
    ///
    /// [RFC 7950]: https://www.rfc-editor.org/rfc/rfc7950
    pub async fn get_yang_module(
        &mut self,
        name: &str,
        version: Option<&str>,
    ) -> Result<Arc<str>, YangLibraryStoreError> {
        // Unversioned modules are never cached; fetch straight from the device.
        let Some(version) = version else {
            return self.fetch_module(name, None).await;
        };

        // `module_cache` is a cheap-to-clone handle; clone it so the fetch
        // below can borrow `&mut self` without conflicting with the
        // cache borrow.
        let cache = self.module_cache.clone();
        loop {
            match cache.begin_fetch(name, version) {
                ModuleFetch::Cached(cached) => {
                    trace!(
                        "[{}] yang module cache hit for `{name}` revision {version}",
                        self.peer_ip
                    );
                    return Ok(cached);
                }
                ModuleFetch::Wait(waiter) => {
                    trace!(
                        "[{}] awaiting in-flight fetch for `{name}` revision {version}",
                        self.peer_ip
                    );
                    if let Some(text) = waiter.wait().await {
                        return Ok(text);
                    }
                    // The leader failed; retry — we become a new leader or
                    // waiter.
                    debug!(
                        "[{}] leader fetch for `{name}` revision {version} failed, retrying",
                        self.peer_ip
                    );
                }
                ModuleFetch::Lead(lease) => {
                    // We are the leader: perform the RPC.
                    // On success publish the text to waiters;
                    // on error the lease drops, freeing them.
                    let text = self.fetch_module(name, Some(version)).await?;
                    lease.fulfil(Arc::clone(&text));
                    return Ok(text);
                }
            }
        }
    }

    /// Get `(name, version)` from the device, without touching the cache.
    async fn fetch_module(
        &mut self,
        name: &str,
        version: Option<&str>,
    ) -> Result<Arc<str>, YangLibraryStoreError> {
        let schema = self
            .netconf
            .get_schema(name, version)
            .await
            .map_err(Into::into)?;
        Ok(Arc::from(schema))
    }

    /// Recursively load the dependency graph from a list of seed YANG modules,
    /// then load all the dependencies from the device, including the
    /// imports/include and modules that deviate or augment any of the modules
    /// in the dependency graph.
    ///
    /// The returned library omits `augmented-by` entries and the
    /// `ietf-yang-library-augmentedby` module.
    pub async fn load_from_modules(
        &mut self,
        seed: &[&str],
        checker: &(impl BackwardCompatibilityChecker + Sync),
    ) -> Result<(YangLibrary, HashMap<Box<str>, Box<str>>), YangLibraryStoreError> {
        let default_name: Box<str> = "ALL".into();

        let mut builder = ModuleSetBuilder::new(default_name.clone());
        let mut to_process: VecDeque<ModuleType> = VecDeque::new();
        let mut visited: HashSet<String> = HashSet::new();

        // Get YANG Library once
        let yang_lib = self.get_yang_library().await?;

        // Add seed modules to the process queue
        for name in seed {
            if let Some(module) = yang_lib.find_module(name) {
                to_process.push_back(ModuleType::Full(module.clone()));
            } else if let Some(module) = yang_lib.find_import_module(name) {
                for module in module {
                    to_process.push_back(ModuleType::ImportOnly(module.clone()));
                }
            } else {
                Err(YangLibraryStoreError::DependencyError(
                    DependencyError::ModuleNotFound {
                        module_name: (*name).into(),
                    },
                ))?;
            }
        }

        // Process modules breadth-first
        while let Some(module) = to_process.pop_front() {
            // Skip if already processed
            if visited.contains(module.name()) {
                continue;
            }
            visited.insert(module.name().to_string());

            // Fetch the YANG schema
            let schema = self
                .get_yang_module(module.name(), module.revision())
                .await?;
            // Parse dependencies from schema
            let deps = extract_yang_dependencies(&schema).map_err(|error| {
                YangLibraryStoreError::YangSchemaParsingError {
                    name: module.name().into(),
                    error: error.into_boxed_str(),
                }
            })?;

            // Add imports
            for import in &deps.imports {
                if let Some(dep_module) = yang_lib.find_module(&import.module_name) {
                    if !visited.contains(dep_module.name()) {
                        to_process.push_back(ModuleType::Full(dep_module.clone()));
                    }
                } else if let Some(dep_modules) = yang_lib.find_import_module(&import.module_name) {
                    for dep_module in dep_modules {
                        if !visited.contains(dep_module.name()) {
                            to_process.push_back(ModuleType::ImportOnly(dep_module.clone()));
                        }
                    }
                } else {
                    warn!(
                        peer = %self.peer_ip,
                        module = module.name(),
                        import = import.module_name,
                        import_revision = ?import.revision_date,
                        "imported module not found in YANG Library, skipping it"
                    );
                }
            }

            // Add includes
            for include in &deps.includes {
                if let Some(dep_module) = yang_lib.find_module(&include.submodule_name) {
                    if !visited.contains(dep_module.name()) {
                        to_process.push_back(ModuleType::Full(dep_module.clone()));
                    }
                } else if let Some(dep_module) = yang_lib.find_submodule(&include.submodule_name) {
                    if visited.contains(dep_module.name()) {
                        continue;
                    }
                    if matches!(module, ModuleType::Full(_))
                        || matches!(module, ModuleType::FullSubmodule(_, _))
                    {
                        to_process.push_back(ModuleType::FullSubmodule(
                            module.name().into(),
                            dep_module.clone(),
                        ));
                    } else {
                        to_process.push_back(ModuleType::ImportOnlySubmodule(
                            module.name().into(),
                            dep_module.clone(),
                        ));
                    }
                } else {
                    warn!(
                        peer = %self.peer_ip,
                        module = module.name(),
                        include = include.submodule_name,
                        include_revision = ?include.revision_date,
                        "included submodule not found in YANG Library, skipping it"
                    );
                }
            }

            // Add deviations
            for deviation_name in module.deviations() {
                if let Some(dev_module) = yang_lib.find_module(deviation_name)
                    && !visited.contains(dev_module.name())
                {
                    to_process.push_back(ModuleType::Full(dev_module.clone()));
                }
            }

            // Add augmentations
            for augmentation_name in module.augmented_by() {
                // `YANG_LIBRARY_AUGMENTED_BY_MODULE` describes yang-library
                // data,  not needed to validate instance data
                if augmentation_name.as_ref() == YANG_LIBRARY_AUGMENTED_BY_MODULE {
                    continue;
                }
                if let Some(augmented_by) = yang_lib.find_module(augmentation_name)
                    && !visited.contains(augmented_by.name())
                {
                    to_process.push_back(ModuleType::Full(augmented_by.clone()));
                }
            }
            match module {
                ModuleType::Full(module) => {
                    // augmented-by is only used above to discover modules,
                    // but is not needed for libyang context loading:
                    // dropping it keeps the library loadable regardless of
                    // libyang's built-in augmentedby revision.
                    builder
                        .add_module(
                            module.without_augmented_by(),
                            Box::from(schema.as_ref()),
                            checker,
                        )
                        .map_err(YangLibraryStoreError::DependencyError)?;
                }
                ModuleType::FullSubmodule(module_name, submodule) => {
                    builder
                        .add_submodule_for_module(
                            module_name.as_ref(),
                            submodule,
                            Box::from(schema.as_ref()),
                            checker,
                        )
                        .map_err(YangLibraryStoreError::DependencyError)?;
                }
                ModuleType::ImportOnly(module) => {
                    builder
                        .add_import_only_module(module, Box::from(schema.as_ref()), checker)
                        .map_err(YangLibraryStoreError::DependencyError)?;
                }
                ModuleType::ImportOnlySubmodule(module_name, submodule) => {
                    builder
                        .add_submodule_for_import_only_module(
                            module_name.as_ref(),
                            submodule,
                            Box::from(schema.as_ref()),
                            checker,
                        )
                        .map_err(YangLibraryStoreError::DependencyError)?;
                }
            }
        }

        let (yang_lib, schemas) = builder.build_yang_lib();
        Ok((yang_lib, schemas))
    }

    pub async fn get_yang_push_filters(&mut self) -> Result<Filters, YangLibraryStoreError> {
        debug!(
            "[{}] Requesting YANG-Push filters from the device",
            self.peer_ip
        );
        let data = self
            .netconf
            .get(Filter::Subtree(YANG_PUSH_FILTERS_FILTER.into()))
            .await
            .map_err(Into::into)?;
        let mut parser = xml_parser(&data)?;
        let filters = Filters::xml_deserialize(&mut parser)?;
        trace!("[{}] Parsed filters: {filters:?}", self.peer_ip);
        Ok(filters)
    }

    /// Read subscription `id` from the device. A datastore target selected by
    /// reference is replaced by the referenced filter.
    pub async fn get_yang_push_subscription_by_id(
        &mut self,
        id: SubscriptionId,
    ) -> Result<Subscription, YangLibraryStoreError> {
        debug!(
            "[{}] Requesting YANG-Push subscription by id `{id}`",
            self.peer_ip
        );
        let data = self
            .netconf
            .get(Filter::Subtree(
                format!(
                    r#"<subscriptions xmlns="urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications">
                  <subscription>
                    <id>{id}</id>
                  </subscription>
                </subscriptions>"#
                )
                .into(),
            ))
            .await
            .map_err(Into::into)?;
        // Parse the response streams if any returned, filters if any
        // returned and then the subscription details
        let mut parser = xml_parser(&data)?;
        if !parser.is_tag(Some(SUBSCRIBED_NOTIFICATIONS_NS), "subscriptions") {
            return Err(YangLibraryStoreError::ParsingError(
                ParsingError::WrongToken {
                    expecting: "subscriptions".to_string(),
                    found: parser.peek().clone().into_owned(),
                },
            ));
        }
        parser.open(Some(SUBSCRIBED_NOTIFICATIONS_NS), "subscriptions")?;
        let mut subscription = Subscription::xml_deserialize(&mut parser)?;
        trace!(
            "[{}] Parsed subscription {id} before target-by-reference resolution: {subscription:?}",
            self.peer_ip
        );
        if let Target::Datastore(datastore_target) = &mut subscription.target
            && let DatastoreSelectionFilterObjects::ByReference(name) = &datastore_target.selection
        {
            let filters = self.get_yang_push_filters().await?;
            if let Some(target_filter) = filters.selection_filters.get(name).cloned() {
                debug!(
                    "[{}] Replacing target by reference {name} for subscription {id} to be by value {:?}",
                    self.peer_ip, target_filter.filter_spec
                );
                datastore_target.selection =
                    DatastoreSelectionFilterObjects::WithInSubscription(target_filter.filter_spec);
            }
        }
        parser.close()?;
        trace!(
            "[{}] Final subscription {id}: target={:?} module_version={:?} yang_library_content_id={:?}",
            self.peer_ip,
            subscription.target,
            subscription.module_version,
            subscription.yang_library_content_id
        );
        Ok(subscription)
    }
}

/// Parser over the raw content of a `<data>` reply.
fn xml_parser(data: &str) -> Result<XmlParser<'_, &[u8]>, ParsingError> {
    let mut reader = NsReader::from_str(data);
    reader.config_mut().trim_text(true);
    XmlParser::new(reader)
}

/// Names of the modules to load from the device for a subscription: its
/// target modules plus `ietf-subscribed-notifications`, needed to validate
/// the subscription lifecycle notifications themselves.
///
/// `ietf-subscribed-notifications` is kept out of `SubscriptionInfo::models` on
/// purpose, so the info is built identically whether it comes from a
/// subscription-started notification or a NETCONF fetch by subscription id (it
/// is used as a lookup key).
fn modules_to_load(models: &[YangPushModuleVersion]) -> Vec<&str> {
    let mut module_names = models.iter().map(|x| x.name()).collect::<Vec<_>>();
    if !module_names.contains(&"ietf-subscribed-notifications") {
        module_names.push("ietf-subscribed-notifications");
    }
    module_names
}

/// Append `module` to `modules` as a [`YangPushModuleVersion`], skipping it if
/// a module with the same name is already present.
fn push_module(modules: &mut Vec<YangPushModuleVersion>, module: &Module) {
    if modules.iter().any(|m| m.name() == module.name()) {
        return;
    }
    modules.push(YangPushModuleVersion::new(
        module.name().into(),
        module.revision().map(|x| x.into()),
        None,
    ));
}

/// Resolve every module referenced by a namespace binding against the device
/// YANG Library. Used for subtree filters and stream filters, where modules
/// are identified by the root element namespace.
fn resolve_by_namespaces(
    router_yang_library: &YangLibrary,
    ds_name: &DatastoreName,
    namespaces: &[(Box<str>, Box<str>)],
) -> Result<Vec<YangPushModuleVersion>, YangLibraryStoreError> {
    let mut ret = Vec::with_capacity(namespaces.len());
    for (_prefix, namespace) in namespaces {
        let module = router_yang_library
            .find_module_by_datastore_and_ns(ds_name, namespace)
            .ok_or_else(|| {
                error!(
                    %namespace,
                    %ds_name,
                    "target module not found in device YANG Library by namespace",
                );
                YangLibraryStoreError::ModuleNamespaceNotFound {
                    namespace: namespace.clone(),
                    datastore: ds_name.to_string().into_boxed_str(),
                }
            })?;
        trace!(namespace=%namespace, module=%module.name(), "resolved target module by namespace");
        push_module(&mut ret, module);
    }
    Ok(ret)
}

/// Resolve xpath-filter modules per the RFC 8641 XPath context for
/// `datastore-xpath-filter`: prefixes declared via `xmlns` take precedence
/// (e.g. Huawei), otherwise the prefix is the YANG module name from the
/// server's base context (e.g. Cisco IOS-XR). Both are conformant; we try the
/// declared binding first, then the module name.
fn resolve_by_xpath(
    router_yang_library: &YangLibrary,
    ds_name: &DatastoreName,
    xpath: &DatastoreXPathFilter,
) -> Result<Vec<YangPushModuleVersion>, YangLibraryStoreError> {
    let declared: HashMap<&str, &str> = xpath
        .namespaces
        .iter()
        .map(|(prefix, ns)| (prefix.as_ref(), ns.as_ref()))
        .collect();
    let mut ret = Vec::new();
    let prefixes = xpath.path_prefixes();
    trace!(
        %ds_name,
        path = %xpath.path,
        ?prefixes,
        declared_prefixes = declared.len(),
        "resolving target modules from xpath filter",
    );
    for prefix in prefixes {
        let module = if let Some(namespace) = declared.get(prefix.as_str()) {
            router_yang_library
                .find_module_by_datastore_and_ns(ds_name, namespace)
                .ok_or_else(|| {
                    error!(
                        %prefix,
                        namespace,
                        %ds_name,
                        "target module not found for declared xpath prefix namespace",
                    );
                    YangLibraryStoreError::ModuleNamespaceNotFound {
                        namespace: (*namespace).into(),
                        datastore: ds_name.to_string().into_boxed_str(),
                    }
                })?
        } else {
            // No xmlns binding: per RFC 8641 the prefix is the YANG module
            // name in the server's base XPath context.
            debug!(
                %prefix,
                "xpath prefix has no declared namespace binding, resolving it as a module name",
            );
            router_yang_library
                .find_module_by_datastore_and_name(ds_name, &prefix)
                .ok_or_else(|| {
                    error!(
                        %prefix,
                        "target module not found when resolving xpath prefix as a module name",
                    );
                    YangLibraryStoreError::ModulePrefixNotFound(prefix.clone().into_boxed_str())
                })?
        };
        trace!(%prefix, module=%module.name(), "resolved target module from xpath prefix");
        push_module(&mut ret, module);
    }
    Ok(ret)
}

#[derive(Debug, Eq, PartialEq, Clone)]
enum ModuleType {
    Full(Module),
    FullSubmodule(Box<str>, Submodule),
    ImportOnly(ImportOnlyModule),
    ImportOnlySubmodule(Box<str>, Submodule),
}

impl ModuleType {
    const fn name(&self) -> &str {
        match self {
            ModuleType::Full(module) => module.name(),
            ModuleType::FullSubmodule(_, submodule) => submodule.name(),
            ModuleType::ImportOnly(module) => module.name(),
            ModuleType::ImportOnlySubmodule(_, submodule) => submodule.name(),
        }
    }

    fn revision(&self) -> Option<&str> {
        match self {
            ModuleType::Full(module) => module.revision(),
            ModuleType::FullSubmodule(_, submodule) => submodule.revision(),
            ModuleType::ImportOnly(module) => module.revision(),
            ModuleType::ImportOnlySubmodule(_, submodule) => submodule.revision(),
        }
    }

    const fn deviations(&self) -> &[Box<str>] {
        match self {
            ModuleType::Full(module) => module.deviations(),
            ModuleType::FullSubmodule(_, _) => &[],
            ModuleType::ImportOnly(_) => &[],
            ModuleType::ImportOnlySubmodule(_, _) => &[],
        }
    }

    const fn augmented_by(&self) -> &[Box<str>] {
        match self {
            ModuleType::Full(module) => module.augmented_by(),
            ModuleType::FullSubmodule(_, _) => &[],
            ModuleType::ImportOnly(_) => &[],
            ModuleType::ImportOnlySubmodule(_, _) => &[],
        }
    }
}

#[cfg(test)]
mod tests;
