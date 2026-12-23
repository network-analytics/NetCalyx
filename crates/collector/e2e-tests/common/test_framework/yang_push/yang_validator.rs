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

use anyhow::{Context as _, Result, anyhow};
use netcalyx_netconf_proto::yanglib::{
    Datastore, DatastoreName, Module, ModuleSet, Schema, Submodule, YangLibrary,
};
use netcalyx_netconf_proto::yangparser::extract_yang_metadata;
use netcalyx_yang_push::yang_schema::store::{SubscriptionInfo, YangLibraryReference};
use rdkafka::Message;
use rdkafka::message::{BorrowedMessage, Headers};
use schema_registry_client::rest::schema_registry_client::{Client, SchemaRegistryClient};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use yang5::context::Context;
use yang5::data::{DataFormat, DataParserFlags, DataValidationFlags};

struct SchemaMetadata {
    name: String,
    namespace: Option<String>,
    revision: Option<String>,
    features: Vec<String>,
    is_submodule_of: Option<String>,
}

pub(super) struct YangContextCache {
    contexts: HashMap<i32, Context>,
}

impl YangContextCache {
    pub(super) fn new() -> Self {
        Self {
            contexts: HashMap::new(),
        }
    }

    async fn get_or_create(
        &mut self,
        schema_id: i32,
        sr_client: &SchemaRegistryClient,
        cache_root_path: &Path,
        subscription_info: &SubscriptionInfo,
    ) -> Result<&Context> {
        if self.contexts.contains_key(&schema_id) {
            return Ok(&self.contexts[&schema_id]);
        }

        let mut schemas_ids = HashSet::new();
        let mut schemas = HashMap::new();
        let mut metadata_map = HashMap::new();

        fetch_schema_recursively(
            sr_client,
            None,
            schema_id,
            &mut schemas_ids,
            &mut schemas,
            &mut metadata_map,
        )
        .await?;

        let yang_lib_ref = build_yang_library_and_save(
            schema_id,
            schemas,
            metadata_map,
            cache_root_path,
            subscription_info,
        )?;
        let search_dir = yang_lib_ref.search_dir();
        let yang_ctx = Context::new_from_yang_library_file(
            &yang_lib_ref.yang_library_path(),
            DataFormat::XML,
            &search_dir.as_path(),
            yang5::context::ContextFlags::empty(),
        )?;

        self.contexts.insert(schema_id, yang_ctx);
        Ok(&self.contexts[&schema_id])
    }
}

pub(super) async fn validate_message(
    borrowed_message: &BorrowedMessage<'_>,
    schema_registry_url: &str,
    cache_root_path: &Path,
    anydata_strict_validation: bool,
    yang_ctx_cache: &mut YangContextCache,
) -> Result<()> {
    let schema_id = borrowed_message
        .headers()
        .and_then(|headers| {
            headers.iter().find_map(|header| {
                if header.key == "schema-id" {
                    header
                        .value
                        .and_then(|value| std::str::from_utf8(value).ok())
                        .and_then(|value| value.parse::<i32>().ok())
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| anyhow!("Kafka record has no valid schema-id header"))?;
    let payload = borrowed_message
        .payload()
        .ok_or_else(|| anyhow!("Kafka record has no payload"))?;

    let sr_config = schema_registry_client::rest::client_config::ClientConfig::new(vec![
        schema_registry_url.to_owned(),
    ]);
    let sr_client = SchemaRegistryClient::new(sr_config);
    let subscription_info =
        SubscriptionInfo::new_empty(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);
    let yang_ctx = yang_ctx_cache
        .get_or_create(schema_id, &sr_client, cache_root_path, &subscription_info)
        .await
        .with_context(|| format!("failed to create YANG context for schema ID {schema_id}"))?;

    let mut parser_flags = DataParserFlags::STRICT;
    if anydata_strict_validation {
        parser_flags |= DataParserFlags::ANYDATA_STRICT;
    }
    yang5::data::DataTree::parse_string(
        yang_ctx,
        payload,
        DataFormat::JSON,
        parser_flags,
        DataValidationFlags::PRESENT,
    )
    .with_context(|| {
        format!(
            "YANG validation failed for partition {} offset {} (schema ID {})",
            borrowed_message.partition(),
            borrowed_message.offset(),
            schema_id
        )
    })?;
    Ok(())
}

/// Recursively fetch a schema and all its references from Schema Registry
fn fetch_schema_recursively<'a>(
    client: &'a SchemaRegistryClient,
    schema_subject: Option<&'a str>,
    schema_id: i32,
    visited: &'a mut HashSet<i32>,
    schemas: &'a mut HashMap<Box<str>, Box<str>>,
    metadata_map: &'a mut HashMap<Box<str>, SchemaMetadata>,
) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
    Box::pin(async move {
        if !visited.insert(schema_id) {
            return Ok(());
        }

        let schema = client
            .get_by_subject_and_id(schema_subject, schema_id, None)
            .await?;
        let sr_features = schema
            .metadata
            .as_ref()
            .and_then(|m| m.tags.as_ref())
            .and_then(|tags| tags.get("features"))
            .cloned()
            .unwrap_or_default();

        let yang_metadata = match extract_yang_metadata(&schema.schema) {
            Ok(yang_module_metadata) => SchemaMetadata {
                name: yang_module_metadata.name,
                namespace: yang_module_metadata.namespace,
                revision: yang_module_metadata.revision,
                features: sr_features,
                is_submodule_of: yang_module_metadata.is_submodule_of,
            },
            Err(_) => {
                let fallback_name = schema_subject
                    .and_then(|subject| subject.rsplit('.').next())
                    .unwrap_or("unknown-schema-name")
                    .to_owned();
                SchemaMetadata {
                    name: fallback_name,
                    namespace: None,
                    revision: None,
                    features: sr_features,
                    is_submodule_of: None,
                }
            }
        };

        let module_name = yang_metadata.name.clone();
        schemas.insert(module_name.clone().into(), schema.schema.into());
        metadata_map.insert(module_name.into(), yang_metadata);

        if let Some(references) = &schema.references {
            for reference in references {
                if let (Some(ref_subject), Some(ref_version)) =
                    (&reference.subject, reference.version)
                {
                    let ref_schema = client
                        .get_version(ref_subject, ref_version, false, None)
                        .await?;
                    if let Some(ref_id) = ref_schema.id {
                        fetch_schema_recursively(
                            client,
                            Some(ref_subject),
                            ref_id,
                            visited,
                            schemas,
                            metadata_map,
                        )
                        .await?;
                    }
                }
            }
        }
        Ok(())
    })
}

fn build_yang_library_and_save(
    schema_id: i32,
    schemas: HashMap<Box<str>, Box<str>>,
    metadata_map: HashMap<Box<str>, SchemaMetadata>,
    cache_root_path: &Path,
    subscription_info: &SubscriptionInfo,
) -> Result<YangLibraryReference> {
    let mut modules_metadata = HashMap::new();
    let mut submodules_metadata = HashMap::new();
    for (name, metadata) in metadata_map {
        if metadata.is_submodule_of.is_some() {
            submodules_metadata.insert(name, metadata);
        } else {
            modules_metadata.insert(name, metadata);
        }
    }

    let mut modules = Vec::new();

    for (name, metadata) in &modules_metadata {
        let module_submodules: Vec<Submodule> = submodules_metadata
            .iter()
            .filter(|(_, sub_meta)| {
                sub_meta
                    .is_submodule_of
                    .as_ref()
                    .map(|parent| parent.as_str() == name.as_ref())
                    .unwrap_or(false)
            })
            .map(|(sub_name, sub_meta)| {
                Submodule::new(
                    sub_name.clone(),
                    sub_meta.revision.as_ref().map(|s| s.as_str().into()),
                    Box::new([]),
                )
            })
            .collect();

        let module = Module::new(
            name.clone(),
            metadata.revision.as_ref().map(|s| s.as_str().into()),
            metadata
                .namespace
                .as_ref()
                .map(|s| s.as_str().into())
                .unwrap_or_else(|| format!("urn:unknown:{name}").into()),
            metadata
                .features
                .iter()
                .map(|f| f.as_str().into())
                .collect::<Vec<Box<str>>>()
                .into_boxed_slice(),
            Box::new([]),
            module_submodules.into_boxed_slice(),
            Box::new([]),
            Box::new([]),
        );

        modules.push(module);
    }

    let module_set_name: Box<str> = "schema-registry-modules".into();
    let module_set = ModuleSet::new(module_set_name.clone(), modules, vec![]);
    let schema_name: Box<str> = "schema-registry-schema".into();
    let schema = Schema::new(schema_name.clone(), Box::new([module_set_name]));
    let datastore = Datastore::new(DatastoreName::Operational, schema_name);
    let content_id: Box<str> = format!("schema-id-{schema_id}").into();
    let yang_library = YangLibrary::new(
        content_id.clone(),
        vec![module_set],
        vec![schema],
        vec![datastore],
    );
    let yang_lib_ref_path = cache_root_path.join(content_id.as_ref());

    if yang_lib_ref_path.exists() {
        for entry in std::fs::read_dir(&yang_lib_ref_path)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                std::fs::remove_dir_all(&path)?;
            } else {
                std::fs::remove_file(&path)?;
            }
        }
    }

    let yang_lib_ref = YangLibraryReference::save_to_disk(
        yang_lib_ref_path,
        &yang_library,
        schemas,
        std::slice::from_ref(subscription_info),
    )?;

    Ok(yang_lib_ref)
}
