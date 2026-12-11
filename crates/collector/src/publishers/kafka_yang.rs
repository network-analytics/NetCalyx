// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2025-present The NetGauze Authors.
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

//! NetCalyx YANG-based Kafka Publisher
//!
//! This module provides functionality for publishing JSON messages to Apache
//! Kafka with support for YANG schema registration to Confluent Schema
//! Registry.
//!
//! # Overview
//!
//! The YANG Kafka publisher consists of several key components:
//!
//! - `YangConverter`: A trait that defines how to convert input data to
//!   YANG-compliant JSON
//! - `KafkaConfig`: Configuration for Kafka connection and YANG schema settings
//! - `KafkaYangPublisherActor`: The main actor that handles message publishing
//! - `KafkaYangPublisherActorHandle`: A handle for controlling the publisher
//!   actor
use crate::publishers::LoggingProducerContext;
use ipnet::IpNet;
use netcalyx_yang_push::model::yang_push::types::SubscriptionId;
use netcalyx_yang_push::model::yanglib::{
    DependencyError, PermissiveVersionChecker, SchemaLoadingError, YangLibrary,
};
use netcalyx_yang_push::yang_schema::actor::YangSchemaLookupCommand;
use netcalyx_yang_push::yang_schema::store::{
    SubscriptionInfo, YangLibraryReference, YangLibraryStoreError,
};
use netcalyx_yang_push::{
    ContentId, OTL_YANG_PUSH_SUBSCRIPTION_ID_KEY, OTL_YANG_PUSH_SUBSCRIPTION_ROUTER_CONTENT_ID_KEY,
    OTL_YANG_PUSH_SUBSCRIPTION_TARGET_KEY,
};
use petgraph::visit::EdgeRef;
use rdkafka::config::{ClientConfig, FromClientConfigAndContext};
use rdkafka::error::{KafkaError, RDKafkaErrorCode};
use rdkafka::message::{Header, OwnedHeaders};
use rdkafka::producer::{BaseRecord, Producer, ThreadedProducer};
use schema_registry_client::rest::models::RegisteredSchema;
use schema_registry_client::rest::schema_registry_client::{Client, SchemaRegistryClient};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use strum::VariantNames;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, trace, warn};

/// Maximum polling interval when Kafka message queue is full
const MAX_POLLING_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum interval between two missing content ID warnings for the same
/// subscription
const MISSING_CONTENT_ID_WARN_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Rate limits a warning per key: a key is allowed to warn once per
/// `interval`.
///
/// Entries older than `interval` are pruned whenever a warning is emitted, so
/// keys that stop warning (e.g. a subscription that went away) don't
/// accumulate.
#[derive(Debug)]
struct WarnThrottle<K> {
    interval: Duration,
    last_warned: HashMap<K, Instant>,
}

impl<K: Eq + std::hash::Hash> WarnThrottle<K> {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_warned: HashMap::new(),
        }
    }

    /// Returns `true` if `key` hasn't warned within the last `interval`, and
    /// records `now` as its last warning time in that case
    fn should_warn(&mut self, key: K, now: Instant) -> bool {
        if let Some(&last) = self.last_warned.get(&key)
            && now.saturating_duration_since(last) < self.interval
        {
            return false;
        }
        let interval = self.interval;
        self.last_warned
            .retain(|_, last| now.saturating_duration_since(*last) < interval);
        self.last_warned.insert(key, now);
        true
    }

    /// Forget `key`, so its next warning is emitted immediately
    fn clear(&mut self, key: &K) {
        if !self.last_warned.is_empty() {
            self.last_warned.remove(key);
        }
    }
}

// --- config ---

/// Trait for converting input data to YANG-compliant JSON format
pub trait YangConverter<T, E: std::error::Error> {
    /// Get optional subject prefix for schema registry
    fn subject_prefix(&self) -> Option<&str>;

    /// Get root schema name (e.g. ietf-telemetry-message)
    fn root_schema_name(&self) -> &str;

    /// Get the default YANG library to be used for messages without a
    /// content_id.
    ///
    /// If none is returned, then the message will be sent to Kafka without a
    /// schema
    fn default_yang_lib(&self) -> Option<&YangLibraryReference>;

    /// Get a YANG library for to extend the schema from the router with.
    ///
    /// If none is returned, then the message from the router is not extended
    /// with any schema
    fn extension_yang_lib_ref(&self) -> Option<&YangLibraryReference>;

    // Get ContentId from the input message
    fn content_id(&self, input: &T) -> Option<ContentId>;

    /// Extract a key from the input message for Kafka partitioning
    fn get_key(&self, input: &T) -> Option<serde_json::Value>;

    /// Serialize the input data to YANG-compliant JSON
    fn serialize_json(&self, input: T) -> Result<Vec<u8>, E>;

    /// Get the [SubscriptionInfo] of a given message
    fn subscription_info(&self, input: &T) -> SubscriptionInfo;
}

/// Configuration for the Kafka YANG publisher
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KafkaConfig<C>
where
    C: Serialize,
{
    /// Target Kafka topic for publishing messages
    pub topic: String,

    /// Key/Value producer configs are defined in librdkafka
    pub producer_config: HashMap<String, String>,

    /// Unique identifier for this writer instance
    pub writer_id: String,

    /// URL of the Confluent Schema Registry
    pub schema_registry_url: String,

    /// YANG converter implementation
    pub yang_converter: C,
}

// --- telemetry ---

/// Build OTel tags (peer address + subscription context) for schema
/// lookup metrics
fn subscription_info_tags(subscription_info: &SubscriptionInfo) -> Vec<opentelemetry::KeyValue> {
    vec![
        opentelemetry::KeyValue::new(
            "network.peer.address",
            subscription_info.peer_ip().to_string(),
        ),
        opentelemetry::KeyValue::new(
            OTL_YANG_PUSH_SUBSCRIPTION_ID_KEY,
            opentelemetry::Value::I64(subscription_info.id().into()),
        ),
        opentelemetry::KeyValue::new(
            OTL_YANG_PUSH_SUBSCRIPTION_TARGET_KEY,
            format!("{}", subscription_info.target()),
        ),
        opentelemetry::KeyValue::new(
            OTL_YANG_PUSH_SUBSCRIPTION_ROUTER_CONTENT_ID_KEY,
            subscription_info.content_id().to_string(),
        ),
    ]
}

// Attribute key shared by the `schema_registration_errors` and
// `schema_fallbacks` counters.
const REASON_KEY: &str = "reason";

/// Attribute values for the `reason` key on the `schema_registration_errors`
/// counter.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum_macros::VariantNames, strum_macros::IntoStaticStr,
)]
#[strum(serialize_all = "snake_case")]
enum SchemaRegistrationErrorReason {
    YangSchemaLookupSendFailed,
    LoadSchemasFailed,
    YangLibraryFailed,
    ModuleSetBuilderFailed,
    ExtendYangLibFailed,
    RegisterSchemaFailed,
    MissingSchemaId,
}

/// Attribute values for the `reason` key on the `schema_fallbacks` counter.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum_macros::VariantNames, strum_macros::IntoStaticStr,
)]
#[strum(serialize_all = "snake_case")]
enum SchemaFallbackReason {
    NoContentIdWithDefault,
    NoContentIdNoDefault,
    NotFoundInYangSchemaStore,
    YangSchemaChannelClosed,
    YangSchemaLookupTimeout,
    YangSchemaLookupSendFailed,
}

// Attribute key for the `outcome` tag on the `yang_schema_requests_duration`
// histogram.
const OUTCOME_KEY: &str = "outcome";

/// Attribute values for the `outcome` key on the
/// `yang_schema_requests_duration` histogram.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, strum_macros::VariantNames, strum_macros::IntoStaticStr,
)]
#[strum(serialize_all = "snake_case")]
enum YangSchemaRequestOutcome {
    Success,
    NotFound,
    ChannelClosed,
    Timeout,
}

#[derive(Debug, Clone)]
pub struct KafkaYangPublisherStats {
    received: opentelemetry::metrics::Counter<u64>,
    sent: opentelemetry::metrics::Counter<u64>,
    send_retries: opentelemetry::metrics::Counter<u64>,
    error_decode: opentelemetry::metrics::Counter<u64>,
    error_send: opentelemetry::metrics::Counter<u64>,
    delivered_messages: opentelemetry::metrics::Counter<u64>,
    failed_delivery_messages: opentelemetry::metrics::Counter<u64>,
    schema_id_cache_hits: opentelemetry::metrics::Counter<u64>,
    schema_id_cache_misses: opentelemetry::metrics::Counter<u64>,
    yang_schema_requests_duration: opentelemetry::metrics::Histogram<f64>,
    yang_schema_timeouts: opentelemetry::metrics::Counter<u64>,
    schema_registry_registrations: opentelemetry::metrics::Counter<u64>,
    schema_registration_errors: opentelemetry::metrics::Counter<u64>,
    schema_fallbacks: opentelemetry::metrics::Counter<u64>,
}

impl KafkaYangPublisherStats {
    fn new(meter: opentelemetry::metrics::Meter) -> Self {
        let received = meter
            .u64_counter("netcalyx.collector.kafka.yang.received")
            .with_description("Received messages from upstream producer")
            .build();
        let sent = meter
            .u64_counter("netcalyx.collector.kafka.yang.sent")
            .with_description("Number of messages successfully sent to Kafka")
            .build();
        let send_retries = meter
            .u64_counter("netcalyx.collector.kafka.yang.send.retries")
            .with_description("Number of send retries to Kafka due to full queue in librdkafka")
            .build();
        let error_decode = meter
            .u64_counter("netcalyx.collector.kafka.yang.error_decode")
            .with_description("Error decoding message into YANG")
            .build();
        let error_send = meter
            .u64_counter("netcalyx.collector.kafka.yang.error_send")
            .with_description("Error sending message to Kafka")
            .build();
        let delivered_messages = meter
            .u64_counter("netcalyx.collector.kafka.yang.delivered_messages")
            .with_description("Messages confirmed to be delivered to Kafka")
            .build();
        let failed_delivery_messages = meter
            .u64_counter("netcalyx.collector.kafka.yang.failed_delivery_messages")
            .with_description("Messages failed delivery to Kafka")
            .build();
        let schema_id_cache_hits = meter
            .u64_counter("netcalyx.collector.kafka.yang.schema_id_cache.hits")
            .with_description(
                "Schema ID lookups satisfied from the local in-process schema_id_cache \
                (no round-trip to the YangSchemaActor)",
            )
            .build();
        let schema_id_cache_misses = meter
            .u64_counter("netcalyx.collector.kafka.yang.schema_id_cache.misses")
            .with_description("Schema ID lookups not found in the local schema_id_cache, forwarded to the YangSchemaActor")
            .build();
        let yang_schema_requests_duration = meter
            .f64_histogram("netcalyx.collector.kafka.yang.yang_schema.requests.duration")
            .with_description(format!(
                "Duration of YangSchemaActor round-trip schema lookups, tagged with outcome ({})",
                YangSchemaRequestOutcome::VARIANTS.join(" | ")
            ))
            .with_unit("s")
            .with_boundaries(vec![
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ])
            .build();
        let yang_schema_timeouts = meter
            .u64_counter("netcalyx.collector.kafka.yang.yang_schema.requests.timeouts")
            .with_description("YangSchemaActor round-trip requests that timed out")
            .build();
        let schema_registry_registrations = meter
            .u64_counter("netcalyx.collector.kafka.yang.schema_registry.registrations")
            .with_description(
                "Schemas registered with the Schema Registry, including default/custom \
                schemas at actor startup and on cache-miss lookups",
            )
            .build();
        let schema_registration_errors = meter
            .u64_counter("netcalyx.collector.kafka.yang.schema_registry.registration_errors")
            .with_description(format!(
                "Failures resolving, loading, extending, or registering a schema during a \
                cache-miss lookup, tagged with reason ({})",
                SchemaRegistrationErrorReason::VARIANTS.join(" | ")
            ))
            .build();
        let schema_fallbacks = meter
            .u64_counter("netcalyx.collector.kafka.yang.schema.fallbacks")
            .with_description(format!(
                "Messages that fell back to the default schema or were sent without a \
                schema, tagged with reason ({})",
                SchemaFallbackReason::VARIANTS.join(" | ")
            ))
            .build();
        Self {
            received,
            sent,
            send_retries,
            error_decode,
            error_send,
            delivered_messages,
            failed_delivery_messages,
            schema_id_cache_hits,
            schema_id_cache_misses,
            yang_schema_requests_duration,
            yang_schema_timeouts,
            schema_registry_registrations,
            schema_registration_errors,
            schema_fallbacks,
        }
    }
}

// --- actor ---

#[derive(Debug, strum_macros::Display)]
pub enum KafkaYangPublisherActorError<E: std::error::Error> {
    /// Error communicating with the Kafka brokers
    #[strum(to_string = "KafkaError: {0}")]
    KafkaError(KafkaError),

    /// Serde JSON Error
    #[strum(to_string = "JSON Error: {0}")]
    JsonError(serde_json::Error),

    /// Error receiving incoming messages from input async_channel
    #[strum(to_string = "Error receiving messages from upstream producer")]
    ReceiveErr,

    /// YANG converter error
    #[strum(to_string = "YangConverterError: {0}")]
    YangConverterError(E),

    /// Error sending lookup request to the YANG schema actor
    #[strum(to_string = "YangSchemaLookupError")]
    YangSchemaLookupError,

    /// YANG Library schema construction error
    #[strum(to_string = "YANG Library Schema Construction Error: {0}")]
    YangLibSchemaError(SchemaConstructionError),

    /// Yang Library dependency error
    #[strum(to_string = "YANG Library Dependency Error: {0}")]
    YangLibDependencyError(DependencyError),

    /// Schema Registration Error
    #[strum(to_string = "Schema Registration Error: {0}")]
    SchemaRegistrationError(String),

    /// YANG Library Store Error
    #[strum(to_string = "YANG Library Store Error: {0}")]
    YangLibraryStoreError(YangLibraryStoreError),

    #[strum(to_string = "YANG Library Schema Loading Error: {0}")]
    SchemaLoadingError(SchemaLoadingError),
}

impl<E: std::error::Error> std::error::Error for KafkaYangPublisherActorError<E> {}

impl<E: std::error::Error> From<KafkaError> for KafkaYangPublisherActorError<E> {
    fn from(e: KafkaError) -> Self {
        Self::KafkaError(e)
    }
}

impl<E: std::error::Error> From<async_channel::SendError<YangSchemaLookupCommand>>
    for KafkaYangPublisherActorError<E>
{
    fn from(_e: async_channel::SendError<YangSchemaLookupCommand>) -> Self {
        Self::YangSchemaLookupError
    }
}

impl<E: std::error::Error> From<SchemaConstructionError> for KafkaYangPublisherActorError<E> {
    fn from(e: SchemaConstructionError) -> Self {
        Self::YangLibSchemaError(e)
    }
}

impl<E: std::error::Error> From<DependencyError> for KafkaYangPublisherActorError<E> {
    fn from(e: DependencyError) -> Self {
        Self::YangLibDependencyError(e)
    }
}

impl<E: std::error::Error> From<YangLibraryStoreError> for KafkaYangPublisherActorError<E> {
    fn from(e: YangLibraryStoreError) -> Self {
        Self::YangLibraryStoreError(e)
    }
}

impl<E: std::error::Error> From<SchemaLoadingError> for KafkaYangPublisherActorError<E> {
    fn from(e: SchemaLoadingError) -> Self {
        Self::SchemaLoadingError(e)
    }
}

#[derive(Debug, Clone, Copy)]
enum KafkaYangPublisherActorCommand {
    Shutdown,
}

/// The main actor responsible for publishing messages to Kafka with YANG
/// schemas
///
/// The actor handles:
/// - receiving messages from an async channel
/// - converting messages using the provided YANG converter
/// - publishing messages to Kafka with proper schema headers
/// - handling retries and error conditions
struct KafkaYangPublisherActor<T, E: std::error::Error, C: YangConverter<T, E>>
where
    T: Send + Sync,
    E: Send + Sync,
    C: Send + Sync + Serialize,
{
    cmd_rx: mpsc::Receiver<KafkaYangPublisherActorCommand>,
    config: KafkaConfig<C>,
    producer: ThreadedProducer<LoggingProducerContext>,
    msg_recv: async_channel::Receiver<T>,
    stats: KafkaYangPublisherStats,
    sr_client: SchemaRegistryClient,
    /// The default schema id to be used with messages that do not have a
    /// content_id
    default_schema_id: Option<i32>,
    /// Extended YANG library to extend the schemas from the router with,
    #[allow(clippy::type_complexity)]
    extension_yang_library: Option<(YangLibrary, HashMap<Box<str>, Box<str>>)>,
    /// [ContentId] to schema registry ID mapping cache
    schema_id_cache: HashMap<ContentId, i32>,
    /// Throttles the missing content ID warning per subscription (peer IP,
    /// subscription ID) rather than logging it per message
    missing_content_id_warnings: WarnThrottle<(IpAddr, SubscriptionId)>,
    yang_schema_req_tx: async_channel::Sender<YangSchemaLookupCommand>,
    _phantom: std::marker::PhantomData<(T, E)>,
}

impl<T, E, C> KafkaYangPublisherActor<T, E, C>
where
    T: Send + Sync + 'static,
    E: std::error::Error + Send + Sync + 'static,
    C: YangConverter<T, E> + Send + Sync + Serialize,
{
    /// Create a Kafka producer based on configuration
    fn get_producer(
        stats: &KafkaYangPublisherStats,
        config: &KafkaConfig<C>,
    ) -> Result<ThreadedProducer<LoggingProducerContext>, KafkaYangPublisherActorError<E>> {
        let mut producer_config = ClientConfig::new();
        for (k, v) in &config.producer_config {
            producer_config.set(k.as_str(), v.as_str());
        }
        let producer_context = LoggingProducerContext {
            telemetry_attributes: Box::new([]),
            delivered_messages: stats.delivered_messages.clone(),
            failed_delivery_messages: stats.failed_delivery_messages.clone(),
        };
        match ThreadedProducer::from_config_and_context(&producer_config, producer_context) {
            Ok(p) => Ok(p),
            Err(err) => {
                error!("Failed to create Kafka producer: {err}");
                Err(err)?
            }
        }
    }

    /// Create a new actor instance from configuration
    async fn from_config(
        cmd_rx: mpsc::Receiver<KafkaYangPublisherActorCommand>,
        config: KafkaConfig<C>,
        custom_schemas: HashMap<IpNet, YangLibraryReference>,
        msg_recv: async_channel::Receiver<T>,
        stats: KafkaYangPublisherStats,
        yang_schema_req_tx: async_channel::Sender<YangSchemaLookupCommand>,
    ) -> Result<Self, KafkaYangPublisherActorError<E>> {
        let producer = Self::get_producer(&stats, &config)?;

        // Create the schema registry Client
        let client_conf = schema_registry_client::rest::client_config::ClientConfig::new(vec![
            config.schema_registry_url.clone(),
        ]);
        let sr_client = SchemaRegistryClient::new(client_conf);

        // Load and register provided default schema
        let default_schema_id =
            if let Some(default_yang_lib_ref) = config.yang_converter.default_yang_lib() {
                let default_schema_id = Self::register_yang_lib_ref(
                    &sr_client,
                    default_yang_lib_ref,
                    config.yang_converter.root_schema_name(),
                    config.yang_converter.subject_prefix(),
                )
                .await?;
                stats.schema_registry_registrations.add(1, &[]);
                Some(default_schema_id)
            } else {
                None
            };

        let extension_yang_library =
            if let Some(yang_lib_ref) = config.yang_converter.extension_yang_lib_ref() {
                let yang_lib = yang_lib_ref.yang_library()?;
                let schemas =
                    yang_lib.load_schemas_from_search_path(yang_lib_ref.search_dir().as_path())?;
                Some((yang_lib, schemas))
            } else {
                None
            };

        // Load and register provided custom schemas (custom schemas
        // are already extended with the telemetry-message schema)
        let mut schema_id_cache = HashMap::new();

        for yang_lib_ref in custom_schemas.values() {
            let content_id = yang_lib_ref.content_id();
            let schema_id = Self::register_yang_lib_ref(
                &sr_client,
                yang_lib_ref,
                config.yang_converter.root_schema_name(),
                config.yang_converter.subject_prefix(),
            )
            .await?;
            stats.schema_registry_registrations.add(1, &[]);
            // Store schema registry ID in cache
            schema_id_cache.insert(content_id.to_string(), schema_id);
        }

        info!("Root and custom schema loading and registering complete!");
        info!("Starting Kafka YANG publisher to topic: `{}`", config.topic);

        Ok(Self {
            cmd_rx,
            config,
            producer,
            msg_recv,
            stats,
            sr_client,
            default_schema_id,
            extension_yang_library,
            schema_id_cache,
            missing_content_id_warnings: WarnThrottle::new(MISSING_CONTENT_ID_WARN_INTERVAL),
            yang_schema_req_tx,
            _phantom: std::marker::PhantomData,
        })
    }

    async fn register_yang_lib_ref(
        sr_client: &SchemaRegistryClient,
        yang_lib_ref: &YangLibraryReference,
        root_schema_name: &str,
        subject_prefix: Option<&str>,
    ) -> Result<i32, KafkaYangPublisherActorError<E>> {
        let yang_lib = yang_lib_ref.yang_library()?;
        let schemas =
            yang_lib.load_schemas_from_search_path(yang_lib_ref.search_dir().as_path())?;
        let content_id = yang_lib_ref.content_id();
        let registered_schema = register_yang_schema(
            &yang_lib,
            root_schema_name,
            subject_prefix,
            &schemas,
            sr_client,
        )
        .await?;

        let schema_id = registered_schema.id.ok_or_else(|| {
            KafkaYangPublisherActorError::SchemaRegistrationError(format!(
                "Schema ID not found in registered schema response for content_id: {content_id}"
            ))
        })?;
        Ok(schema_id)
    }

    /// Get schema ID from cache or by registering the schema to the schema
    /// registry
    async fn register_schema(
        &mut self,
        content_id: Option<&str>,
        subscription_info: &SubscriptionInfo,
    ) -> Result<Option<i32>, KafkaYangPublisherActorError<E>> {
        let mut tags = subscription_info_tags(subscription_info);
        let warn_key = (subscription_info.peer_ip(), subscription_info.id());
        let id = if let Some(id) = content_id {
            // Re-arm the warning in case the subscription loses its content ID
            // again later
            self.missing_content_id_warnings.clear(&warn_key);
            id
        } else {
            let reason = if self.default_schema_id.is_some() {
                SchemaFallbackReason::NoContentIdWithDefault
            } else {
                SchemaFallbackReason::NoContentIdNoDefault
            };
            tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(reason),
            ));
            self.stats.schema_fallbacks.add(1, &tags);
            // The outcome is the same for every message of a subscription, so
            // only warn once per interval; the `schema_fallbacks` counter
            // tracks the volume. The subscription ID can be reused by a new
            // subscription, so the warning must not be suppressed forever
            if !self
                .missing_content_id_warnings
                .should_warn(warn_key, Instant::now())
            {
                return Ok(self.default_schema_id);
            }
            return if let Some(default_schema_id) = self.default_schema_id {
                warn!(
                    peer_ip=%subscription_info.peer_ip(),
                    subscription_id=subscription_info.id(),
                    router_content_id=subscription_info.content_id(),
                    target=%subscription_info.target(),
                    default_schema_id,
                    "No content ID provided for subscription, \
                    using default schema ID (throttled per subscription)"
                );
                Ok(Some(default_schema_id))
            } else {
                warn!(
                    peer_ip=%subscription_info.peer_ip(),
                    subscription_id=subscription_info.id(),
                    router_content_id=subscription_info.content_id(),
                    target=%subscription_info.target(),
                    "No content ID provided for subscription, \
                    and no default schema ID configured!, falling back to not using any schema \
                    (throttled per subscription)"
                );
                Ok(None)
            };
        };

        // Check if we already have this schema registered
        if let Some(&schema_id) = self.schema_id_cache.get(id) {
            self.stats.schema_id_cache_hits.add(1, &tags);
            trace!(
                peer_ip=%subscription_info.peer_ip(),
                subscription_id=subscription_info.id(),
                router_content_id=subscription_info.content_id(),
                target=%subscription_info.target(),
                schema_id,
                content_id,
                "Found schemaID for the corresponding contentID"
            );

            return Ok(Some(schema_id));
        }
        self.stats.schema_id_cache_misses.add(1, &tags);

        // Request schema from the YANG schema actor
        // (with timeout to prevent hanging)
        let (response_tx, response_rx) = oneshot::channel();
        let yang_schema_lookup_start = Instant::now();

        if let Err(err) = self
            .yang_schema_req_tx
            .send(YangSchemaLookupCommand::LookupByContentIdOneShot {
                content_id: id.to_string(),
                tx: response_tx,
            })
            .await
        {
            let mut error_tags = tags.clone();
            error_tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(SchemaRegistrationErrorReason::YangSchemaLookupSendFailed),
            ));
            self.stats.schema_registration_errors.add(1, &error_tags);

            tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(SchemaFallbackReason::YangSchemaLookupSendFailed),
            ));
            self.stats.schema_fallbacks.add(1, &tags);

            warn!(
                "Failed to request schema for content_id: {id}, fallback to using root schema \
                (id={:?}): {err}",
                self.default_schema_id
            );
            return Ok(self.default_schema_id);
        }

        // TODO: expose timeout to config
        let (content_id, yang_lib_ref) = match tokio::time::timeout(
            Duration::from_secs(5),
            response_rx,
        )
        .await
        {
            Ok(Ok((content_id, Some(yang_lib_ref)))) => {
                let mut outcome_tags = tags.clone();
                outcome_tags.push(opentelemetry::KeyValue::new(
                    OUTCOME_KEY,
                    <&str>::from(YangSchemaRequestOutcome::Success),
                ));
                self.stats.yang_schema_requests_duration.record(
                    yang_schema_lookup_start.elapsed().as_secs_f64(),
                    &outcome_tags,
                );
                (content_id, yang_lib_ref)
            }
            Ok(Ok((content_id, None))) => {
                let mut outcome_tags = tags.clone();
                outcome_tags.push(opentelemetry::KeyValue::new(
                    OUTCOME_KEY,
                    <&str>::from(YangSchemaRequestOutcome::NotFound),
                ));
                self.stats.yang_schema_requests_duration.record(
                    yang_schema_lookup_start.elapsed().as_secs_f64(),
                    &outcome_tags,
                );
                tags.push(opentelemetry::KeyValue::new(
                    REASON_KEY,
                    <&str>::from(SchemaFallbackReason::NotFoundInYangSchemaStore),
                ));
                self.stats.schema_fallbacks.add(1, &tags);
                warn!(
                    "Schema not found for content ID '{:?}', fallback to using root schema (id={content_id})",
                    self.default_schema_id
                );
                return Ok(self.default_schema_id);
            }
            Ok(Err(_)) => {
                let mut outcome_tags = tags.clone();
                outcome_tags.push(opentelemetry::KeyValue::new(
                    OUTCOME_KEY,
                    <&str>::from(YangSchemaRequestOutcome::ChannelClosed),
                ));
                self.stats.yang_schema_requests_duration.record(
                    yang_schema_lookup_start.elapsed().as_secs_f64(),
                    &outcome_tags,
                );
                tags.push(opentelemetry::KeyValue::new(
                    REASON_KEY,
                    <&str>::from(SchemaFallbackReason::YangSchemaChannelClosed),
                ));
                self.stats.schema_fallbacks.add(1, &tags);
                warn!(
                    "Schema request channel closed for content ID '{:?}', fallback to using root schema (id={:?})",
                    id, self.default_schema_id
                );
                return Ok(self.default_schema_id);
            }
            Err(_) => {
                self.stats.yang_schema_timeouts.add(1, &tags);
                let mut outcome_tags = tags.clone();
                outcome_tags.push(opentelemetry::KeyValue::new(
                    OUTCOME_KEY,
                    <&str>::from(YangSchemaRequestOutcome::Timeout),
                ));
                self.stats.yang_schema_requests_duration.record(
                    yang_schema_lookup_start.elapsed().as_secs_f64(),
                    &outcome_tags,
                );
                tags.push(opentelemetry::KeyValue::new(
                    REASON_KEY,
                    <&str>::from(SchemaFallbackReason::YangSchemaLookupTimeout),
                ));
                self.stats.schema_fallbacks.add(1, &tags);
                warn!(
                    "Schema request timeout for content ID '{}', fallback to using root schema (id={:?})",
                    id, self.default_schema_id
                );
                return Ok(self.default_schema_id);
            }
        };

        // Handle YANG schema actor response, extend and register schema
        let mut schemas = yang_lib_ref.load_schemas().inspect_err(|_| {
            tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(SchemaRegistrationErrorReason::LoadSchemasFailed),
            ));
            self.stats.schema_registration_errors.add(1, &tags);
        })?;
        let mut yang_lib = yang_lib_ref.yang_library().inspect_err(|_| {
            tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(SchemaRegistrationErrorReason::YangLibraryFailed),
            ));
            self.stats.schema_registration_errors.add(1, &tags);
        })?;

        if let Some((extension_yang_lib, extension_schemas)) = self.extension_yang_library.as_ref()
        {
            let mut builder = yang_lib
                .into_module_set_builder(&schemas, "ALL".into(), &PermissiveVersionChecker)
                .inspect_err(|_| {
                    tags.push(opentelemetry::KeyValue::new(
                        REASON_KEY,
                        <&str>::from(SchemaRegistrationErrorReason::ModuleSetBuilderFailed),
                    ));
                    self.stats.schema_registration_errors.add(1, &tags);
                })?;
            builder
                .extend_from_yang_lib(
                    extension_yang_lib.clone(),
                    extension_schemas,
                    &PermissiveVersionChecker,
                )
                .inspect_err(|_| {
                    tags.push(opentelemetry::KeyValue::new(
                        REASON_KEY,
                        <&str>::from(SchemaRegistrationErrorReason::ExtendYangLibFailed),
                    ));
                    self.stats.schema_registration_errors.add(1, &tags);
                })?;

            let (yang_lib_extended, schemas_extended) = builder.build_yang_lib();
            yang_lib = yang_lib_extended;
            schemas = schemas_extended;
        }

        let registered_schema = register_yang_schema(
            &yang_lib,
            self.config.yang_converter.root_schema_name(),
            self.config.yang_converter.subject_prefix(),
            &schemas,
            &self.sr_client,
        )
        .await
        .inspect_err(|_| {
            tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(SchemaRegistrationErrorReason::RegisterSchemaFailed),
            ));
            self.stats.schema_registration_errors.add(1, &tags);
        })?;

        let schema_id = registered_schema.id.ok_or_else(|| {
            tags.push(opentelemetry::KeyValue::new(
                REASON_KEY,
                <&str>::from(SchemaRegistrationErrorReason::MissingSchemaId),
            ));
            self.stats.schema_registration_errors.add(1, &tags);
            KafkaYangPublisherActorError::SchemaRegistrationError(format!(
                "Schema ID not found in registered schema response for content_id: {id}"
            ))
        })?;
        self.stats.schema_registry_registrations.add(1, &tags);
        self.schema_id_cache.insert(content_id, schema_id);
        Ok(Some(schema_id))
    }

    /// Send a single message to Kafka
    ///
    /// This method:
    /// - converts the input message using the YANG converter
    /// - encodes the result as JSON bytes
    /// - extracts the message key (if any)
    /// - sends to Kafka with schema ID in the kafka header
    /// - handles retries for queue full conditions
    ///
    /// If the Kafka queue is full, this method will retry with exponentially
    /// increasing delays up to [`MAX_POLLING_INTERVAL`]. If the maximum
    /// interval is exceeded, the message is dropped and an error is
    /// returned.
    async fn send(&mut self, input: T) -> Result<(), KafkaYangPublisherActorError<E>> {
        let content_id = self.config.yang_converter.content_id(&input);
        let subscription_info = self.config.yang_converter.subscription_info(&input);
        let key = self.config.yang_converter.get_key(&input);
        let tags = subscription_info_tags(&subscription_info);

        let encoded_value = match self.config.yang_converter.serialize_json(input) {
            Ok(bytes) => bytes,
            Err(err) => {
                error!("Error serializing message to JSON bytes: {err}");
                let mut tags = tags.clone();
                tags.push(opentelemetry::KeyValue::new(
                    "netcalyx.json.serialize.error.msg",
                    err.to_string(),
                ));
                self.stats.error_decode.add(1, &tags);
                return Err(KafkaYangPublisherActorError::YangConverterError(err));
            }
        };

        let encoded_key = match key {
            Some(key) => match serde_json::to_vec(&key) {
                Ok(value) => Some(value),
                Err(err) => {
                    error!("Error encoding serde_json::Value for key into byte array: {err}");
                    let mut tags = tags.clone();
                    tags.push(opentelemetry::KeyValue::new(
                        "netcalyx.json.encode.error.msg",
                        err.to_string(),
                    ));
                    self.stats.error_decode.add(1, &tags);
                    return Err(KafkaYangPublisherActorError::JsonError(err));
                }
            },
            None => None,
        };

        // Get schema ID
        let schema_id = self
            .register_schema(content_id.as_deref(), &subscription_info)
            .await?;

        let mut headers = OwnedHeaders::new();
        let schema_id_str = schema_id.map(|id| id.to_string());

        // Create headers with schema ID
        if schema_id_str.is_some() {
            headers = headers.insert(Header {
                key: "schema-id",
                value: schema_id_str.as_deref(),
            });
            headers = headers.insert(Header {
                key: "content-type",
                value: Some("application/yang.data+json"),
            })
        }

        let mut record: BaseRecord<'_, Vec<u8>, Vec<u8>> = match &encoded_key {
            Some(key) => BaseRecord::to(self.config.topic.as_str())
                .payload(&encoded_value)
                .key(key)
                .headers(headers),
            None => BaseRecord::to(self.config.topic.as_str())
                .payload(&encoded_value)
                .headers(headers),
        };

        let mut polling_interval = Duration::from_micros(10);
        loop {
            match self.producer.send(record) {
                Ok(_) => {
                    self.stats.sent.add(1, &tags);
                    return Ok(());
                }
                Err((err, rec)) => match err {
                    KafkaError::MessageProduction(RDKafkaErrorCode::QueueFull) => {
                        // Exponential backoff when the librdkafka is full
                        if polling_interval > MAX_POLLING_INTERVAL {
                            error!("Kafka polling interval exceeded, dropping record");
                            let mut tags = tags.clone();
                            tags.push(opentelemetry::KeyValue::new(
                                "netcalyx.kafka.sent.error.msg",
                                err.to_string(),
                            ));
                            self.stats.error_send.add(1, &tags);
                            return Err(KafkaYangPublisherActorError::KafkaError(err));
                        }
                        debug!("Kafka message queue is full, sleeping for {polling_interval:?}");
                        self.stats.send_retries.add(1, &tags);
                        tokio::time::sleep(polling_interval).await;
                        polling_interval *= 2;
                        record = rec;
                        continue;
                    }
                    err => {
                        error!("Error sending message: {err}");
                        let mut tags = tags.clone();
                        tags.push(opentelemetry::KeyValue::new(
                            "netcalyx.kafka.sent.error.msg",
                            err.to_string(),
                        ));
                        self.stats.error_send.add(1, &tags);
                        return Err(KafkaYangPublisherActorError::KafkaError(err));
                    }
                },
            }
        }
    }

    /// Main actor event loop
    async fn run(mut self) -> anyhow::Result<String> {
        loop {
            tokio::select! {
                biased;
                cmd = self.cmd_rx.recv() => {
                    return match cmd {
                        Some(KafkaYangPublisherActorCommand::Shutdown) => {
                            info!("Received shutdown signal");
                            if let Err(err) = self.producer.flush(Duration::from_millis(1000)) {
                                error!("Failed to flush messages before shutting down: {err}");
                            }
                            Ok("Shutting down".to_string())
                        }
                        None => {
                            warn!("KafkaYangPublisher terminated due to command channel closing");
                            Ok("KafkaYangPublisher shutdown successfully".to_string())
                        }
                    }
                }
                msg = self.msg_recv.recv() => {
                    match msg {
                        Ok(msg) => {
                            let subscription_info = self.config.yang_converter.subscription_info(&msg);
                            self.stats
                                .received
                                .add(1, &subscription_info_tags(&subscription_info));
                            if let Err(err) = self.send(msg).await {
                                error!("Error sending message to Kafka: {err}");
                            }
                        }
                        Err(_) => {
                            return Err(anyhow::anyhow!(KafkaYangPublisherActorError::<E>::ReceiveErr))
                        }
                    }
                }
            }
        }
    }
}

// --- actor handle ---

#[derive(Debug)]
pub enum KafkaYangPublisherActorHandleError {
    SendError,
}

/// Handle for controlling a Kafka YANG publisher actor
#[derive(Debug)]
pub struct KafkaYangPublisherActorHandle<T, E, C>
where
    E: std::error::Error,
    C: YangConverter<T, E>,
{
    cmd_tx: mpsc::Sender<KafkaYangPublisherActorCommand>,
    _phantom: std::marker::PhantomData<(T, E, C)>,
}

impl<T, E, C> KafkaYangPublisherActorHandle<T, E, C>
where
    T: Send + Sync + 'static,
    E: std::error::Error + Send + Sync + 'static,
    C: YangConverter<T, E> + Send + Sync + Serialize + 'static,
{
    pub async fn from_config(
        config: KafkaConfig<C>,
        custom_schemas: HashMap<IpNet, YangLibraryReference>,
        msg_recv: async_channel::Receiver<T>,
        stats: either::Either<opentelemetry::metrics::Meter, KafkaYangPublisherStats>,
        yang_schema_req_tx: async_channel::Sender<YangSchemaLookupCommand>,
    ) -> Result<(JoinHandle<anyhow::Result<String>>, Self), KafkaYangPublisherActorError<E>> {
        let (cmd_tx, cmd_rx) = mpsc::channel(10);
        let stats = match stats {
            either::Either::Left(meter) => KafkaYangPublisherStats::new(meter),
            either::Either::Right(stats) => stats,
        };
        let actor = KafkaYangPublisherActor::from_config(
            cmd_rx,
            config,
            custom_schemas,
            msg_recv,
            stats,
            yang_schema_req_tx,
        )
        .await?;
        let join_handle = tokio::spawn(actor.run());
        let handle = Self {
            cmd_tx,
            _phantom: std::marker::PhantomData,
        };
        Ok((join_handle, handle))
    }

    pub async fn shutdown(&self) -> Result<(), KafkaYangPublisherActorHandleError> {
        self.cmd_tx
            .send(KafkaYangPublisherActorCommand::Shutdown)
            .await
            .map_err(|_| KafkaYangPublisherActorHandleError::SendError)
    }
}

#[derive(Debug, strum_macros::Display)]
pub enum SchemaConstructionError {
    #[strum(to_string = "Failed to convert schema to graph {0}")]
    Graph(Box<str>),

    #[strum(to_string = "Module '{module_name}' not found")]
    ModuleNotFound { module_name: Box<str> },

    #[strum(to_string = "Dependency cycle detected at node {0}")]
    CycleDetected(Box<str>),

    #[strum(to_string = "Schema registration error {0}")]
    RegistrationError(schema_registry_client::rest::apis::Error),
}

impl std::error::Error for SchemaConstructionError {}

/// Register the YANG schema rooted at module `root_schema_name` in the
/// Confluent Schema Registry: every module of `yang_lib` it depends on is
/// registered first, then the root module with them as references.
///
/// `subject_prefix` optional prefix to use for the subject name in the
/// schema registry. When it is set to None, the module name is used as the
/// subject. When it is set to a string, the string is prepended to the
/// module name `{subject_prefix}{module_name}`. `client` is the
/// Confluent Schema Registry client to use to register the schema.
///
/// Returns the registered root schema.
pub async fn register_yang_schema<T: Client>(
    yang_lib: &YangLibrary,
    root_schema_name: &str,
    subject_prefix: Option<&str>,
    schemas: &HashMap<Box<str>, Box<str>>,
    client: &T,
) -> Result<RegisteredSchema, SchemaConstructionError> {
    if yang_lib.find_module(root_schema_name).is_none() {
        return Err(SchemaConstructionError::ModuleNotFound {
            module_name: root_schema_name.into(),
        });
    }
    // Convert the YANG library into a dependency graph.
    let graph = yang_lib
        .to_graph(schemas)
        .map_err(SchemaConstructionError::Graph)?;

    let mut root_index = None;
    let mut nodes_with_zero_outgoing_edges = HashSet::new();
    for node_idx in graph.node_indices() {
        // it's safe to unwrap here since we constructed the graph above
        if root_schema_name == *graph.node_weight(node_idx).unwrap() {
            root_index = Some(node_idx);
        }
        let in_degree: usize = graph
            .neighbors_directed(node_idx, petgraph::Direction::Outgoing)
            .count();
        if in_degree == 0 {
            nodes_with_zero_outgoing_edges.insert(*graph.node_weight(node_idx).unwrap());
        }
    }
    let topo_sorted = petgraph::algo::toposort(&graph, None).map_err(|x| {
        SchemaConstructionError::CycleDetected((*graph.node_weight(x.node_id()).unwrap()).into())
    })?;

    if tracing::enabled!(tracing::Level::DEBUG) {
        let topo_sort = topo_sorted
            .iter()
            .map(|idx| graph.node_weight(*idx).unwrap().to_string())
            .collect::<Vec<String>>()
            .join(",");
        debug!(
            "topological sort to register schemas in the the schema registry: {}",
            topo_sort
        );
    }
    // safe to unwrap since we constructed the graph above and checked the
    // root module exists
    let root_index = root_index.unwrap();
    let mut supplied_references: HashMap<
        &str,
        schema_registry_client::rest::models::SchemaReference,
    > = HashMap::new();
    for node_idx in topo_sorted {
        let name = *graph.node_weight(node_idx).unwrap();
        debug!("Starting process to register schema {name}");
        yang_lib
            .find_module(root_schema_name)
            .ok_or(SchemaConstructionError::ModuleNotFound {
                module_name: name.into(),
            })?;
        // Extract features if this is a module (not a submodule)
        let tags = if let Some(module) = yang_lib.find_module(name) {
            get_features(module.features())
        } else {
            None
        };
        let mut references = Vec::new();
        for incoming_edge in graph.edges_directed(node_idx, petgraph::Direction::Incoming) {
            let dep_name = *graph.node_weight(incoming_edge.source()).unwrap();
            let dep = supplied_references.get(dep_name).unwrap().clone();
            if tracing::enabled!(tracing::Level::DEBUG) {
                match client
                    .get_version(
                        dep.subject.as_deref().unwrap_or(""),
                        dep.version.unwrap_or(1),
                        false,
                        None,
                    )
                    .await
                {
                    Ok(retrieved) => {
                        let features = retrieved
                            .metadata
                            .unwrap_or_default()
                            .tags
                            .unwrap_or_default()
                            .get("features")
                            .unwrap_or(&vec![])
                            .iter()
                            .map(|x| x.to_string())
                            .collect::<Vec<String>>()
                            .join(",");
                        debug!(
                            "For schema `{name}` registering reference `{dep_name}` with features [{features}]"
                        );
                    }
                    Err(e) => {
                        warn!("Failed to get schema `{dep_name}`: {e}");
                    }
                }
            }
            references.push(dep);
        }
        // Sort references for consistent schema registration
        references.sort_by(|a, b| match (&a.name, &b.name) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (None, None) => std::cmp::Ordering::Equal,
        });
        let schema = schema_registry_client::rest::models::Schema {
            schema_type: Some("YANG".to_string()),
            references: Some(references),
            metadata: Some(Box::new(schema_registry_client::rest::models::Metadata {
                properties: None,
                tags: tags.clone(),
                sensitive: None,
            })),
            rule_set: None,
            schema: schemas.get(name).unwrap().to_string(),
        };

        if tracing::enabled!(tracing::Level::DEBUG) {
            let schema_ref = &schema;
            let features = schema_ref
                .metadata
                .as_ref()
                .unwrap_or(&Box::new(
                    schema_registry_client::rest::models::Metadata::default(),
                ))
                .tags
                .as_ref()
                .unwrap_or(&BTreeMap::default())
                .get("features")
                .unwrap_or(&vec![])
                .iter()
                .map(|x| x.to_string())
                .collect::<Vec<String>>()
                .join(",");
            debug!("Registering schema `{name}` with features [{features}]");
        }
        let registered_schema = register_with_retry(client, name, subject_prefix, &schema).await?;
        let schema_reference = schema_registry_client::rest::models::SchemaReference {
            name: Some(name.to_string()),
            subject: Some(registered_schema.subject.clone().unwrap_or_default()),
            version: Some(registered_schema.version.unwrap_or_default()),
        };
        supplied_references.insert(name, schema_reference);
    }
    let tags = if let Some(module) = yang_lib.find_module(root_schema_name) {
        get_features(module.features())
    } else {
        None
    };
    let mut refs = Vec::new();
    let mut supplied_schema = schema_registry_client::rest::models::Schema {
        schema_type: Some("YANG".to_string()),
        references: None,
        metadata: Some(Box::new(schema_registry_client::rest::models::Metadata {
            tags,
            properties: None,
            sensitive: None,
        })),
        rule_set: None,
        schema: schemas.get(root_schema_name).unwrap().to_string(),
    };
    for incoming_edge in graph.edges_directed(root_index, petgraph::Direction::Incoming) {
        let dep = *graph.node_weight(incoming_edge.source()).unwrap();
        debug!("Adding Root {dep} Depending on {root_schema_name}");
        refs.push(supplied_references.get(dep).unwrap().clone());
    }
    // This part adds the deviations to the root scheme
    for n in nodes_with_zero_outgoing_edges {
        debug!("Adding Root {n} Depending on {root_schema_name}");
        refs.push(supplied_references.get(n).unwrap().clone());
    }
    if !refs.is_empty() {
        // Sort references for consistent schema registration
        refs.sort_by(|a, b| match (&a.name, &b.name) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (None, None) => std::cmp::Ordering::Equal,
        });
        supplied_schema.references = Some(refs);
    }
    register_with_retry(client, root_schema_name, subject_prefix, &supplied_schema).await
}

async fn register_with_retry<T: Client>(
    client: &T,
    name: &str,
    subject_prefix: Option<&str>,
    schema: &schema_registry_client::rest::models::Schema,
) -> Result<RegisteredSchema, SchemaConstructionError> {
    let subject = format!("{}{}", subject_prefix.unwrap_or(""), name);
    trace!(
        "registering schema `{name}` as subject `{subject}` with payload {}",
        serde_json::to_string(schema).unwrap_or_else(|_| format!("{schema:?}"))
    );
    let registered_schema_result = client.register_schema(&subject, schema, false).await;
    let registered_schema = match registered_schema_result {
        Ok(registered_schema) => {
            // version number is only returned from schema registry 7.4
            // and higher, older versions don't return the version number,
            // thus we need to make more calls to the schema registry to
            // obtain the version number.
            if registered_schema.version.is_none() {
                let schema = client
                    .get_by_subject_and_id(Some(&subject), registered_schema.id.unwrap(), None)
                    .await
                    .map_err(|e| {
                        warn!("failed to obtain registered schema {e}");
                        SchemaConstructionError::RegistrationError(e)
                    })?;
                client
                    .get_by_schema(&subject, &schema, false, false)
                    .await
                    .map_err(|e| {
                        warn!("failed to obtain registered schema {e}");
                        SchemaConstructionError::RegistrationError(e)
                    })?
            } else {
                registered_schema
            }
        }
        Err(e) => {
            warn!(
                "Failed to register schema `{name}` as subject `{subject}` with error `{e:?}`, trying again with disabling compatibility check"
            );
            let server_config = schema_registry_client::rest::models::ServerConfig {
                compatibility: Some(schema_registry_client::rest::models::CompatibilityLevel::None),
                ..Default::default()
            };
            trace!(
                "updating config for subject `{subject}` with payload {}",
                serde_json::to_string(&server_config)
                    .unwrap_or_else(|_| format!("{server_config:?}"))
            );
            client
                .update_config(&subject, &server_config)
                .await
                .map_err(|e| {
                    warn!("Failed to update config for subject `{subject}`: {e}");
                    SchemaConstructionError::RegistrationError(e)
                })?;
            trace!(
                "re-registering schema `{name}` as subject `{subject}` with payload {}",
                serde_json::to_string(schema).unwrap_or_else(|_| format!("{schema:?}"))
            );
            client
                .register_schema(&subject, schema, false)
                .await
                .map_err(|e| {
                    warn!("Failed to register schema `{name}` as subject `{subject}` after disabling compatibility check: {e:?}");
                    SchemaConstructionError::RegistrationError(e)
                })?
        }
    };
    trace!(
        "received response for subject `{subject}`: {}",
        serde_json::to_string(&registered_schema)
            .unwrap_or_else(|_| format!("{registered_schema:?}"))
    );
    info!(
        "registered schema {name} with subject `{:?}`, version `{:?}` and ID `{:?}`",
        registered_schema.subject, registered_schema.version, registered_schema.id,
    );
    Ok(registered_schema)
}

fn get_features(features: &[Box<str>]) -> Option<BTreeMap<String, Vec<String>>> {
    let features = features.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    if features.is_empty() {
        None
    } else {
        Some(BTreeMap::from([("features".to_string(), features)]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERVAL: Duration = Duration::from_secs(60);

    #[test]
    fn test_warn_throttle_suppresses_within_interval() {
        let mut throttle = WarnThrottle::new(INTERVAL);
        let start = Instant::now();

        assert!(throttle.should_warn(1, start));
        assert!(!throttle.should_warn(1, start));
        assert!(!throttle.should_warn(1, start + INTERVAL - Duration::from_secs(1)));
    }

    #[test]
    fn test_warn_throttle_warns_again_after_interval() {
        let mut throttle = WarnThrottle::new(INTERVAL);
        let start = Instant::now();

        assert!(throttle.should_warn(1, start));
        assert!(throttle.should_warn(1, start + INTERVAL));
        assert!(!throttle.should_warn(1, start + INTERVAL));
    }

    #[test]
    fn test_warn_throttle_keys_are_independent() {
        let mut throttle = WarnThrottle::new(INTERVAL);
        let start = Instant::now();

        assert!(throttle.should_warn(1, start));
        assert!(throttle.should_warn(2, start));
        assert!(!throttle.should_warn(1, start));
    }

    #[test]
    fn test_warn_throttle_clear_rearms_key() {
        let mut throttle = WarnThrottle::new(INTERVAL);
        let start = Instant::now();

        assert!(throttle.should_warn(1, start));
        throttle.clear(&1);
        assert!(throttle.should_warn(1, start));
    }

    #[test]
    fn test_warn_throttle_prunes_expired_keys() {
        let mut throttle = WarnThrottle::new(INTERVAL);
        let start = Instant::now();

        assert!(throttle.should_warn(1, start));
        assert!(throttle.should_warn(2, start + INTERVAL / 2));
        assert!(throttle.should_warn(3, start + INTERVAL));

        let mut keys: Vec<_> = throttle.last_warned.keys().copied().collect();
        keys.sort();
        assert_eq!(keys, vec![2, 3]);
    }
}
