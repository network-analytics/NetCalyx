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

mod config;
mod nl6;
mod yang_validator;

use crate::Endpoints;
use crate::admin_api::{self, AdminCredentials};
use crate::kafka::{consumer, recv_json};
use crate::schema_registry::verify_registered_schema;
use anyhow::{Context as _, Result, anyhow};
use config::{Expect, YangPushTest};
use nl6::perform_action;
use rdkafka::Message;
use rdkafka::consumer::StreamConsumer;
use rdkafka::message::{BorrowedMessage, Headers};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use tokio::time::Instant;
use yang_validator::{YangContextCache, validate_message};

pub(crate) async fn run(
    scenario_dir: &Path,
    cache_dir: &Path,
    endpoints: &Endpoints,
    admin: &AdminCredentials,
) -> Result<()> {
    let test = YangPushTest::load(&scenario_dir.join("verification.yml"))?;
    let name = scenario_dir
        .file_name()
        .and_then(|name| name.to_str())
        .context("scenario directory has no name")?;
    eprintln!("Running scenario: {name}");

    let consumer = consumer(&endpoints.kafka_bootstrap_servers(), &endpoints.topic)?;

    if let Some(action) = &test.action {
        perform_action(&endpoints.nl6_api_url(), action, endpoints.router_ip).await?;
    }

    let message = await_matching_message(&consumer, &test.expect).await?;
    verify_message(&message, &test, endpoints, cache_dir).await?;

    if let Some(window) = test.expect.no_extra_match_window {
        ensure_no_extra_matches(&consumer, &test.expect, Instant::now() + window).await?;
    }
    if let Some(api) = &test.admin_api {
        admin_api::verify(api, endpoints, admin).await?;
    }
    Ok(())
}

/// Waits for the first record that matches `expected`.
async fn await_matching_message<'a>(
    consumer: &'a StreamConsumer,
    expected: &Expect,
) -> Result<BorrowedMessage<'a>> {
    let deadline = Instant::now() + expected.timeout;
    let mut content_keys = HashSet::new();
    loop {
        let Some((message, json)) = recv_json(consumer, deadline).await? else {
            return Err(anyhow!(
                "Expected a matching message for subscription {} at {} within {} seconds, but received none (observed content types: {content_keys:?})",
                expected.subscription_id,
                expected.update_pointer(),
                expected.timeout.as_secs()
            ));
        };
        if let Some(contents) = json
            .pointer(&expected.contents_pointer)
            .and_then(Value::as_object)
        {
            content_keys.extend(contents.keys().cloned());
        }
        if expected.matches(&json) {
            return Ok(message);
        }
    }
}

/// Checks the registered schema and validates the record against it.
async fn verify_message(
    message: &BorrowedMessage<'_>,
    test: &YangPushTest,
    endpoints: &Endpoints,
    cache_dir: &Path,
) -> Result<()> {
    let checks = &test.validate;
    let schema_id = message
        .headers()
        .and_then(|headers| headers.iter().find(|header| header.key == "schema-id"))
        .and_then(|header| header.value)
        .context("Kafka record has no schema-id header")?;
    let registry_url = endpoints.schema_registry_url();
    verify_registered_schema(&registry_url, schema_id, &checks.registry_response).await?;
    let mut yang_ctx_cache = YangContextCache::new();
    validate_message(
        message,
        &registry_url,
        cache_dir,
        checks.anydata_strict_validation,
        &mut yang_ctx_cache,
    )
    .await
    .with_context(|| {
        format!(
            "E2E test framework failed to validate Kafka record for subscription {}",
            test.expect.subscription_id
        )
    })
}

/// Fails if another matching record arrives before `deadline`.
async fn ensure_no_extra_matches(
    consumer: &StreamConsumer,
    expected: &Expect,
    deadline: Instant,
) -> Result<()> {
    while let Some((_, json)) = recv_json(consumer, deadline).await? {
        if expected.matches(&json) {
            return Err(anyhow!(
                "Expected exactly one matching message for subscription {}, but received an extra matching message",
                expected.subscription_id
            ));
        }
    }
    Ok(())
}
