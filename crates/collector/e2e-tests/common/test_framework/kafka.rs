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

use anyhow::{Context as _, Result};
use rdkafka::consumer::{Consumer, StreamConsumer};
use rdkafka::error::{KafkaError, RDKafkaErrorCode};
use rdkafka::message::BorrowedMessage;
use rdkafka::{ClientConfig, Message};
use serde_json::Value;
use std::time::Duration;
use tokio::time::{Instant, sleep, timeout_at};

pub(super) fn consumer(bootstrap_servers: &str, topic: &str) -> Result<StreamConsumer> {
    let consumer: StreamConsumer = ClientConfig::new()
        .set("bootstrap.servers", bootstrap_servers)
        .set("group.id", "test")
        .set("auto.offset.reset", "earliest")
        .set("enable.auto.commit", "false")
        .create()?;
    consumer.subscribe(&[topic])?;
    Ok(consumer)
}

/// The next message with its JSON payload, or `None` once `deadline` passes.
pub(super) async fn recv_json(
    consumer: &StreamConsumer,
    deadline: Instant,
) -> Result<Option<(BorrowedMessage<'_>, Value)>> {
    loop {
        let Ok(message) = timeout_at(deadline, consumer.recv()).await else {
            return Ok(None);
        };
        let message = match message {
            Ok(message) => message,
            // The topic is auto-created, so it may not exist yet when the test
            // starts.
            Err(KafkaError::MessageConsumption(RDKafkaErrorCode::UnknownTopicOrPartition)) => {
                sleep(Duration::from_millis(500)).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let json = serde_json::from_slice(
            message
                .payload()
                .context("Kafka record has no JSON payload")?,
        )?;
        return Ok(Some((message, json)));
    }
}
