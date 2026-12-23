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

mod admin_api;
mod kafka;
mod schema_registry;
mod yang_push;

use admin_api::AdminCredentials;
use anyhow::Result;
use clap::Parser;
use std::net::Ipv4Addr;
use std::num::NonZeroU16;
use std::path::PathBuf;

// CLI

#[derive(Parser)]
struct Args {
    scenario_dir: PathBuf,
    #[arg(long = "type", value_enum)]
    test_type: TestType,
    #[arg(long)]
    cache_dir: PathBuf,
    #[command(flatten)]
    endpoints: Endpoints,
    #[command(flatten)]
    admin_credentials: AdminCredentials,
}

/// Host-facing endpoints, normally exported from `common/endpoints.env`.
#[derive(clap::Args)]
struct Endpoints {
    #[arg(long, env = "E2E_HOST_IP")]
    host_ip: Ipv4Addr,
    #[arg(long, env = "E2E_KAFKA_HOST_PORT")]
    kafka_port: NonZeroU16,
    #[arg(long, env = "E2E_REGISTRY_HOST_PORT")]
    registry_port: NonZeroU16,
    #[arg(long, env = "E2E_NL6_HOST_PORT")]
    nl6_port: NonZeroU16,
    #[arg(long, env = "E2E_ADMIN_HOST_PORT")]
    admin_port: NonZeroU16,
    #[arg(long, env = "E2E_ROUTER_IP")]
    router_ip: Ipv4Addr,
    #[arg(long, env = "E2E_TOPIC", value_parser = clap::builder::NonEmptyStringValueParser::new())]
    topic: String,
}

impl Endpoints {
    fn kafka_bootstrap_servers(&self) -> String {
        format!("{}:{}", self.host_ip, self.kafka_port)
    }

    fn schema_registry_url(&self) -> String {
        format!("http://{}:{}", self.host_ip, self.registry_port)
    }

    fn nl6_api_url(&self) -> String {
        format!("http://{}:{}/api/v1", self.host_ip, self.nl6_port)
    }

    fn admin_api_url(&self) -> String {
        format!("https://{}:{}", self.host_ip, self.admin_port)
    }
}

#[derive(Clone, clap::ValueEnum)]
enum TestType {
    YangPush,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = Args::parse();
    match args.test_type {
        TestType::YangPush => {
            yang_push::run(
                &args.scenario_dir,
                &args.cache_dir,
                &args.endpoints,
                &args.admin_credentials,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn test_cli_definition_is_valid() {
        Args::command().debug_assert();
    }
}
