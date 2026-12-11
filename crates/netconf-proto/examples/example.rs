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

use clap::Parser;
use netcalyx_netconf_proto::capabilities::{Capability, NetconfVersion};
use netcalyx_netconf_proto::client::{NetconfSshConnectConfig, SshAuth, SshHandler, connect};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

#[derive(clap::Parser, Debug)]
struct Args {
    #[arg(help = "Host address (IP:port or domain:port)")]
    host: String,

    #[clap(short, long)]
    user: String,

    /// Use user/name password for authentication
    #[clap(short, long)]
    password: Option<String>,

    /// Path of private key to be used in authentication
    #[clap(long)]
    key_path: Option<String>,

    /// Optional password for the private key
    #[clap(long)]
    key_pass: Option<String>,

    /// Name of the YANG module to get with `<get-schema>`
    #[clap(long, default_value = "ietf-interfaces")]
    module: String,

    /// Revision of the YANG module, if the device has more than one
    #[clap(long)]
    revision: Option<String>,
}

fn init_tracing() -> Result<(), Box<dyn std::error::Error>> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, fmt};

    // Set up the log -> tracing bridge first
    // tracing_log::LogTracer::init().expect("Failed to initialize tracing
    // logger");

    let env_filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new("info"))
        .expect("Failed to set default tracing env filter");

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt::layer())
        .try_init()
        .expect("Failed to register tracing subscriber");

    Ok(())
}

#[tokio::main]
pub async fn main() -> anyhow::Result<()> {
    init_tracing().expect("init tracing subscriber");
    let args = Args::parse();
    let host = std::net::ToSocketAddrs::to_socket_addrs(&args.host)?
        .next()
        .ok_or_else(|| anyhow::anyhow!("Failed to resolve host from: {}", args.host))?;

    let ssh_handler = SshHandler::default();
    let ssh_config = russh::client::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        ..<_>::default()
    };
    let ssh_config = Arc::new(ssh_config);
    info!("connecting to {}", args.host);
    let auth = if let Some(password) = &args.password {
        SshAuth::Password {
            user: args.user.clone(),
            password: secrecy::SecretBox::new(password.clone().into()),
        }
    } else if let Some(private_key_path) = &args.key_path {
        info!("Using the private key at: {}", private_key_path);
        let key_string =
            std::fs::read_to_string(private_key_path).expect("failed to read private key");
        info!("Private key string loaded");
        let private_key =
            russh::keys::decode_secret_key(key_string.as_str(), args.key_pass.as_deref())?;
        info!("Private key parsed");
        SshAuth::Key {
            user: args.user.clone(),
            private_key: Arc::new(private_key),
        }
    } else {
        anyhow::bail!("Either username/password or username/private key need to be defined");
    };

    let announce_caps = HashSet::from([Capability::NetconfBase(NetconfVersion::V1_1)]);
    let config = NetconfSshConnectConfig::new(
        auth,
        host,
        None,
        None,
        announce_caps,
        ssh_handler,
        ssh_config,
    );
    let mut client = connect(config).await?;
    info!("Connected to server with caps: {:?}", client.peer_caps());

    let schema = client
        .get_schema(&args.module, args.revision.as_deref())
        .await?;
    println!("{schema}");
    client.close().await?;
    Ok(())
}
