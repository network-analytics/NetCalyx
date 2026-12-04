// Copyright (C) 2026-present The NetCalyx Authors.
// Copyright (C) 2024-present The NetGauze Authors.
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

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use anyhow::anyhow;
use clap::Parser;
use futures::Future;
use netcalyx_collector::admin_api::{self, AdminApiHandles};
use netcalyx_collector::config::{CollectorConfig, TelemetryConfig};
use netcalyx_collector::{init_bmp_collection, init_flow_collection, init_udp_notif_collection};
use opentelemetry::global;
use serde_yaml::from_reader;
use shadow_rs::shadow;
use std::env;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Instant;
use tracing::{error, info};

shadow!(build);

fn init_tracing(
    level: &'_ str,
    use_ansi: bool,
    logger_provider: Option<&opentelemetry_sdk::logs::SdkLoggerProvider>,
) {
    use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{EnvFilter, fmt};

    // default to configured level from config file
    // override via RUST_LOG env var at runtime
    let rust_log = env::var("RUST_LOG").unwrap_or_default();
    let env_filter = if !rust_log.is_empty() {
        EnvFilter::builder().parse(&rust_log).expect(
            "Invalid RUST_LOG environment variable. Use valid filter directives like 'debug' or 'netcalyx_collector=trace'",
        )
    } else {
        EnvFilter::builder().parse(level).expect(
            "Invalid log level in config file. Expected: trace, debug, info, warn, error, or filter directives like 'netcalyx_collector=debug'",
        )
    };

    let otlp_layer = logger_provider.map(OpenTelemetryTracingBridge::new);

    tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt::layer().with_ansi(use_ansi))
        .with(otlp_layer)
        .try_init()
        .expect("Failed to register tracing subscriber");
}

fn log_info() {
    info!(
        r#"

  __/\\\\\_____/\\\_____________________________________/\\\\\\\\\_________________/\\\\\\________________________________
   _\/\\\\\\___\/\\\__________________________________/\\\////////_________________\////\\\________________________________
    _\/\\\/\\\__\/\\\____________________/\\\________/\\\/_____________________________\/\\\_______/\\\__/\\\_______________
     _\/\\\//\\\_\/\\\_____/\\\\\\\\___/\\\\\\\\\\\__/\\\______________/\\\\\\\\\_______\/\\\______\//\\\/\\\___/\\\____/\\\_
      _\/\\\\//\\\\/\\\___/\\\/////\\\_\////\\\////__\/\\\_____________\////////\\\______\/\\\_______\//\\\\\___\///\\\/\\\/__
       _\/\\\_\//\\\/\\\__/\\\\\\\\\\\_____\/\\\______\//\\\______________/\\\\\\\\\\_____\/\\\________\//\\\______\///\\\/____
        _\/\\\__\//\\\\\\_\//\\///////______\/\\\_/\\___\///\\\___________/\\\/////\\\_____\/\\\_____/\\_/\\\________/\\\/\\\___
         _\/\\\___\//\\\\\__\//\\\\\\\\\\____\//\\\\\______\////\\\\\\\\\_\//\\\\\\\\/\\__/\\\\\\\\\_\//\\\\/_______/\\\/\///\\\_
          _\///_____\/////____\//////////______\/////__________\/////////___\////////\//__\/////////___\////________\///____\///__

  "#
    );
    info!("==================== Git/Source Control Information ====================");
    info!("         Package Version:    {}", build::PKG_VERSION);
    info!("         Commit Hash:        {}", build::COMMIT_HASH);
    info!("         Commit Date:        {}", build::COMMIT_DATE);
    info!("         Branch:             {}", build::BRANCH);
    info!("         Tag:                {}", build::TAG);

    info!("");
    info!("======================== Build Information =============================");
    info!("         Build Time:         {}", build::BUILD_TIME);
    info!("         Rust Build Channel: {}", build::BUILD_RUST_CHANNEL);
    info!("         Operating System:   {}", build::BUILD_OS);
    info!("         Rust Channel:       {}", build::RUST_CHANNEL);
    info!("         Rust Version:       {}", build::RUST_VERSION);
    info!("         Cargo Version:      {}", build::CARGO_VERSION);
    info!("========================================================================");
    info!("");
}

struct CollectorMetrics {
    _health: opentelemetry::metrics::ObservableGauge<u64>,
    _uptime: opentelemetry::metrics::ObservableGauge<f64>,
    _info: opentelemetry::metrics::ObservableGauge<u64>,
}

impl CollectorMetrics {
    fn new(meter: &opentelemetry::metrics::Meter, process_start: Instant) -> Self {
        let health = meter
            .u64_observable_gauge("netcalyx.collector.health")
            .with_description("1 if the collector is healthy, 0 if degraded.")
            .with_callback(move |observer| {
                // TODO: implement actual health checks of the actors
                observer.observe(1, &[]);
            })
            .build();

        // Standard semantic convention:
        // https://opentelemetry.io/docs/specs/semconv/system/process-metrics/#metric-processuptime
        let uptime = meter
            .f64_observable_gauge("process.uptime")
            .with_unit("s")
            .with_description("The time the process has been running in seconds.")
            .with_callback(move |observer| {
                observer.observe(process_start.elapsed().as_secs_f64(), &[]);
            })
            .build();

        let info = meter
            .u64_observable_gauge("netcalyx.collector.info")
            .with_description(
                "Always emits 1 while the collector is running. \
                 Carries version and build metadata as attributes.",
            )
            .with_callback(move |observer| {
                observer.observe(
                    1,
                    &[
                        opentelemetry::KeyValue::new(
                            "package_version",
                            build::PKG_VERSION.to_string(),
                        ),
                        opentelemetry::KeyValue::new("commit_hash", build::COMMIT_HASH.to_string()),
                        opentelemetry::KeyValue::new("commit_date", build::COMMIT_DATE.to_string()),
                        opentelemetry::KeyValue::new("branch", build::BRANCH.to_string()),
                        opentelemetry::KeyValue::new("tag", build::TAG.to_string()),
                        opentelemetry::KeyValue::new("build_time", build::BUILD_TIME.to_string()),
                        opentelemetry::KeyValue::new(
                            "build_rust_channel",
                            build::BUILD_RUST_CHANNEL.to_string(),
                        ),
                        opentelemetry::KeyValue::new("build_os", build::BUILD_OS.to_string()),
                        opentelemetry::KeyValue::new(
                            "rust_channel",
                            build::RUST_CHANNEL.to_string(),
                        ),
                        opentelemetry::KeyValue::new(
                            "rust_version",
                            build::RUST_VERSION.to_string(),
                        ),
                        opentelemetry::KeyValue::new(
                            "cargo_version",
                            build::CARGO_VERSION.to_string(),
                        ),
                    ],
                );
            })
            .build();

        Self {
            _health: health,
            _uptime: uptime,
            _info: info,
        }
    }
}

/// Resource shared by the metrics and logs providers so both report the same
/// service identity.
fn telemetry_resource(config: &TelemetryConfig) -> opentelemetry_sdk::Resource {
    opentelemetry_sdk::Resource::builder()
        .with_service_name(config.service_name().to_string())
        .build()
}

fn init_otlp_metrics(
    config: &TelemetryConfig,
) -> Result<
    opentelemetry_sdk::metrics::SdkMeterProvider,
    Box<dyn std::error::Error + Send + Sync + 'static>,
> {
    use opentelemetry::global;
    use opentelemetry_otlp::{Protocol, WithExportConfig};

    let exporter = opentelemetry_otlp::MetricExporter::builder()
        .with_tonic()
        .with_endpoint(config.url())
        .with_protocol(Protocol::Grpc)
        .with_timeout(config.exporter_timeout)
        .build()?;

    let reader =
        opentelemetry_sdk::metrics::periodic_reader_with_async_runtime::PeriodicReader::builder(
            exporter,
            opentelemetry_sdk::runtime::Tokio,
        )
        .with_interval(config.reader_interval)
        .with_timeout(config.reader_timeout)
        .build();

    let resource = telemetry_resource(config);

    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_reader(reader)
        .with_resource(resource)
        .build();

    global::set_meter_provider(provider.clone());
    Ok(provider)
}

fn init_otlp_logs(
    config: &TelemetryConfig,
) -> Result<
    opentelemetry_sdk::logs::SdkLoggerProvider,
    Box<dyn std::error::Error + Send + Sync + 'static>,
> {
    use opentelemetry_otlp::{Protocol, WithExportConfig};

    let exporter = opentelemetry_otlp::LogExporter::builder()
        .with_tonic()
        .with_endpoint(config.url())
        .with_protocol(Protocol::Grpc)
        .with_timeout(config.exporter_timeout)
        .build()?;

    let resource = telemetry_resource(config);

    let provider = opentelemetry_sdk::logs::SdkLoggerProvider::builder()
        .with_batch_exporter(exporter)
        .with_resource(resource)
        .build();

    Ok(provider)
}

/// Builds the multi-line version/build info string
fn version_info() -> String {
    format!(
        "{}\n  \
         Commit:      {} ({})\n  \
         Branch/Tag:  {} / {}\n  \
         Build Time:  {}\n  \
         Rust:        {} ({})\n  \
         OS:          {}",
        build::PKG_VERSION,
        build::COMMIT_HASH,
        build::COMMIT_DATE,
        build::BRANCH,
        build::TAG,
        build::BUILD_TIME,
        build::RUST_VERSION,
        build::BUILD_RUST_CHANNEL,
        build::BUILD_OS,
    )
}

/// NetCalyx network metrics collector CLI arguments
#[derive(clap::Parser, Debug)]
#[command(
    about = "NetCalyx network telemetry collector",
    long_about = "\
NetCalyx network telemetry collector.

Log level can also be overridden via the RUST_LOG environment variable:

  RUST_LOG=netcalyx_collector=trace netcalyx-collector config.yaml",
    disable_version_flag = true,
    version = version_info()
)]
struct Args {
    /// Path to the YAML config file
    config_file: PathBuf,

    /// Print version and build information, then exit
    #[arg(long, short = 'V', action = clap::ArgAction::Version)]
    version: Option<bool>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let config_file = args.config_file;
    let file = File::open(&config_file)?;
    let reader = BufReader::new(file);
    let config: CollectorConfig = match from_reader(reader) {
        Ok(config) => config,
        Err(err) => {
            return Err(anyhow!("Parsing config file failed: {err}"));
        }
    };

    let mut runtime_builder = tokio::runtime::Builder::new_multi_thread();
    // If num of threads is not configured then the default use all CPU cores is
    // used
    if let Some(num_threads) = config.runtime.threads {
        runtime_builder.worker_threads(num_threads);
    }
    runtime_builder.enable_all();
    let runtime = runtime_builder.build()?;

    // Dedicated runtime for the OTEL metrics PeriodicReader and (optionally)
    // the OTLP log exporter so their export tasks don't compete with the
    // collection/publishing pipeline for worker threads.
    let telemetry_runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let (meter_provider, logger_provider) = {
        // `.enter()` makes the tokio::spawn done inside build() bind to
        // telemetry_runtime.
        let _guard = telemetry_runtime.enter();
        let meter_provider = init_otlp_metrics(&config.telemetry).map_err(|err| anyhow!(err))?;
        let logger_provider = if config.logging.otlp {
            Some(init_otlp_logs(&config.telemetry).map_err(|err| anyhow!(err))?)
        } else {
            None
        };
        (meter_provider, logger_provider)
    };

    init_tracing(
        &config.logging.level,
        config.logging.ansi,
        logger_provider.as_ref(),
    );
    log_info();
    let process_start = Instant::now();

    let result = runtime.block_on(async move {
        let meter = global::meter_provider().meter("netcalyx");
        // Keep the metrics alive for the entire process lifetime.
        let _collector_metrics = CollectorMetrics::new(&meter, process_start);

        let mut handles: Vec<Pin<Box<dyn Future<Output = Result<(), _>>>>> = vec![];

        let admin_api_handles = AdminApiHandles::default();

        if let Some(flow_config) = config.flow {
            let flow_handle = Box::pin(init_flow_collection(flow_config, meter.clone()));
            handles.push(flow_handle);
        }

        if let Some(bmp_config) = config.bmp {
            let bmp_handle = Box::pin(init_bmp_collection(bmp_config, meter.clone()));
            handles.push(bmp_handle);
        }

        if let Some(udp_notif_config) = config.udp_notif {
            let udp_notif_handle = Box::pin(init_udp_notif_collection(
                udp_notif_config,
                admin_api_handles.udp_notif_pipelines.clone(),
                meter.clone(),
            ));
            handles.push(udp_notif_handle);
        }

        // // Purge old entries periodically
        // let purge_timeout = config.flow.template_cache_purge_timeout;
        // let handler_clone = handler.clone();
        // let cleanup_task = tokio::spawn(async move {
        //     if let Some(duration) = purge_timeout {
        //         let mut interval = tokio::time::interval(duration);
        //         loop {
        //             interval.tick().await;
        //             handler_clone
        //                 .purge_unused_peers(Duration::from_secs(360))
        //                 .await
        //                 .expect("failed purge unused_peers");
        //         }
        //     }
        // });

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Termination signal received, gracefully shutting down actors");
                Ok(())
            }
            join_ret = futures::future::try_join_all(handles) => {
                info!("collection and publishing is terminated, shutting down the collector");
                match join_ret {
                    Ok(_) => {
                        Ok(())
                    }
                    Err(err) => {
                        Err(anyhow!(err))
                    },
                }
            }
            admin_api_ret = async {
                match config.admin_api {
                    Some(admin_api_config) => {
                        admin_api::serve(admin_api_config, admin_api_handles, meter).await
                    }
                    None => std::future::pending().await,
                }
            } => {
                error!("Admin API terminated, shutting down the collector");
                admin_api_ret
            }
        }
    });

    // Flush and shut down before the telemetry runtime is dropped
    if let Err(err) = meter_provider.shutdown() {
        error!("Failed to shut down OpenTelemetry meter provider: {err}");
    }
    if let Some(logger_provider) = logger_provider
        && let Err(err) = logger_provider.shutdown()
    {
        error!("Failed to shut down OpenTelemetry logger provider: {err}");
    }

    result
}
