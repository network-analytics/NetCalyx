# NetCalyx collector daemon

[![Crates.io][crates-badge]][crates-url]
[![Documentation][docs-badge]][docs-url]
[![Apache licensed][apache-badge]][apache-url]


[crates-badge]: https://img.shields.io/crates/v/netcalyx-collector.svg

[crates-url]: https://crates.io/crates/netcalyx-collector

[apache-badge]: https://img.shields.io/badge/license-Apache-blue.svg

[apache-url]: https://github.com/network-analytics/NetCalyx/blob/main/LICENSE

[docs-badge]: https://docs.rs/netcalyx-collector/badge.svg

[docs-url]: https://docs.rs/netcalyx-collector


Work in progress for telemetry collection. Currently supports:

1. IPFIX and NetFlow v9
2. UDP Notif
3. YANG-Push
4. BMP

With publisher towards Kafka and HTTP endpoints.

## Installation

### From RPM (Recommended for RHEL/Rocky/Alma Linux)

Pre-built RPM packages are available on the [GitHub Releases](https://github.com/network-analytics/NetCalyx/releases) page.

1. Download the latest RPM for your architecture (e.g., `netcalyx-collector-X.Y.Z-1.el8.x86_64.rpm`).
2. Install using `dnf` or `rpm`:
   ```bash
   sudo dnf install ./netcalyx-collector-*.rpm
   ```
   The RPM installs the binary to `/usr/bin/netcalyx-collector` and sets the necessary capabilities (`cap_net_raw+ep`).

### From DEB (Recommended for Debian/Ubuntu)

Pre-built DEB packages are available on the [GitHub Releases](https://github.com/network-analytics/NetCalyx/releases) page.

1. Download the latest DEB for your architecture (e.g., `netcalyx-collector-X.Y.Z-1_amd64.deb`).
2. Install using `apt`:
   ```bash
   sudo apt install ./netcalyx-collector-*.deb
   ```
   The DEB installs the binary to `/usr/bin/netcalyx-collector`.
3. If you need raw socket access without running as root, set capabilities manually:
   ```bash
   sudo setcap cap_net_raw+ep /usr/bin/netcalyx-collector
   getcap /usr/bin/netcalyx-collector
   ```

### From Source

To build from source, you need a Rust toolchain installed. We recommend using [rustup](https://rustup.rs/).

1. Clone the repository:
   ```bash
   git clone https://github.com/network-analytics/NetCalyx.git
   cd NetCalyx
   ```
2. Run using cargo:
   ```bash
   cargo run -p netcalyx-collector --release -- crates/collector/config.yaml
   ```
   *Note: You might need to install development libraries such as `libcurl-devel` (or `libcurl4-openssl-dev` on
   Debian/Ubuntu) depending on your OS.*

### Container Image

This crate has a [`Dockerfile`](Dockerfile) that builds the collector from source into a
small Debian based image. It works with Docker and Podman and builds for `linux/amd64` and `linux/arm64`.

1. Build for the architecture of the host. Run this from the repository root, because the build context is the
   whole workspace:
   ```bash
   docker build -f crates/collector/Dockerfile -t netcalyx-collector .
   ```
2. Run with a config file mounted from the host:
   ```bash
   docker run --rm --network host \
     -v "/path/to/config.yaml:/etc/netcalyx/config.yaml:ro" \
     netcalyx-collector /etc/netcalyx/config.yaml
   ```

The image has no config of its own and opens no ports by itself. The listeners and publishers come from the
mounted config. The collector runs as the unprivileged user `netcalyx` with `/var/lib/netcalyx` as its working
directory. That is the only directory the user can write to, so point `yang_schema_store_path` there or mount a volume
for it. The collector does not create the directory itself.

To build both architectures at once, use `docker buildx build --platform linux/amd64,linux/arm64`. The foreign
architecture runs under QEMU and takes much longer than the native one.

## Running the Collector

Run the collector with a specific config file:

```bash
netcalyx-collector /path/to/config.yaml

# Or if running from source:
cargo run -p netcalyx-collector -- /path/to/config.yaml
```

## Configuration

See example configuration files in collector crate root.

Key configuration sections:

- `logging`: Log level configuration
- `runtime`: Tokio runtime settings (thread count)
- `telemetry`: OpenTelemetry exporter settings
- `flow`: IPFIX/NetFlow v9 collection and publishing
- `udp_notif`: UDP Notification collection and publishing

### Logging Configuration

The collector uses `tracing` with `EnvFilter` for flexible log level control.

#### Basic Usage

Set the default log level in your `config.yaml`:

```yaml
logging:
  level: "info" # Valid: trace, debug, info, warn, error
```

#### Runtime Override with `RUST_LOG`

Override the log level at runtime using the `RUST_LOG` environment variable:

```bash
# Set global log level
RUST_LOG=debug cargo run -p netcalyx-collector -- config.yaml

# Filter specific modules
RUST_LOG=netcalyx_collector=trace,tokio=info cargo run -p netcalyx-collector -- config.yaml

# Complex filtering (enable trace for flow, debug for UDP notif)
RUST_LOG="warn,netcalyx_collector::flow=trace,netcalyx_collector::yang_push=debug" \
  cargo run -p netcalyx-collector -- config.yaml
```

#### Filter Syntax Examples

The `EnvFilter` supports powerful filtering directives:

- `debug` - Set global level to debug
- `my_crate=trace` - Enable trace logs for specific crate
- `my_crate::module=info` - Enable info logs for specific module
- `[span_name]=debug` - Enable debug logs within specific span
- `[{field_name}]=trace` - Enable trace logs for events/spans with specific field
- `warn,tokio::net=debug` - Global warn, but debug for tokio::net

#### Precedence

1. **`RUST_LOG` environment variable** (highest priority)
2. **Config file `logging.level`**

**Note**: Invalid log levels or EnvFilters file will cause the collector to exit immediately with a clear error message.

### Telemetry Configuration

The collector exports OpenTelemetry metrics via OTLP/gRPC:

```yaml
telemetry:
  id: "collector-01"
  host: "localhost"
  port: 4317
  exporter_timeout: "10s"
  reader_interval: "30s"
```

Metrics include:

- Message processing rates
- Buffer sizes and backpressure
- Error counts
- Publisher health

## Graceful Shutdown

The collector handles `Ctrl+C` (SIGINT) gracefully:

1. Stops accepting new connections
2. Drains in-flight messages from buffers
3. Shuts down publishers (1s timeout each)
4. Exits cleanly

## Memory Allocator

The collector uses **jemalloc** for better memory efficiency on Linux (via `tikv-jemallocator`).

## Build Information

On startup, the collector logs:

- Git commit hash, branch, and tag
- Build timestamp
- Rust version and toolchain
- Operating system

This is powered by the `shadow-rs` crate.
