//! CLI argument parser and execution entrypoint for `tokio-tune-loadgen`.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, ValueEnum};
use tokio_tune::{ByteSize, DurationSpec, Profile};

use crate::{
    ArrivalMode, GrpcDriver, GrpcDriverConfig, Http1Driver, Http1DriverConfig, HttpMethod,
    LoadConfig, LoadReport, PayloadRange, QuinnDriver, QuinnDriverConfig, WeightedWorkload,
    Workload, run_load,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliDriver {
    Quinn,
    Grpc,
    Http1,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliArrival {
    Deterministic,
    Poisson,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliHttpMethod {
    Get,
    Post,
}

#[derive(Debug, Parser)]
#[command(
    name = "tokio-tune-loadgen",
    about = "Open-loop QUIC/gRPC/HTTP load generator for tokio-tune"
)]
struct Cli {
    /// Protocol driver to run.
    #[arg(long, value_enum)]
    driver: CliDriver,

    /// Target address (`host:port` for quinn/http1, or `http://host:port` for grpc).
    #[arg(long)]
    target: String,

    /// Offered arrival rate in requests per second.
    #[arg(long, default_value_t = 100.0)]
    rate: f64,

    /// Measurement duration (e.g. `10s`, `500ms`).
    #[arg(long, default_value = "10s")]
    duration: String,

    /// Warmup duration excluded from latency/goodput stats (e.g. `2s`).
    #[arg(long, default_value = "0ms")]
    warmup: String,

    /// Inter-arrival spacing mode.
    #[arg(long, value_enum, default_value_t = CliArrival::Deterministic)]
    arrival: CliArrival,

    /// Payload size or inclusive range (e.g. `1KiB..64KiB`, `4KiB`).
    #[arg(long, default_value = "1KiB..4KiB")]
    payload: String,

    /// Pooled client connections.
    #[arg(long, default_value_t = 4)]
    connections: usize,

    /// Max concurrent bidirectional streams per QUIC connection.
    #[arg(long, default_value_t = 8)]
    streams_per_conn: usize,

    /// Max concurrent in-flight requests across all workloads.
    #[arg(long, default_value_t = 4096)]
    max_in_flight: usize,

    /// Per-request timeout (e.g. `30s`).
    #[arg(long, default_value = "30s")]
    request_timeout: String,

    /// Post-window drain grace period (e.g. `5s`).
    #[arg(long, default_value = "5s")]
    drain_timeout: String,

    /// Application-layer cap on total bytes transferred (`bytes_tx + bytes_rx`,
    /// e.g. `50MiB`); excludes TLS/QUIC framing, TCP/IP headers, and
    /// retransmissions (hard cloud egress limits in §10.5 additionally require
    /// OS/interface-level accounting).
    #[arg(long)]
    max_bytes: Option<String>,

    /// Enforced per-request maximum response body bytes (e.g. `64KiB`).
    #[arg(long)]
    max_response_bytes: Option<String>,

    /// PEM CA certificate path for QUIC TLS verification.
    #[arg(long)]
    ca_cert: Option<PathBuf>,

    /// TLS SNI / server name for QUIC verification.
    #[arg(long, default_value = "localhost")]
    server_name: String,

    /// gRPC method path (e.g. `api.V1/Get`).
    #[arg(long, default_value = "api.V1/Get")]
    method: String,

    /// HTTP/1.1 verb (`get` or `post`).
    #[arg(long, value_enum, default_value_t = CliHttpMethod::Get)]
    http_method: CliHttpMethod,

    /// HTTP/1.1 path template (supports `{rand}` and `{seq}`).
    #[arg(long, default_value = "/items/{rand}")]
    path: String,

    /// Optional `tokio-tune` profile TOML applied to the client driver.
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Profile section name (defaults: `public` for quinn, `grpc` for grpc, `rest` for http1).
    #[arg(long)]
    profile_section: Option<String>,

    /// Deterministic seed for PRNG arrivals and payloads.
    #[arg(long, default_value_t = 0x544F_4B49_4F54_554E)]
    seed: u64,

    /// Optional output JSON file path (writes to stdout if omitted).
    #[arg(long)]
    out: Option<PathBuf>,

    /// Optional marker file written after driver init + warmup drain finish.
    #[arg(long)]
    warmup_done_file: Option<PathBuf>,

    /// Optional gate file awaited after `--warmup-done-file` before measurement starts.
    #[arg(long)]
    measure_go_file: Option<PathBuf>,

    /// Optional marker file written once measurement + drain finish.
    #[arg(long)]
    measure_done_file: Option<PathBuf>,
}

fn parse_duration(raw: &str, field: &str) -> Result<Duration, String> {
    let spec: DurationSpec = raw
        .parse()
        .map_err(|e| format!("invalid --{field} `{raw}`: {e}"))?;
    Ok(spec.as_duration())
}

/// Entrypoint invoked by `src/main.rs`.
pub async fn run_from_env() -> ExitCode {
    match run_with_args(std::env::args_os()).await {
        Ok(_) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("tokio-tune-loadgen error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Parse CLI arguments and execute the requested load test, writing JSON output
/// to `--out` (or stdout if `--out` is omitted) and returning the [`LoadReport`].
pub async fn run_with_args<I, T>(args: I) -> Result<LoadReport, String>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_from(args).map_err(|e| e.to_string())?;
    let duration = parse_duration(&cli.duration, "duration")?;
    let warmup = parse_duration(&cli.warmup, "warmup")?;
    let request_timeout = parse_duration(&cli.request_timeout, "request-timeout")?;
    let drain_timeout = parse_duration(&cli.drain_timeout, "drain-timeout")?;
    let payload: PayloadRange = cli
        .payload
        .parse()
        .map_err(|e| format!("invalid --payload `{}`: {e}", cli.payload))?;

    let max_bytes = match cli.max_bytes {
        Some(ref raw) => {
            let bs: ByteSize = raw
                .parse()
                .map_err(|e| format!("invalid --max-bytes `{raw}`: {e}"))?;
            Some(bs.as_bytes())
        }
        None => None,
    };

    let max_response_bytes = match cli.max_response_bytes {
        Some(ref raw) => {
            let bs: ByteSize = raw
                .parse()
                .map_err(|e| format!("invalid --max-response-bytes `{raw}`: {e}"))?;
            let n = usize::try_from(bs.as_bytes())
                .map_err(|_| format!("--max-response-bytes `{raw}` exceeds platform usize"))?;
            Some(n)
        }
        None => None,
    };

    let profile = match cli.profile {
        Some(ref path) => Some(
            Profile::from_file(path)
                .map_err(|e| format!("failed to load profile `{}`: {e}", path.display()))?,
        ),
        None => None,
    };

    let mut cfg = LoadConfig::new(cli.rate, duration);
    cfg.warmup = warmup;
    cfg.arrival = match cli.arrival {
        CliArrival::Deterministic => ArrivalMode::Deterministic,
        CliArrival::Poisson => ArrivalMode::Poisson,
    };
    cfg.seed = cli.seed;
    cfg.max_in_flight = cli.max_in_flight;
    cfg.request_timeout = request_timeout;
    cfg.drain_timeout = drain_timeout;
    cfg.max_bytes = max_bytes;
    cfg.warmup_done_file = cli.warmup_done_file;
    cfg.measure_go_file = cli.measure_go_file;
    cfg.measure_done_file = cli.measure_done_file;

    let mut quinn_handle: Option<Arc<QuinnDriver>> = None;
    let workload: Arc<dyn Workload> = match cli.driver {
        CliDriver::Quinn => {
            let addr: SocketAddr = cli
                .target
                .parse()
                .map_err(|e| format!("invalid QUIC target socket addr `{}`: {e}", cli.target))?;
            let ca_path = cli
                .ca_cert
                .ok_or_else(|| "--ca-cert <pem> is required for --driver quinn".to_owned())?;
            let ca_pem = std::fs::read(&ca_path)
                .map_err(|e| format!("failed to read --ca-cert `{}`: {e}", ca_path.display()))?;
            let mut qcfg = QuinnDriverConfig::new(addr, cli.server_name, ca_pem);
            qcfg.payload = payload;
            qcfg.max_response_bytes = max_response_bytes;
            qcfg.connections = cli.connections;
            qcfg.streams_per_conn = cli.streams_per_conn;
            qcfg.seed = cli.seed;
            if let Some(p) = profile {
                let sec = cli.profile_section.unwrap_or_else(|| "public".to_owned());
                qcfg.profile = Some((p, sec));
            }
            let driver = Arc::new(
                QuinnDriver::connect(qcfg)
                    .await
                    .map_err(|e| e.to_string())?,
            );
            quinn_handle = Some(Arc::clone(&driver));
            driver
        }
        CliDriver::Grpc => {
            let mut gcfg = GrpcDriverConfig::new(cli.target, cli.method);
            gcfg.payload = payload;
            gcfg.max_response_bytes = max_response_bytes;
            gcfg.connections = cli.connections;
            gcfg.seed = cli.seed;
            if let Some(p) = profile {
                let sec = cli.profile_section.unwrap_or_else(|| "grpc".to_owned());
                gcfg.profile = Some((p, sec));
            }
            Arc::new(GrpcDriver::connect(gcfg).await.map_err(|e| e.to_string())?)
        }
        CliDriver::Http1 => {
            let addr: SocketAddr = cli.target.parse().map_err(|e| {
                format!("invalid HTTP/1.1 target socket addr `{}`: {e}", cli.target)
            })?;
            let mut hcfg = Http1DriverConfig::new(addr);
            hcfg.method = match cli.http_method {
                CliHttpMethod::Get => HttpMethod::Get,
                CliHttpMethod::Post => HttpMethod::Post,
            };
            hcfg.path_template = cli.path;
            hcfg.payload = payload;
            hcfg.max_response_bytes = max_response_bytes;
            hcfg.connections = cli.connections;
            hcfg.seed = cli.seed;
            if let Some(p) = profile {
                let sec = cli.profile_section.unwrap_or_else(|| "rest".to_owned());
                hcfg.profile = Some((p, sec));
            }
            Arc::new(
                Http1Driver::connect(hcfg)
                    .await
                    .map_err(|e| e.to_string())?,
            )
        }
    };

    let report = run_load(cfg, vec![WeightedWorkload::new(1.0, workload)])
        .await
        .map_err(|e| e.to_string())?;
    if let Some(q) = quinn_handle {
        q.close().await;
    }

    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if let Some(out_path) = cli.out {
        std::fs::write(&out_path, format!("{json}\n"))
            .map_err(|e| format!("failed to write `{}`: {e}", out_path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(report)
}
