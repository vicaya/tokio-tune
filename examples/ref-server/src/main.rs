//! Multi-protocol reference server binary (`ref-server`) exposing QUIC, gRPC,
//! HTTP/1.1, and `tokio-tune-probe` configured via `tokio-tune`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use tokio_tune::Profile;
use tokio_tune_ref_server::{DEFAULT_REF_PROFILE_TOML, RefServerConfig, RefServerHandle};

#[derive(Debug, Parser)]
#[command(
    name = "ref-server",
    about = "Multi-protocol QUIC/gRPC/HTTP reference service configured via tokio-tune"
)]
struct Cli {
    /// QUIC UDP listen address.
    #[arg(long, default_value = "127.0.0.1:4433")]
    quic: SocketAddr,

    /// Tonic gRPC (HTTP/2) TCP listen address.
    #[arg(long, default_value = "127.0.0.1:50051")]
    grpc: SocketAddr,

    /// Hyper HTTP/1.1 TCP listen address.
    #[arg(long, default_value = "127.0.0.1:8080")]
    http: SocketAddr,

    /// Optional loopback TCP bind address for `tokio-tune-probe`.
    #[arg(long)]
    probe_tcp: Option<SocketAddr>,

    /// Optional Unix socket path for `tokio-tune-probe`.
    #[arg(long)]
    probe_unix: Option<PathBuf>,

    /// Path to `tokio-tune` `profile.toml` (falls back to `TOKIO_TUNE_PROFILE`,
    /// then the embedded default profile).
    #[arg(long)]
    profile: Option<PathBuf>,

    /// Runtime section name inside the profile.
    #[arg(long, default_value = "main")]
    runtime: String,

    /// Optional server TLS certificate PEM path.
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// Optional server TLS private key PEM path.
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Write the active server certificate PEM to this path so loadgen clients
    /// can verify TLS cleanly.
    #[arg(long)]
    write_ca_cert: Option<PathBuf>,

    /// Subject Alternative Names when generating a self-signed certificate.
    #[arg(long = "tls-san")]
    tls_sans: Vec<String>,

    /// Optional JSON file written with bound addresses once all listeners are
    /// ready.
    #[arg(long)]
    ready_file: Option<PathBuf>,
}

fn load_profile(path: Option<&PathBuf>) -> Result<Profile, String> {
    if let Some(p) = path {
        return Profile::from_file(p)
            .map_err(|e| format!("failed to load --profile `{}`: {e}", p.display()));
    }
    Profile::discover(Some(DEFAULT_REF_PROFILE_TOML))
        .map(|(p, _)| p)
        .map_err(|e| format!("failed to load profile: {e}"))
}

fn main() {
    if let Err(err) = run() {
        eprintln!("ref-server error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let profile = load_profile(cli.profile.as_ref())?;
    let rt = profile
        .build_runtime(&cli.runtime)
        .map_err(|e| format!("failed to build Tokio runtime `{}`: {e}", cli.runtime))?;

    rt.block_on(async move {
        let mut cfg = RefServerConfig::ephemeral_loopback();
        cfg.quic_addr = cli.quic;
        cfg.grpc_addr = cli.grpc;
        cfg.http_addr = cli.http;
        cfg.probe_tcp = cli.probe_tcp;
        cfg.probe_unix = cli.probe_unix;
        cfg.profile = profile;
        cfg.tls_cert_pem = cli.tls_cert;
        cfg.tls_key_pem = cli.tls_key;
        cfg.write_ca_cert = cli.write_ca_cert;
        if !cli.tls_sans.is_empty() {
            cfg.tls_sans = cli.tls_sans;
        }
        cfg.ready_file = cli.ready_file;

        let handle = RefServerHandle::start(cfg)
            .await
            .map_err(|e| e.to_string())?;
        let info = handle.ready_info();
        eprintln!(
            "ref-server listening: quic={} grpc={} http={} probe_tcp={:?} probe_unix={:?}",
            info.quic_addr,
            info.grpc_addr,
            info.http_addr,
            info.probe_tcp_addr,
            info.probe_unix_path
        );

        wait_for_shutdown_signal().await;
        handle.shutdown().await;
        Ok(())
    })
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
