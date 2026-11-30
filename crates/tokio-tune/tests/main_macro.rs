#![cfg(feature = "macros")]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[tokio_tune::main(runtime = "main", embed = "tests/fixtures/macro_profile.toml")]
async fn entry_with_profile(
    profile: tokio_tune::Profile,
) -> Result<Option<u32>, tokio_tune::Error> {
    tokio::time::sleep(Duration::from_millis(1)).await;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let _sock = profile.udp_socket("quic_public", addr)?;
    let resolved = profile.resolve_for_current_host()?;
    Ok(resolved.runtime["main"].event_interval)
}

#[tokio_tune::main(runtime = "control", embed = "tests/fixtures/macro_profile.toml")]
async fn entry_zero_args() -> &'static str {
    tokio::time::sleep(Duration::from_millis(1)).await;
    "control-ok"
}

#[tokio_tune::main(embed = "tests/fixtures/macro_profile.toml")]
async fn entry_default_runtime_and_early_return(profile: tokio_tune::Profile) -> Option<u32> {
    let resolved = profile.resolve_for_current_host().ok()?;
    if let Some(ev) = resolved.runtime["main"].event_interval {
        return Some(ev);
    }
    None
}

#[tokio_tune::main(runtime = "main")]
async fn entry_env_only(profile: tokio_tune::Profile) -> Option<u32> {
    let resolved = profile.resolve_for_current_host().unwrap();
    resolved.runtime["main"].event_interval
}

#[derive(Debug, PartialEq, Eq)]
struct DemoServer(Option<u32>);

impl DemoServer {
    #[tokio_tune::main(runtime = "main", embed = "tests/fixtures/macro_profile.toml")]
    async fn start(profile: tokio_tune::Profile) -> Self {
        let resolved = profile.resolve_for_current_host().unwrap();
        Self(resolved.runtime["main"].event_interval)
    }
}

#[tokio_tune::main(runtime = "control", embed = "tests/fixtures/macro_profile.toml")]
async fn entry_cfg_stripped_param(
    #[cfg(target_os = "windows")] _profile: tokio_tune::Profile,
) -> &'static str {
    "cfg-ok"
}

#[tokio_tune::main(runtime = "control", embed = "tests/fixtures/macro_profile.toml")]
async fn entry_impl_termination() -> impl std::process::Termination {
    std::process::ExitCode::SUCCESS
}

#[tokio_tune::main(runtime = "control", embed = "tests/fixtures/macro_profile.toml")]
async fn entry_boxed_error_coercion() -> Result<u32, Box<dyn std::error::Error>> {
    if false {
        return Err(Box::new(std::io::Error::other("skipped")));
    }
    let n = "42".parse::<u32>()?;
    Ok(n)
}

#[test]
fn main_macro_executes_embedded_profile_variants() {
    if std::env::var_os("TOKIO_TUNE_PROFILE").is_none() {
        assert_eq!(entry_with_profile().expect("embedded run"), Some(61));
        assert_eq!(entry_zero_args(), "control-ok");
        assert_eq!(entry_default_runtime_and_early_return(), Some(61));
        assert_eq!(DemoServer::start(), DemoServer(Some(61)));
        assert_eq!(entry_cfg_stripped_param(), "cfg-ok");
        let _ = entry_impl_termination();
        assert_eq!(entry_boxed_error_coercion().unwrap(), 42);
    }
}

#[test]
fn main_macro_supports_runtime_env_override_and_reports_errors() {
    match std::env::var("TOKIO_TUNE_MACRO_CHILD").ok().as_deref() {
        Some("embedded") => {
            assert_eq!(entry_with_profile().expect("embedded fallback"), Some(61));
            return;
        }
        Some("override") => {
            assert_eq!(entry_with_profile().expect("env override"), Some(127));
            assert_eq!(entry_env_only(), Some(127));
            return;
        }
        Some("missing_file") => {
            let _ = entry_with_profile();
            return;
        }
        _ => {}
    }

    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let override_path = std::env::temp_dir().join(format!(
        "tokio-tune-macro-override-{}-{id}.toml",
        std::process::id()
    ));
    fs::write(
        &override_path,
        r#"
schema_version = 2

[runtime.main]
flavor         = "current_thread"
event_interval = 127

[socket.quic_public]
recv_buffer = "64KiB"
send_buffer = "64KiB"
"#,
    )
    .expect("write override profile");

    let exe = std::env::current_exe().expect("current test executable");

    // 1. Unset TOKIO_TUNE_PROFILE uses embedded fallback (event_interval = 61).
    let embedded_out = Command::new(&exe)
        .args([
            "--exact",
            "main_macro_supports_runtime_env_override_and_reports_errors",
            "--nocapture",
        ])
        .env_remove("TOKIO_TUNE_PROFILE")
        .env("TOKIO_TUNE_MACRO_CHILD", "embedded")
        .output()
        .expect("run embedded child");
    assert!(
        embedded_out.status.success(),
        "embedded child failed: {}",
        String::from_utf8_lossy(&embedded_out.stderr)
    );

    // 2. TOKIO_TUNE_PROFILE overrides the embedded profile (event_interval = 127)
    //    and satisfies an env-only #[tokio_tune::main(runtime = "main")] entrypoint.
    let override_out = Command::new(&exe)
        .args([
            "--exact",
            "main_macro_supports_runtime_env_override_and_reports_errors",
            "--nocapture",
        ])
        .env("TOKIO_TUNE_PROFILE", &override_path)
        .env("TOKIO_TUNE_MACRO_CHILD", "override")
        .output()
        .expect("run override child");
    assert!(
        override_out.status.success(),
        "override child failed: {}",
        String::from_utf8_lossy(&override_out.stderr)
    );

    // 3. Invalid TOKIO_TUNE_PROFILE path panics cleanly at startup with diagnostic.
    let missing_path = override_path.with_extension("does-not-exist.toml");
    let missing_out = Command::new(&exe)
        .args([
            "--exact",
            "main_macro_supports_runtime_env_override_and_reports_errors",
            "--nocapture",
        ])
        .env("TOKIO_TUNE_PROFILE", &missing_path)
        .env("TOKIO_TUNE_MACRO_CHILD", "missing_file")
        .output()
        .expect("run missing_file child");
    assert!(!missing_out.status.success());
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&missing_out.stdout),
        String::from_utf8_lossy(&missing_out.stderr)
    );
    assert!(
        combined.contains("tokio-tune failed to load profile"),
        "expected startup failure message, got: {combined}"
    );

    let _ = fs::remove_file(&override_path);
}
