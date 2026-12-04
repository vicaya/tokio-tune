# tokio-tune

[![CI](https://github.com/vicaya/tokio-tune/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vicaya/tokio-tune/actions/workflows/ci.yml?query=branch%3Amain)
[![Tests](https://github.com/vicaya/tokio-tune/raw/badges/main/tests.svg)](https://github.com/vicaya/tokio-tune/actions/workflows/ci.yml?query=branch%3Amain)
[![Coverage](https://github.com/vicaya/tokio-tune/raw/badges/main/coverage.svg)](https://github.com/vicaya/tokio-tune/actions/workflows/ci.yml?query=branch%3Amain)

Data-driven, cross-layer tuning for Rust network services built on **Tokio**,
**Quinn** (QUIC), **Tonic** (gRPC / HTTP/2), **Hyper** (HTTP/1.1 & HTTP/2), and
Linux kernel **sysctls**.

Hand-tuning Tokio runtime scheduler knobs, socket buffers, QUIC/HTTP/2
flow-control windows, and Linux kernel limits is error-prone across host sizes
and network paths (LAN vs WAN). `tokio-tune` replaces scattered hardcoded
constants with a single validated `profile.toml` (`schema_version = 2`):

- **Portable relative expressions:** Size worker pools and buffers relative to
  effective `cgroup` vCPUs and target bandwidth-delay product (`bdp`), with
  per-host-class `[[*.when]]` overrides matched by CPU vendor/model, vCPU
  count, architecture, L3 cache, kernel version, or NUMA topology.
- **Cross-layer coherence:** Verifies socket buffers against OS clamping at
  startup and generates matching Linux `sysctl.d` drop-ins and 3-bucket
  Kubernetes manifests (safe pod sysctls, unsafe pod sysctls, and node-level
  host sysctls) so the kernel never silently caps application buffers.
- **Evidence-gated automated tuning:** Ships a local 3-namespace
  (`client` <-> `path` <-> `server`) runner, an open-loop load generator, an
  in-process runtime/socket probe, and GitHub Actions workflows that evaluate
  candidates across regimes and network scenarios using paired trials with
  alternating order (`AB` on even replicates, `BA` on odd replicates) before
  adopting changes.

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `tokio-tune` | Core `profile.toml` schema v2 parser, `cgroup`/`bdp` expression evaluator, host fingerprinting, `when` resolver, runtime/socket builders, `explain`, and `#[tokio_tune::main]` macro. |
| `tokio-tune-quinn` | Version-pinned `quinn` `0.11` adapter (`transport_config`, `endpoint_config`, `server_config`, `client_config`, `SO_REUSEPORT` multi-endpoint guardrails). |
| `tokio-tune-tonic` | Version-pinned `tonic` `0.14` adapter (`server`, `endpoint`, `bind_tcp_incoming`, `http_connector`). |
| `tokio-tune-hyper` | Version-pinned `hyper` `1` adapter (`http1`, `http2`, `TcpAcceptor`, and `TcpConnector` with `tcp_nodelay`). |
| `tokio-tune-probe` | In-process diagnostic probe exposing Tokio runtime metrics, socket buffer verification, and CPU/netns accounting for benchmark trials. |
| `tokio-tune-loadgen` | Coordinated-omission-free open-loop load generator (QUIC, gRPC, HTTP/1.1) for harness trials. |
| `cargo-tokio-tune` | CLI for `explain`, `check`, `sysctl`, local `env`/`run` trials, GHA pipeline stages (`plan`, `explore`, `fit`, `confirm`, `emit`, `summary`), and AWS Lightsail real-path confirmation (`lightsail-*`, `calibrate`). |
| `examples/ref-server` | Multi-protocol QUIC + gRPC + HTTP/1.1 reference server wired end-to-end with `tokio-tune`. |

## Get Started

### 1. Add dependencies

Add `tokio-tune` (and any protocol adapters your service uses) to your
`Cargo.toml`:

```toml
[dependencies]
tokio = { version = "1", features = ["rt-multi-thread", "net", "time"] }
tokio-tune = { git = "https://github.com/vicaya/tokio-tune" }

# Optional protocol adapters (pick what your service uses):
# tokio-tune-quinn = { git = "https://github.com/vicaya/tokio-tune" }
# tokio-tune-tonic = { git = "https://github.com/vicaya/tokio-tune" }
# tokio-tune-hyper = { git = "https://github.com/vicaya/tokio-tune" }
```

### 2. Write a `profile.toml`

Create a profile (for example `tuning/my-service/profile.toml`) declaring your
target network envelope, Tokio runtime, socket buffers, and protocol sections.
See [`tuning/ref-server/profile.toml`](https://github.com/vicaya/tokio-tune/blob/main/tuning/ref-server/profile.toml)
for a complete multi-protocol example:

```toml
schema_version = 2

[network]
target_rtt = "80ms"
target_bandwidth = "250Mbit"

[runtime.main]
flavor = "multi_thread"
worker_threads = "cgroup"
event_interval = 61
global_queue_interval = "auto"
max_io_events_per_tick = 1024

[socket.quic_public]
recv_buffer = "bdp"
send_buffer = "bdp"
reuse_port = false

[quinn.public]
socket = "quic_public"
endpoints = 1
congestion = "cubic"
receive_window = "bdp * 2"
stream_receive_window = "bdp"
send_window = "bdp * 2"

[h2.grpc]
tcp_nodelay = true
adaptive_window = false
initial_stream_window = "bdp"
initial_connection_window = "bdp * 4"
max_concurrent_streams = 512

[http1.rest]
tcp_nodelay = true
max_buf_size = "400KiB"
```

### 3. Boot your service with `tokio-tune`

#### Option A: `#[tokio_tune::main]` macro

Annotate `async fn main` to embed a fallback profile at compile time while
allowing runtime overrides via the `TOKIO_TUNE_PROFILE` environment variable:

```rust,ignore
#[tokio_tune::main(runtime = "main", embed = "tuning/my-service/profile.toml")]
async fn main(profile: tokio_tune::Profile) -> Result<(), Box<dyn std::error::Error>> {
    // Print the resolved host fingerprint, BDP, matched `when` rules, and effective knobs:
    eprintln!("{}", profile.explain()?);

    // Bind a UDP socket sized to `[socket.quic_public]` and verify OS clamping:
    let (sock, verification) =
        profile.udp_socket_verified("quic_public", "127.0.0.1:0".parse()?)?;
    for warn in &verification.warnings {
        eprintln!("socket clamp warning: {warn}");
    }
    println!("bound {}", sock.local_addr()?);
    Ok(())
}
```

At runtime, setting `TOKIO_TUNE_PROFILE=/etc/my-service/profile.toml` takes
precedence over the embedded profile.

#### Option B: Explicit programmatic API

You can also parse or discover a profile explicitly (using `Profile::discover`,
`Profile::from_file`, or `Profile::from_toml_str`), resolve it for the current
host, build the Tokio runtime, and bind verified sockets directly:

```rust
use tokio_tune::Profile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = Profile::from_toml_str(
        r#"
        schema_version = 2

        [network]
        target_rtt = "80ms"
        target_bandwidth = "250Mbit"

        [runtime.main]
        flavor = "multi_thread"
        worker_threads = "cgroup"
        event_interval = 61

        [socket.quic_public]
        recv_buffer = "bdp"
        send_buffer = "bdp"
        "#,
    )?;

    let resolved = profile.resolve_for_current_host()?;
    assert!(resolved.explain().to_string().contains("[runtime.main]"));

    let rt = resolved.build_runtime("main")?;
    rt.block_on(async move {
        let (sock, _verification) =
            resolved.udp_socket_verified("quic_public", "127.0.0.1:0".parse()?)?;
        assert!(sock.local_addr()?.port() > 0);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
```

### 4. Wire protocol adapters (optional)

Pass the loaded `Profile` into the matching adapter crate for your transport:

```rust,ignore
// Quinn 0.11 (`tokio-tune-quinn`):
let quic_server_cfg = tokio_tune_quinn::server_config(&profile, "public", quic_tls)?;
let quic_endpoint_cfg = tokio_tune_quinn::endpoint_config(&profile, "public")?;

// Tonic 0.14 (`tokio-tune-tonic`):
let grpc_server = tokio_tune_tonic::server(&profile, "grpc")?;
let grpc_incoming = tokio_tune_tonic::bind_tcp_incoming(&profile, "grpc", grpc_addr)?;

// Hyper 1 (`tokio-tune-hyper`):
let http1_builder = tokio_tune_hyper::http1(&profile, "rest")?;
let http1_acceptor = tokio_tune_hyper::TcpAcceptor::from_http1(&profile, "rest", tcp_listener)?;
```

See [`examples/ref-server/src/lib.rs`](https://github.com/vicaya/tokio-tune/blob/main/examples/ref-server/src/lib.rs)
for a complete working server combining all three adapters with
`tokio-tune-probe`.

### 5. Inspect, validate, and emit companion sysctls

Install the CLI from the workspace (or run it directly with
`cargo run -p cargo-tokio-tune --`):

```bash
cargo install --path crates/cargo-tokio-tune

# Explain how the profile resolves on the current host (CPU, cgroup vCPUs, BDP, rules):
cargo tokio-tune explain --profile tuning/ref-server/profile.toml

# Run cross-layer coherence checks (add `--check-host` to inspect live /proc/sys):
cargo tokio-tune check --profile tuning/ref-server/profile.toml --service ref-server

# Emit sysctl/99-ref-server.conf, 3-bucket Kubernetes YAML manifests, and host-notes.md:
cargo tokio-tune sysctl \
  --profile tuning/ref-server/profile.toml \
  --service ref-server \
  --out-dir tuning/ref-server
```

### 6. Automated tuning and regression verification

Define your target binary, workloads, network scenarios, SLOs, and search space
in `tuning/<service>/tokio-tune.toml` (see
[`tuning/ref-server/tokio-tune.toml`](https://github.com/vicaya/tokio-tune/blob/main/tuning/ref-server/tokio-tune.toml)
for a reference setup). You can then:

- **Run trials locally on Linux** (requires `CAP_NET_ADMIN` / `sudo`) after
  building and staging the target binary declared in `[target].run` (for
  `tuning/ref-server/tokio-tune.toml`, `./bin/ref-server`) and
  `tokio-tune-loadgen`:

  ```bash
  cargo build --release -p tokio-tune-ref-server -p tokio-tune-loadgen
  mkdir -p bin
  cp target/release/ref-server target/release/tokio-tune-loadgen bin/
  # `--sudo` drops workload privileges to UID 65534; own the scratch dir by 65534
  # with invoking-group read/traverse permissions so the server can write ca.pem
  # and probe.sock while you can inspect the files.
  sudo install -d -o 65534 -g "$(id -g)" -m 0750 .tokio-tune-work

  cargo tokio-tune env setup --config tuning/ref-server/tokio-tune.toml --sudo
  cargo tokio-tune run \
    --config tuning/ref-server/tokio-tune.toml \
    --profile tuning/ref-server/profile.toml \
    --loadgen-bin ./bin/tokio-tune-loadgen \
    --ca-cert ./.tokio-tune-work/ca.pem \
    --sudo
  cargo tokio-tune env teardown --sudo
  ```

- **Gate PRs or discover updated profiles in GitHub Actions** via
  [`.github/workflows/tokio-tune.yml`](https://github.com/vicaya/tokio-tune/blob/main/.github/workflows/tokio-tune.yml)
  (`mode: verify` or `mode: tune`).
- **Confirm on real WAN paths or production-shaped multi-core hosts** via
  [`.github/workflows/tokio-tune-lightsail.yml`](https://github.com/vicaya/tokio-tune/blob/main/.github/workflows/tokio-tune-lightsail.yml)
  (see [`docs/aws/README.md`](https://github.com/vicaya/tokio-tune/blob/main/docs/aws/README.md))
  and
  [`.github/workflows/tokio-tune-prod-confirm.yml`](https://github.com/vicaya/tokio-tune/blob/main/.github/workflows/tokio-tune-prod-confirm.yml)
  (see [`docs/self-hosted-runners.md`](https://github.com/vicaya/tokio-tune/blob/main/docs/self-hosted-runners.md)).

For the full architecture, statistical guards, and schema reference, see
[`docs/design.md`](https://github.com/vicaya/tokio-tune/blob/main/docs/design.md).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo coverage
```

`cargo coverage` is an alias (in `.cargo/config.toml`) for `cargo llvm-cov`
that fails if line coverage is below 85%. Change `--fail-under-lines` there to
move the threshold. It needs `cargo install cargo-llvm-cov` and
`rustup component add llvm-tools-preview`.

## CI

GitHub Actions runs the same formatting, lint, test, doc, and coverage checks
on pushes to `main` and on pull requests, plus a `cargo check` on the minimum
supported Rust version declared in `Cargo.toml`. The formatting, lint, test
and doc checks run on both x86_64 and aarch64 Linux. Dependabot keeps actions
and crates up to date.

A change that touches only documentation (Markdown files and `LICENSE`, as
decided by `scripts/ci/docs-only.sh`) skips the build and test jobs and runs
only the doctests and rustdoc, since this README is also the crate docs. To
protect `main`, require the `CI passed` check: it passes when every other job
passed or was skipped.

The tests and coverage badges above are generated on every push to `main`
and stored as SVG files on the `badges` branch
(`scripts/ci/publish-badges.sh`, rendered by `scripts/ci/badge.sh`), so they
need no external service and render in a private repository too. The job
that publishes them checks that GitHub serves them as images from the
rendered README (`scripts/ci/verify-badges-render.sh`), and a docs-only push
to `main`, which publishes nothing, runs the same check.

An optional nightly AI maintenance workflow
(`.github/workflows/ai-maintenance.yml`, `.github/actions/ai-maintenance/`)
runs a coding agent in per-attempt containers using an ordered key pool,
opens pull requests from a separate keyless job, and follows up on trusted
review feedback. See `.github/actions/ai-maintenance/README.md` for secrets
and setup.

## License

Copyright Sky Computing LLC. Licensed under the Functional Source License,
Version 1.1, Apache License 2.0 Future License (`FSL-1.1-ALv2`). See `LICENSE`
for the full text.
