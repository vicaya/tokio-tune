# `tokio-tune` — Task & PR Plan

> **Companion to:** [`docs/design.md`](design.md)
> **Purpose:** Break the design proposal into small, independently reviewable pull requests, track execution status, and tie every `*verify*` assumption and open question in the design doc to a concrete PR gate.

## Status legend

| Badge | Meaning |
|---|---|
| ✅ Merged | Merged to `main` and CI green |
| 🔄 In Progress | Branch/PR open or actively being implemented |
| ⏭️ Ready | All dependencies merged; ready to start |
| ⬜ Planned | Waiting on upstream PRs |
| 🚧 Blocked | Waiting on an external decision or platform verification |

---

## High-level progress

| Phase | Goal | PRs | Status |
|---|---|---:|---|
| **Foundation** | Repo bootstrap, design doc, task plan | 3 / 3 | ✅ Merged |
| **Phase 0 – Core** | Workspace, schema v2, host detect, Tokio builder, `#[tokio_tune::main]` | 0 / 5 | 🔄 PRs #4–#8 ready |
| **Phase 1 – Adapters + sysctl** | quinn/tonic/hyper adapters, derived/baseline sysctl emitter, coherence checks | 0 / 3 | 🔄 PRs #9–#11 ready |
| **Phase 2 – Local harness** | Probe, open-loop loadgen, stats/TOST, 3-netns `LocalNetns` runner | 0 / 4 | 🔄 PRs #12–#15 ready |
| **Phase 3 – GHA fan-out** | `plan`/`explore`/`fit`/`confirm`/`emit`, summary, reusable GHA workflows | 0 / 2 | 🔄 PRs #16–#17 ready |
| **Phase 4 – Smarter search** | Surrogate model + successive halving, sensitivity, searched sysctls, per-class `when` | 0 / 2 | 🔄 PRs #18–#19 ready |
| **Phase 5 – Lightsail tier** | `LightsailProvider`, OIDC/IAM/budget caps, drift/credit guards, janitor, calibration | 0 / 3 | 🔄 PRs #20–#22 ready |
| **Phase 6 – Prod-shaped** | Self-hosted/EC2 providers, separate default-branch workflow, topology & REUSEPORT | 0 / 2 | 🔄 PRs #23–#24 ready |

---

## Dependency graph

```mermaid
flowchart TD
    F1["F1: Bootstrap (#1)"] --> P01["P0.1: Workspace & CI"]
    F2["F2: Design doc (#2)"] --> F3["F3: Task plan"]
    F2 --> P01

    P01 --> P02["P0.2: Schema v2 & exprs"]
    P02 --> P03["P0.3: Host detect & when"]
    P03 --> P04["P0.4: Runtime, sockets & explain"]
    P04 --> P05["P0.5: tokio-tune-macros"]

    P04 --> P11["P1.1: tokio-tune-quinn"]
    P04 --> P12["P1.2: tonic & hyper adapters"]
    P04 --> P13["P1.3: Sysctl emitter & checks"]

    P04 --> P21["P2.1: tokio-tune-probe"]
    P11 --> P22["P2.2: tokio-tune-loadgen"]
    P12 --> P22
    P13 --> P23["P2.3: Harness config & stats"]
    P21 --> P24["P2.4: LocalNetns & Provider"]
    P22 --> P24
    P23 --> P24

    P24 --> P31["P3.1: CI subcommands"]
    P31 --> P32["P3.2: Summary & GHA workflows"]

    P31 --> P41["P4.1: Surrogate & sensitivity"]
    P41 --> P42["P4.2: Searched sysctls & when"]

    P31 --> P51["P5.1: Lightsail provider & IAM"]
    P51 --> P52["P5.2: Real-path probe & calibrate"]
    P32 --> P52
    P52 --> P53["P5.3: Lightsail & janitor workflows"]

    P32 --> P61["P6.1: Self-hosted / EC2 providers"]
    P51 --> P61
    P61 --> P62["P6.2: Topology & REUSEPORT"]
    P11 --> P62
```

Notice the parallelism unlocked after `P0.4`:
- `P0.5` (macros), `P1.1` (quinn), `P1.2` (tonic/hyper), `P1.3` (sysctl), and `P2.1` (probe) can all proceed independently.
- After `P3.1`, Phase 4 (`P4.1`–`P4.2`) and Phase 5 (`P5.1`–`P5.3`) can proceed in parallel.

---

## Working conventions & definition of done

Every implementation PR should satisfy the following before merge:

1. **Branch naming:** `<agent-name>/<kebab-case-summary>` per [`AGENTS.md`](../AGENTS.md).
2. **Rust toolchain & safety:**
   - Rust edition `2024`, MSRV `1.100.1` (`Cargo.toml`), `#![forbid(unsafe_code)]` across workspace crates (use safe wrappers such as `socket2` and `/proc`/`/sys` readers rather than raw `unsafe` FFI).
   - `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`, and `cargo coverage` (≥ 85% line coverage).
3. **CI & reviews:** `CI passed` green on x86_64 and aarch64 (plus MSRV and Coverage), automated code/security review findings addressed, and every inline review thread resolved.
4. **Plan hygiene:** Update the task status table and PR link in this file in the same PR (or immediately on merge) when a task starts or finishes.

---

## Detailed task & PR breakdown

### Foundation

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **F1** | Bootstrap repo from `vicaya/rust-min-template` | `antigravity/bootstrap-from-template` | — | ✅ Merged | [#1](https://github.com/vicaya/tokio-tune/pull/1) (`683b5b2`) |
| **F2** | Add initial design proposal (`docs/design.md`) | `antigravity/design-doc` | — | ✅ Merged | [#2](https://github.com/vicaya/tokio-tune/pull/2) (`664cdfd`) |
| **F3** | Add task/PR breakdown and status (`docs/task-plan.md`) | `antigravity/add-task-plan` | F2 | ✅ Merged | [#3](https://github.com/vicaya/tokio-tune/pull/3) (`0fe4911`) |

---

### Phase 0 — Core Runtime Library & Workspace (`design.md` §3, §4, §12)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P0.1** | Convert repository to multi-crate Cargo workspace and update CI | `antigravity/setup-workspace` | F1, F2 | 🔄 In Progress | [#4](https://github.com/vicaya/tokio-tune/pull/4) |
| **P0.2** | Profile v2 TOML schema, unit/BDP expression engine, and loader | `antigravity/core-schema-expr` | P0.1 | 🔄 In Progress | [#5](https://github.com/vicaya/tokio-tune/pull/5) |
| **P0.3** | Linux host fingerprinting and `when` override resolver | `antigravity/core-host-fingerprint` | P0.2 | 🔄 In Progress | [#6](https://github.com/vicaya/tokio-tune/pull/6) |
| **P0.4** | Tokio runtime builder, socket option applicator/verifier, and `explain` | `antigravity/core-runtime-sockets` | P0.3 | 🔄 In Progress | [#7](https://github.com/vicaya/tokio-tune/pull/7) |
| **P0.5** | `tokio-tune-macros` (`#[tokio_tune::main]`) | `antigravity/tokio-tune-macros` | P0.4 | 🔄 In Progress | [#8](https://github.com/vicaya/tokio-tune/pull/8) |

#### P0.1 — Multi-crate Cargo workspace & CI update
- **Deliverables:**
  - Convert root [`Cargo.toml`](../Cargo.toml) to a Cargo workspace with `[workspace.package]` (`edition = "2024"`, `rust-version = "1.100.1"`, `license-file = "LICENSE"`) and `[workspace.lints]` enforcing `unsafe_code = "forbid"`.
  - Move the core library to `crates/tokio-tune` (keeping root `README.md` linked as crate docs so doctests and badges remain valid).
  - Update [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) and [`.cargo/config.toml`](../.cargo/config.toml) to run `clippy`, `test`, `doc`, `check` (MSRV), and `cargo coverage` across `--workspace`; verify the MSRV `sed` extraction in `ci.yml` reads a single `rust-version` line from `[workspace.package]` in root `Cargo.toml` and verify `publish-badges.sh` sums test counts cleanly across multiple workspace test binaries.
- **Acceptance criteria:** Full CI green on x86_64 & aarch64, MSRV check green, `cargo coverage` ≥ 85%, docs-only PRs still take the fast `Doctests and docs` path.

#### P0.2 — Profile v2 schema, loader, and expression engine (`tokio-tune`)
- **Deliverables:**
  - Implement `schema_version = 2` structs (`[meta]`, `[[meta.validated_on]]`, `[network]`, `[runtime.<name>]` + `[[runtime.<name>.when]]`, `[socket.<name>]`, `[quinn.<name>]`, `[h2.<name>]`, `[http1.<name>]`).
  - Parse human-readable durations (`80ms`, `15s`), bandwidths (`1Gbit`), and byte sizes (`16KiB`, `400KiB`); derive `bdp` from `[network]`.
  - Bounded expression evaluator supporting `cgroup`, `bdp`, arithmetic (`+`, `-`, `*`, `/`), `"auto"`, and safe upper/lower clamping (§4.1).
  - Profile discovery (`TOKIO_TUNE_PROFILE` env var, explicit path, embedded TOML) and cross-reference validation (e.g., `quinn.<name>.socket` must reference an existing `[socket.<name>]`, valid regex/semver in `when` matchers).
- **Acceptance criteria:** Golden test parses the §4.1 TOML excerpt verbatim; unit tests cover unit parsing, BDP math/clamping, unknown `schema_version`, and broken references; line coverage ≥ 85%.

#### P0.3 — Host fingerprinting & `when` override resolver (`tokio-tune`)
- **Deliverables:**
  - Host fingerprint detector collecting `cpu_vendor`, `cpu_model`, `arch`, `cpus` (respecting `std::thread::available_parallelism` and Linux cgroup v1/v2 CPU quotas), `l3_cache`, `kernel` semver, and `numa_nodes`, with non-Linux fallback.
  - Canonical host-class identifier formatting (`{vendor, model, vCPU, arch}`).
  - Deterministic `[[...when]]` matcher supporting exact match, `cpu_model` regex, and `kernel` semver ranges, merging matched overrides into a `ResolvedProfile` with match provenance.
- **Acceptance criteria:** Fixture-driven tests for Intel Xeon, AMD EPYC, ARM64 Neoverse, cgroup v1/v2 quotas, CPU affinity subsets, and non-matching fallback to common defaults.

#### P0.4 — Tokio runtime builder, socket options + verification, and `explain` (`tokio-tune`)
- **Deliverables:**
  - Convert resolved `[runtime.<name>]` to `tokio::runtime::Builder` (`flavor`, `worker_threads`, `max_blocking_threads`, `event_interval`, `global_queue_interval` leaving Tokio's adaptive default unset on `"auto"`, `max_io_events_per_tick`, and optional `disable_lifo_slot` gated behind `#[cfg(tokio_unstable)]`).
  - `Profile::udp_socket` and TCP socket helper via `socket2` applying `recv_buffer`, `send_buffer`, `reuse_port`, and `tcp_nodelay`.
  - Effective-value verification: read back `SO_RCVBUF`/`SO_SNDBUF` via `getsockopt` and log a clear warning when the kernel clamps the requested size (naming the socket section, requested vs effective bytes, and companion sysctl hint, §4.2).
  - `Profile::explain()` producing a structured report of host fingerprint, matched `when` clauses, evaluated expressions, and effective settings.
- **Acceptance criteria:** Integration tests spin up configured Tokio runtimes and UDP/TCP sockets, verify clamp warning behavior (accounting for Linux's 2× kernel buffer bookkeeping), and confirm builds pass both with default flags and with `RUSTFLAGS="--cfg tokio_unstable"`.

#### P0.5 — Proc-macro entry point (`tokio-tune-macros`)
- **Deliverables:**
  - `#[tokio_tune::main(runtime = "...", embed = "...")]` matching §4.2 (`async fn main(profile: tokio_tune::Profile) -> ...`), supporting runtime override via `TOKIO_TUNE_PROFILE`.
  - Re-export behind default-enabled `macros` feature on `tokio-tune`.
- **Acceptance criteria:** Compile-pass tests, `trybuild` compile-fail diagnostic tests for invalid attributes/missing embedded files, and runtime env-override integration test.

---

### Phase 1 — Protocol Adapters & Companion Sysctl Emitter (`design.md` §3, §4, §7)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P1.1** | `tokio-tune-quinn` adapter (quinn 0.11) | `antigravity/adapter-quinn` | P0.4 | 🔄 In Progress | [#9](https://github.com/vicaya/tokio-tune/pull/9) |
| **P1.2** | `tokio-tune-tonic` and `tokio-tune-hyper` adapters | `antigravity/adapters-tonic-hyper` | P0.4 | 🔄 In Progress | [#10](https://github.com/vicaya/tokio-tune/pull/10) |
| **P1.3** | Sysctl emitter, coherence checks, k8s split, and initial `cargo-tokio-tune` CLI | `antigravity/sysctl-emitter-cli` | P0.4 | 🔄 In Progress | [#11](https://github.com/vicaya/tokio-tune/pull/11) |

#### P1.1 — Quinn adapter (`tokio-tune-quinn`)
- **Deliverables:**
  - Version-pinned `tokio-tune-quinn` crate mapping `[quinn.<name>]` (`congestion`: `cubic`/`new_reno`/`bbr`, `initial_rtt`, `receive_window`, `stream_receive_window`, `send_window`, `max_concurrent_bidi_streams`, `initial_mtu`, `mtu_discovery`, `keep_alive_interval`, `max_idle_timeout`, optional `ack_frequency`) to `quinn::TransportConfig`, `quinn::EndpointConfig`, `server_config`, and `client_config`.
  - Guard/warning when `endpoints > 1` (`SO_REUSEPORT` connection-migration caveat, §5).
- **Acceptance criteria:** Unit tests for every field + loopback QUIC handshake and bidirectional stream echo test using `profile.udp_socket` and `tokio_tune_quinn`.

#### P1.2 — Tonic and Hyper adapters (`tokio-tune-tonic`, `tokio-tune-hyper`)
- **Deliverables:**
  - `tokio-tune-tonic`: map `[h2.<name>]` (`tcp_nodelay`, `adaptive_window`, `initial_stream_window`, `initial_connection_window`, `max_concurrent_streams`, `max_frame_size`, `keepalive_interval`) onto `tonic::transport::Server` and client `Endpoint` builders.
  - `tokio-tune-hyper`: map `[http1.<name>]` (`max_buf_size`) and `[h2.<name>]` onto `hyper::server::conn::{http1,http2}::Builder` and client builders, and provide a server TCP accept helper and client TCP connector wrapper that apply `tcp_nodelay` directly on each created/accepted `TcpStream` (since Hyper's connection builders accept an existing I/O stream and have no `tcp_nodelay` setter).
- **Acceptance criteria:** Builder configuration unit tests + loopback HTTP/1.1, HTTP/2, and tonic gRPC round-trip integration tests that explicitly read back `TcpStream::nodelay()` (and fail if `tcp_nodelay` was not applied on both server accept and client connect).

#### P1.3 — Companion sysctl emitter, coherence checks, and CLI skeleton (`cargo-tokio-tune`)
- **Deliverables:**
  - Implement §7 three-tier sysctl model:
    - **Derived:** `net.core.rmem_max`, `wmem_max`, `net.ipv4.tcp_rmem`/`tcp_wmem` (`≈ 2 × bdp`; explicitly **not** driven by userspace `h2` windows), `udp_mem`, `optmem_max`.
    - **Searched:** schema and rendering hooks for empirical kernel knobs (`default_qdisc` + `tcp_congestion_control`, `tcp_notsent_lowat`, `tcp_slow_start_after_idle`, `tcp_autocorking`, `busy_poll`/`busy_read`, `netdev_max_backlog`, `netdev_budget`) carrying trial-verification metadata.
    - **Baseline:** curated defaults (`somaxconn`, `tcp_max_syn_backlog`, `ip_local_port_range`, `tcp_fastopen`, `tcp_mtu_probing`, overridable).
  - Implement all §7.2 coherence checks (hard fail on `socket.*.{recv,send}_buffer > rmem_max/wmem_max`, missing `bbr` module, unverified `default_qdisc`, `busy_poll > 0` without passing CPU guard; warnings on `h2` windows `< bdp` + worst-case userspace buffering report, and kernel UDP GSO ≥ 4.18 / GRO ≥ 5.0 checks).
  - Emit annotated `sysctl/99-<svc>.conf`, `host-notes.md` (NIC coalescing, RPS/XPS, IRQ affinity), and a Kubernetes-safe `k8s-sysctls.yaml` split across three explicit buckets:
    - **Safe namespaced** (for the supported target Kubernetes version's safe sysctl allowlist) → emitted into the default `k8s-sysctls.yaml` pod `securityContext.sysctls`.
    - **Unsafe namespaced** (e.g., `net.core.somaxconn`, `net.ipv4.tcp_notsent_lowat`, `net.ipv4.tcp_congestion_control`) → documented/emitted separately as opt-in settings requiring kubelet `allowedUnsafeSysctls`, never mixed into the default pod manifest.
    - **Host-only** (e.g., `net.core.rmem_max`, `net.core.wmem_max`, `net.core.default_qdisc`, `net.core.netdev_*`) → listed separately for node-level / DaemonSet configuration.
  - Initial `cargo-tokio-tune` binary with `explain`, `check`, and `sysctl` subcommands.
- **Acceptance criteria:** Golden output tests matching §7.3, unit tests covering every §7.2 error and warning path, and YAML/fixture validation confirming neither host-only nor namespaced-but-unsafe sysctls (including an explicit fixture for `net.core.somaxconn`) appear in the default pod manifest while they are properly surfaced in the opt-in `allowedUnsafeSysctls` and node-level outputs.

---

### Phase 2 — Probe, Loadgen & Local Single-VM Harness (`design.md` §6, §8, §10.2, §11)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P2.1** | `tokio-tune-probe` runtime, socket, and netns transport metrics | `antigravity/tokio-tune-probe` | P0.4 | 🔄 In Progress | [#12](https://github.com/vicaya/tokio-tune/pull/12) |
| **P2.2** | `tokio-tune-loadgen` open-loop QUIC/gRPC/HTTP driver + reference target | `antigravity/tokio-tune-loadgen` | P1.1, P1.2 | 🔄 In Progress | [#13](https://github.com/vicaya/tokio-tune/pull/13) |
| **P2.3** | Harness config (`tokio-tune.toml`) and statistical engine (TOST, regimes, minimax) | `antigravity/harness-config-stats` | P1.3 | 🔄 In Progress | [#14](https://github.com/vicaya/tokio-tune/pull/14) |
| **P2.4** | `Provider` trait and 3-netns `LocalNetns` trial runner | `antigravity/local-netns-runner` | P2.1, P2.2, P2.3 | 🔄 In Progress | [#15](https://github.com/vicaya/tokio-tune/pull/15) |

#### P2.1 — Metrics probe (`tokio-tune-probe`)
- **Deliverables:**
  - Snapshot Tokio `RuntimeMetrics` (stable fields + optional `#[cfg(tokio_unstable)]` fields), effective socket buffers (`getsockopt`), process CPU usage, and in-namespace `/proc/net/snmp` & `/proc/net/netstat` deltas (UDP `RcvbufErrors`/`SndbufErrors`, TCP retransmits/drops).
  - Local snapshot endpoint/IPC for the harness to query before and after each trial and cross-check against `ip netns exec <ns> nstat -az` (§8).
- **Acceptance criteria:** Parser tests on `/proc/net/snmp` & `/proc/net/netstat` fixtures (including missing-counter detection), live delta test, builds pass both with default flags and with `RUSTFLAGS="--cfg tokio_unstable"`.

#### P2.2 — Open-loop load generator & reference server (`tokio-tune-loadgen`)
- **Deliverables:**
  - Constant-arrival-rate (open-loop) scheduler free of coordinated omission, HDR latency histograms, goodput/error accounting, loadgen self-CPU saturation telemetry, and `--max-bytes` hard transfer cap (for §10.5 `max_egress_gb`).
  - Pluggable Rust `Workload` trait + built-in drivers for `quinn`, `grpc` (tonic/h2), and `http1` (hyper), plus weighted mixed-traffic execution and optional external wrapper hooks (`oha`/`ghz`/`h2load`).
  - Minimal multi-protocol reference service (`examples/ref-server`) exposing QUIC, gRPC, and HTTP/1.1 endpoints configured via `tokio-tune` for integration testing and CI self-validation.
- **Acceptance criteria:** Open-loop schedule test under artificially stalled responses, HDR histogram accuracy tests, `--max-bytes` hard-stop test, and loopback tests against `examples/ref-server`.

#### P2.3 — Harness config & statistical engine (`cargo-tokio-tune`)
- **Deliverables:**
  - Parse and validate `tokio-tune.toml` (§11: `[target]`, `[[workload]]`, `[[scenario]]`, `[slo]`, `[objective]`, `[space.*]`, `[lightsail]`).
  - Baseline knee calibration search, fixed-regime runner schedule (`idle` 5%, `moderate` 50%, `peak` 90%, `overload` 110%, `knee`), TOST equivalence test on p50/p99 (`max(3%, 50µs)`), paired A/B/A/B evaluation with confidence intervals, idle CPU/request guard (`≤ 1.05×`), network health guard (zero UDP `RcvbufErrors`/`SndbufErrors`, no LAN TCP retransmit increase, discard trial on missing counters), minimax-regret cross-scenario ranking, and `trials-*.jsonl` schema.
- **Acceptance criteria:** Golden parse test for §11 config; deterministic statistical unit tests covering TOST boundary cases, noisy non-equivalence rejection, regression detection, missing-counter discard, and minimax-regret selection.

#### P2.4 — `Provider` trait & 3-netns `LocalNetns` trial runner (`cargo-tokio-tune`)
- **Deliverables:**
  - Define the provider-agnostic `Provider` trait (§10.2: `provision`, `fingerprint`, `exec`, `push`, `teardown`, `estimate_cost`).
  - Implement `LocalNetns` (§8):
    - Three-namespace topology (`client` ↔ `path` router with `ip_forward=1` + netem on both egress interfaces with auto-computed BDP-safe `limit` ↔ `server` with `taskset`/cpuset isolation).
    - Explicit candidate qdisc attachment via `tc qdisc replace dev <veth> root <qdisc>` on endpoint veths + pre/post `tc -s qdisc show` verification (non-zero packet counters; discard trial on failure).
    - Sysctl snapshot → apply (netns-scoped in server ns, host-scoped globally) → run → guaranteed restore.
    - Before/after `ip netns exec server|client nstat -az` snapshots cross-checked against `tokio-tune-probe`.
    - `/proc/stat` steal-time and loadgen CPU saturation sampling → discard and re-queue contaminated trials.
  - CLI commands: `cargo tokio-tune env setup|teardown`, `cargo tokio-tune run`.
- **Acceptance criteria:** Unit tests for netem BDP `limit` math, `tc -s qdisc show`/`nstat`/`/proc/stat` parsers, and contamination discard; privileged Linux integration test running `lan` and `cross_region` trials against `examples/ref-server`.

---

### Phase 3 — GitHub Actions Fan-Out Pipeline & Reporting (`design.md` §9)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P3.1** | CI pipeline subcommands (`plan`, `explore`, `fit`, `confirm`, `emit`) | `antigravity/gha-pipeline-cmds` | P2.4 | 🔄 In Progress | [#16](https://github.com/vicaya/tokio-tune/pull/16) |
| **P3.2** | Summary renderer (`summary`) and GitHub Actions tuning workflows | `antigravity/gha-summary-workflows` | P3.1 | 🔄 In Progress | [#17](https://github.com/vicaya/tokio-tune/pull/17) |

#### P3.1 — CI pipeline subcommands (`cargo-tokio-tune`)
- **Deliverables:**
  - `plan`: in `tune` mode, generate Sobol quasi-random design over `[space.*]`, shard matrix JSON (`--gha-output`), and `plan.json` manifest (every shard carries work for all host classes); in `verify` mode, emit a confirm-only shard plan targeting the **committed** `profile.toml` vs baseline defaults (no `explore`/`fit` stages).
  - `explore` (`tune` mode only): `GhaRunner` wrapper over `LocalNetns`, host fingerprint, baseline calibration, trial execution, writing unique `trials-<shard>-<arch>.jsonl`.
  - `fit` (`tune` mode only): ingest `trials-*.jsonl` after `merge-multiple`, cross-check against `plan.json` (report missing shards explicitly, never silently drop), bucket by full host class `{vendor, model, vCPU, arch}`, emit top-K candidates per class + global.
  - `confirm`: paired A/B/A/B trials (`confirm-<shard>-<arch>.jsonl`) across all regimes × scenarios — comparing top-K candidates vs defaults in `tune` mode, or comparing only the **committed** `profile.toml` vs defaults in `verify` mode (§9.6).
  - `emit`: apply §6.2 guards & §7.2 coherence checks; in `tune` mode write `tuning/<svc>/` bundle (`profile.toml`, `sysctl/`, `k8s-sysctls.yaml`, `host-notes.md`, `report.md`); in `verify` mode evaluate the committed profile without selecting or emitting a replacement and exit non-zero on any class regression or coherence failure.
- **Acceptance criteria:** Separate offline end-to-end simulation tests for both modes:
  - `tune` path: `plan --mode tune` → multi-class synthetic `explore` → `fit` (with missing-shard reporting) → `confirm` → `emit --mode tune`.
  - `verify` path: `plan --mode verify` → `confirm` (skipping `explore`/`fit`) → `emit --mode verify`, including a fixture where the committed profile regresses against defaults while an alternative search candidate would win — asserting that `verify` exits non-zero and neither selects nor emits a replacement profile.

#### P3.2 — Summary renderer & GitHub Actions workflows
- **Deliverables:**
  - `cargo tokio-tune summary --shard <jsonl>` and `summary --report` rendering §9.6 Markdown (`GITHUB_STEP_SUMMARY`: per-class verdict table, `<details>` per-regime table, top knob effects, rejected knobs, §9.5 transferability caveats, artifact/PR links).
  - Template/reusable `.github/workflows/tokio-tune.yml` matching §9.4:
    - Ephemeral GitHub-hosted runners only (`ubuntu-24.04`, `ubuntu-24.04-arm`, generic `target-cpu`; never self-hosted labels on `pull_request`).
    - Flat `bin.tar` artifact downloaded and extracted in every job (`plan`, `explore`, `fit`, `confirm`, `emit`) to preserve exec bits and layout.
    - Least-privilege per-job permissions (write permissions isolated to the final PR-creation/summary job; no `${{ }}` injection in `run:`).
  - Static workflow security/isolation verification script + live `workflow_dispatch` smoke test against `examples/ref-server`.
- **Acceptance criteria:** Snapshot tests for shard and full summaries, static workflow check passing, live GHA `verify` smoke test green on x86_64 (and ARM64 if available).

---

### Phase 4 — Smarter Search, Sensitivity & Per-Class `when` Emission (`design.md` §4.1, §7, §9.2, §12)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P4.1** | Surrogate model (TPE/GP), successive halving, and sensitivity analysis | `antigravity/surrogate-sensitivity` | P3.1 | 🔄 In Progress | [#18](https://github.com/vicaya/tokio-tune/pull/18) |
| **P4.2** | Searched kernel sysctls and full-class `[[...when]]` override emission | `antigravity/searched-sysctls-when` | P4.1 | 🔄 In Progress | [#19](https://github.com/vicaya/tokio-tune/pull/19) |

#### P4.1 — Surrogate model, successive halving, and sensitivity analysis (`cargo-tokio-tune`)
- **Deliverables:**
  - Upgrade `fit` with a surrogate model (TPE / Gaussian Process over mixed log-continuous and categorical `[space.*]` knobs) and successive halving / early pruning of candidates failing low-load TOST or idle CPU guards.
  - Variance-based knob importance attribution populating "Top knob effects" in `report.md` and `summary`.
- **Acceptance criteria:** Deterministic synthetic-objective tests showing sample-efficiency gains over pure Sobol and accurate importance ranking on separable response surfaces.

#### P4.2 — Searched kernel sysctls & full-class `when` emission (`cargo-tokio-tune`)
- **Deliverables:**
  - Enable `[space.sysctl]` exploration (`tcp_notsent_lowat`, `tcp_congestion_control`, `default_qdisc` gated on verified `tc qdisc replace` packet counters, `tcp_slow_start_after_idle`, `tcp_autocorking`, `busy_poll`/`busy_read`, `netdev_max_backlog`, `netdev_budget`).
  - Emit `[[...when]]` overrides in `profile.toml` and per-class `sysctl/99-<svc>.<class>.conf` **only** for a full confirmed host class `{cpu_vendor, cpu_model, arch, cpus}` with a statistically significant class-specific win (§4.1, §9.2), and report class confirmation coverage gaps (e.g., `< 3` confirm runs).
- **Acceptance criteria:** Multi-class confirmation tests verifying strict full-class `when` matchers, coverage-gap warnings, `default_qdisc` counter gating, and `busy_poll` rejection under the idle CPU guard.

---

### Phase 5 — Optional AWS Lightsail Real-Path Validation Tier (`design.md` §10)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P5.1** | `LightsailProvider`, `lightsail-plan` budget/egress caps, ephemeral SSH, IAM docs | `antigravity/lightsail-provider` | P3.1 | 🔄 In Progress | [#20](https://github.com/vicaya/tokio-tune/pull/20) |
| **P5.2** | Real-path probing, drift/credit guards, veto rule, calibration, Kendall τ report | `antigravity/lightsail-realpath-calibrate` | P5.1, P3.2 | 🔄 In Progress | [#21](https://github.com/vicaya/tokio-tune/pull/21) |
| **P5.3** | Default-branch Lightsail & hourly janitor workflows + `lightsail-janitor` | `antigravity/lightsail-workflows-janitor` | P5.2 | 🔄 In Progress | [#22](https://github.com/vicaya/tokio-tune/pull/22) |

#### P5.1 — Lightsail provider, pricing planner, ephemeral SSH, and IAM templates
- **Deliverables:**
  - `LightsailProvider` (AWS SDK) using live `GetBundles` pricing (never hard-coded) and `estimate_cost` including egress beyond bundle allowance and orphaned-instance exposure (`ttl` + ≥ 1 h janitor sweep interval + cron delay margin, §10.5, §10.7).
  - `lightsail-plan` subcommand summing estimates across **all** `[[lightsail.topology]]` entries against `budget_usd`, computing per-job cost & `max_egress_gb` allocations, and rendering the approval summary; per-job live re-estimation aborting before `CreateInstances` if over its allocation.
  - Creation-time tags only (`tokio-tune=true`, `run_id`, `topology`, `expires_at`), `PutInstancePublicPorts` scoped strictly to client IPs (app ports) and GHA runner egress IP (SSH 22), ephemeral client + host SSH keypairs injected via `user-data` (`StrictHostKeyChecking=yes`), `scp` of `bin.tar`, and `DeleteInstance` teardown (never stop).
  - Reference OIDC trust policy, least-privilege IAM policies (read-only plan role, tagged runner role, delete-only janitor role), and delayed monthly AWS Budgets deny-action guidance under `docs/aws/` (§10.5).
- **Acceptance criteria:** Mocked AWS SDK tests covering matrix-wide budget abort, per-job re-estimate abort, tag validation, port CIDR scoping, and error-path deletion.

#### P5.2 — Real-path probing, drift/burst-credit guards, calibration, and reporting
- **Deliverables:**
  - Path probe (`ping`/`mtr`, TCP+UDP iperf3, PMTU, clock offset) and sidecar `ping` across short interleaved A/B/A/B blocks (§10.6).
  - Block voiding & re-queuing on `BurstCapacityPercentage` (`GetInstanceMetricData`) drop, `/proc/stat` steal spike, or median RTT / loss drift.
  - Real-path veto rule in `emit`, `[[meta.validated_on]]` provenance, Kendall τ sim-to-real correlation, `calibrate` proposing updated `[[scenario]]` netem settings in the same PR, and §10.8 "Real-path validation" summary section.
- **Acceptance criteria:** Offline replay tests for burst-credit drain voiding, RTT drift voiding, real-path veto downgrading a free-tier winner, Kendall τ computation, and netem calibration diffs.

#### P5.3 — Default-branch Lightsail workflows & hourly janitor
- **Deliverables:**
  - Default-branch-only Lightsail workflow (`workflow_dispatch` / `schedule` only, never `pull_request`): `lightsail-plan` (read-only role) → `environment: aws-lightsail` (default branch only, required reviewers, OIDC `sub` pinned) → `realpath` matrix (`if: always()` teardown, `timeout-minutes`) → `calibrate` → `emit`.
  - `lightsail-janitor` subcommand + hourly `tokio-tune-janitor.yml` workflow (separate delete-only role): shared-account default deletes only `tokio-tune=true` instances with `createdAt + ttl < now` (IAM-enforced); opt-in age-only sweep enabled **only** when `dedicated_account_id` is configured and matches `sts:GetCallerIdentity` (abort on mismatch).
- **Acceptance criteria:** Unit tests for shared vs verified-dedicated janitor modes (including `GetCallerIdentity` mismatch abort and ignoring creator-supplied `expires_at`), plus static workflow security checks.

---

### Phase 6 — Production-Shaped Topology Confirmation (`design.md` §5, §9.5, §12)

| ID | Task / PR | Branch (suggested) | Depends on | Status | PR |
|---|---|---|---|---|---|
| **P6.1** | Self-hosted / larger-runner / EC2 providers and default-branch confirmation workflow | `antigravity/prod-shaped-providers` | P3.2, P5.1 | 🔄 In Progress | [#23](https://github.com/vicaya/tokio-tune/pull/23) |
| **P6.2** | Topology knob search and `SO_REUSEPORT` + eBPF CID-steering evaluation | `antigravity/topology-reuseport` | P6.1, P1.1 | 🔄 In Progress | [#24](https://github.com/vicaya/tokio-tune/pull/24) |

#### P6.1 — Self-hosted / larger-runner / EC2 providers & confirmation workflow
- **Deliverables:**
  - `SelfHosted` / `Ec2` `Provider` implementations for multi-core production-shaped hosts.
  - Separate default-branch-only confirmation workflow (`workflow_dispatch` / `schedule` + protected environment; never triggered by `pull_request`), plus runner-side deployment docs for runner-group workflow restriction at the protected default-branch ref (or separate trusted repo fallback, §9.5).
- **Acceptance criteria:** Provider contract tests and static workflow check confirming zero `pull_request` triggers on self-hosted workflows.

#### P6.2 — Topology knob search & `SO_REUSEPORT` + CID-steering evaluation
- **Deliverables:**
  - Relative-to-host topology search (`worker_threads` ratios, separate I/O vs compute runtimes, `quinn.endpoints > 1`) with an explicit opt-in guard for `SO_REUSEPORT` connection-migration safety and optional eBPF CID-routing verification/advisory notes (§5).
- **Acceptance criteria:** Multi-core confirmation simulation tests and connection-migration guard unit tests.

---

## Platform assumptions to verify (`*verify*` checklist from `design.md`)

| Assumption (`design.md`) | Verified in PR | Status | Notes |
|---|---|---|---|
| Tokio 1.x builder APIs (`global_queue_interval` adaptive default, `max_io_events_per_tick`, `tokio_unstable` `disable_lifo_slot` & `RuntimeMetrics`) | P0.4 / P2.1 | ✅ Verified | Verified against `tokio 1.54.1`: builder APIs + `#[cfg(tokio_unstable)] disable_lifo_slot` (P0.4), and `RuntimeMetrics` stable (`num_workers`, `num_alive_tasks`, `global_queue_depth`, 64-bit atomic `worker_total_busy_duration`/`worker_park_count`/`worker_park_unpark_count`) plus `#[cfg(tokio_unstable)]` (`num_blocking_threads`, `blocking_queue_depth`, `spawned_tasks_count`, `remote_schedule_count`, `budget_forced_yield_count`, worker poll/steal/overflow/mean_poll_time, and `io_driver_*`) verified in both default and `--cfg tokio_unstable` builds (P2.1) |
| `quinn` 0.11 `TransportConfig` (`ack_frequency`, BBR controller, `EndpointConfig`) | P1.1 | ✅ Verified | Verified against `quinn 0.11.12` / `quinn-proto 0.11.19`: `BbrConfig`/`CubicConfig`/`NewRenoConfig`, `AckFrequencyConfig` (`ack_eliciting_threshold`, `max_ack_delay`), `MtuDiscoveryConfig` (`upper_bound` raised when `initial_mtu > 1452`), `EndpointConfig` (`max_udp_payload_size` default 1472, raised when `initial_mtu > 1472`) |
| Kubernetes safe sysctl allowlist for the target cluster version (vs namespaced-but-unsafe settings requiring `allowedUnsafeSysctls`) | P1.3 | ✅ Verified | Verified against Kubernetes official docs (`sysctl-cluster`): safe set is version-gated (`ip_local_port_range` always safe; `tcp_rmem`/`tcp_wmem` since 1.32 / kernel ≥ 4.15; `tcp_slow_start_after_idle` & `tcp_notsent_lowat` since 1.37); `net.core.somaxconn` & `tcp_congestion_control` remain unsafe namespaced; `rmem_max`/`wmem_max`/`default_qdisc`/`netdev_*`/`udp_mem` are host-only. Enforced with 3-bucket YAML split & `serde_yaml_ng` validation tests. |
| `sch_netem` availability (`linux-modules-extra-$(uname -r)`) and passwordless `sudo` netns/tc on GitHub-hosted `ubuntu-24.04` & `ubuntu-24.04-arm` | P2.4 / P3.2 | ✅ Verified | Verified live on PR #17 GHA runs (`ubuntu-24.04` x86_64 and `ubuntu-24.04-arm` aarch64): `linux-modules-extra-$(uname -r)` + `modprobe sch_netem`, passwordless `sudo`, 3-netns `LocalNetns` topology, `tc qdisc replace`, and `nstat -az` cross-check all succeeded |
| `ubuntu-24.04-arm` availability under repo visibility/plan | P3.2 | ✅ Verified | Verified live on PR #17 GHA runs (`Build generic binaries` + `Confirm` shards on `arm-neoverse-n2-aarch64-2vcpu` with passwordless `sudo`, 3-netns, and `tc netem`) |
| Mermaid chart rendering in `GITHUB_STEP_SUMMARY` vs `report.md` | P3.2 | ✅ Verified | Step summaries render clean Markdown tables + `<details>` (`cargo tokio-tune summary` §9.6) without relying on Mermaid chart support |
| Lightsail IAM condition keys (`aws:ResourceTag` populated during `CreateInstances` tag-on-create; tag-condition support per Lightsail action; lack of bundle/count/spend condition keys) | P5.1 | ⬜ Pending | If `aws:ResourceTag` is not populated on create, dedicated account is mandatory (§10.5) |
| Lightsail non-burstable bundle types and ARM bundle availability per region | P5.1 | ⬜ Pending | Inspect via `aws lightsail get-bundles` |

---

## Open questions (`design.md` §13) & initial defaults

Early phases (Phases 0–2) are **not blocked** by §13 open questions: they implement general mechanisms with configurable defaults below and can be tuned once answers are locked in.

| §13 Question | Gated PR(s) | Initial default until decided |
|---|---|---|
| 1. Deployment envelope (`bdp` target RTT/BW; single vs `internal`/`edge` profiles) | P2.3, P3.2 | `target_rtt = "80ms"`, `target_bandwidth = "1Gbit"`, single profile (schema supports multiple named files/dirs) |
| 2. Workload realism (production trace vs synthetic `[[workload]]` mix) | P2.2, P3.2 | Synthetic weighted mix (`quinn`/`grpc`/`http1`) + pluggable `Workload` trait |
| 3. Deployment target for sysctl (VMs vs Kubernetes vs both) | P1.3 | Emit both `sysctl/99-<svc>.conf` and `k8s-sysctls.yaml` |
| 4. `quinn` usage (HTTP/3 vs custom protocol over streams/datagrams) | P2.2 | Raw quinn stream driver + `Workload` trait for custom protocols |
| 5. Runner budget (public free vs private billed runners; default shard count) | P3.2 | Conservative defaults (`shards = 6` for `verify`, `16` for `tune`), overridable via input |
| 6. `tokio_unstable` acceptable in tuning builds only | P0.4, P2.1 | Gated behind `#[cfg(tokio_unstable)]` (`RUSTFLAGS="--cfg tokio_unstable"` in tuning builds only), off in default builds |
| 7. Lightsail server & client regions | P5.1, P5.3 | Illustrative `use1-hub` topology in example config; user-configured in `tokio-tune.toml` |
| 8. Lightsail `budget_usd` cap & `aws-lightsail` approvers | P5.1, P5.3 | Disabled by default (`enabled = false`), illustrative `budget_usd = 25` |
| 9. Lightsail role (confirm-only vs small host-only knob search) | P5.2 | Confirm-only in v1; `Provider` trait supports search later |
