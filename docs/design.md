# `tokio-tune` — Automatable, Reusable Tuning for Tokio Services

> **Status:** Draft for review. Nothing described here is implemented yet.
> Items marked *verify* are assumptions about third-party platforms (GitHub
> Actions, AWS Lightsail, Tokio internals) that must be confirmed before or
> during implementation.

**Summary.** `tokio-tune` is a set of crates and a tuning harness that make Tokio service tuning reproducible:

- A **library** configures Tokio, quinn (QUIC), tonic/h2 (gRPC), hyper (REST), and socket options from one TOML **profile**.
- A **harness** searches the knob space against your workload and emits that profile plus a matching **`sysctl.conf`**.
- The objective is **latency-neutral at low load** and **better at high load**, including over cross-region links.
- The search runs on free **GitHub Actions** runners (Intel, AMD, ARM), with results in the workflow summary.
- An optional **AWS Lightsail** tier (§10) confirms results on real inter-region paths.

---

## 1. Does this make sense?

Yes, and the additions make it more valuable. For QUIC and cross-region traffic, the biggest wins usually come from aligning settings **across layers** (Tokio ↔ quinn/h2 windows ↔ socket buffers ↔ kernel limits), not from Tokio alone. A classic silent failure: quinn asks for an 8 MiB `SO_RCVBUF`, the kernel quietly caps it at `net.core.rmem_max` (often 208 KiB), and cross-region throughput collapses. Generating the app profile and the sysctl file **together** fixes this class of bug for good.

Caveats:
- Tokio's defaults are good. Expect small gains on micro-knobs. Expect real gains from cross-layer buffer/window sizing, congestion control, and topology.
- **Static settings can't change with load.** The harness therefore looks for settings that are *neutral at low load* and *better at high load* (§6). Fortunately, many knobs only matter under load (see the regime matrix in §5).
- GitHub runners are small (2–4 vCPU), shared VMs. They're good for **relative** effects, CPU-vendor differences, and kernel/network knobs. **Topology** knobs (worker counts, endpoint sharding) must be expressed relative to host size and confirmed on production-shaped hosts (§9.5).

---

## 2. Goals / Non-goals

| Goals | Non-goals |
|---|---|
| One profile drives Tokio, quinn, tonic/h2, hyper, and socket options | Implementing app-level batching (out of scope; we just don't block it) |
| Companion `sysctl.d` file, kept consistent with the app profile | NIC/driver tuning (ethtool, IRQ affinity): advisory notes only |
| Latency-neutral at low load, better throughput/tail at high load | Live re-tuning of a running process |
| LAN and emulated cross-region (RTT, loss, bandwidth) scenarios | Production traffic replay (v1 uses synthetic open-loop load) |
| CI-native: GitHub Actions fan-out, per-CPU-class profiles, workflow summary, auto-PR | |

---

## 3. Architecture

```mermaid
flowchart LR
    subgraph Libs["Runtime-side crates"]
        CORE["tokio-tune<br/>schema · loader · host detect · resolver"]
        MAC["tokio-tune-macros<br/>#[tokio_tune::main]"]
        QA["tokio-tune-quinn<br/>TransportConfig · EndpointConfig · UDP socket"]
        TA["tokio-tune-tonic<br/>h2 server/channel settings"]
        HA["tokio-tune-hyper<br/>http1/http2 + TCP opts"]
        PROBE["tokio-tune-probe<br/>runtime + socket + nstat metrics"]
    end

    subgraph Tools["Tuning-side"]
        HAR["cargo-tokio-tune<br/>plan · explore · fit · confirm · emit · summary"]
        LG["tokio-tune-loadgen<br/>open-loop QUIC/gRPC/HTTP driver"]
        SYS["sysctl emitter<br/>derived + searched + baseline"]
    end

    APP["Your service"] --> CORE & MAC & QA & TA & HA
    APP -. tuning builds .-> PROBE
    HAR --> LG --> APP
    PROBE --> HAR
    HAR --> SYS
    HAR --> OUT[("tuning/&lt;svc&gt;/<br/>profile.toml · sysctl/*.conf · report.md")]
    OUT --> APP
    OUT --> HOST["/etc/sysctl.d/ or<br/>k8s securityContext"]
```

| Crate | Responsibility |
|---|---|
| `tokio-tune` | Profile schema, discovery, host fingerprint (CPU vendor/model, cores, cgroup, NUMA, kernel), expression engine (`cgroup`, `bdp`, …), validation, Tokio `Builder` |
| `tokio-tune-{quinn,tonic,hyper}` | Thin, **version-pinned** adapters (for example, quinn 0.11) that turn profile sections into the library's config types. Kept as separate crates so a quinn bump doesn't force a core release |
| `tokio-tune-probe` | `RuntimeMetrics`, actual socket buffer sizes (`getsockopt`), `/proc/net/snmp` and `nstat` deltas (UDP `RcvbufErrors`, TCP retransmits) |
| `tokio-tune-loadgen` | Open-loop (constant-arrival-rate) driver. Native QUIC (quinn) and gRPC; wraps `oha`/`ghz`/`h2load` where they fit. Users can plug in a Rust `Workload` trait for custom protocols |
| `cargo-tokio-tune` | Harness, sysctl emitter, CI subcommands, summary renderer |

---

## 4. Profile bundle

```
tuning/api-server/
├── profile.toml            # app-side: tokio + quinn + h2 + http1 + socket
├── sysctl/
│   ├── 99-api-server.conf          # common
│   └── 99-api-server.amd-epyc.conf # only if a class needs different values
├── k8s-sysctls.yaml        # namespaced subset, for pod securityContext
├── host-notes.md           # advisory: NIC coalescing, RPS/XPS, IRQ affinity
└── report.md               # provenance, per-class results, sensitivity
```

### 4.1 `profile.toml` (v2 schema excerpt)

```toml
schema_version = 2

[meta]
generated_by = "cargo-tokio-tune 0.2.0"
git_rev      = "abc1234"
versions     = { tokio = "1.48", quinn = "0.11", tonic = "0.14", hyper = "1.7" }
classes      = ["intel-xeon-8370c", "amd-epyc-7763", "arm64-neoverse-n2"]
scenarios    = ["lan", "cross_region"]
workflow_run = "https://github.com/acme/api/actions/runs/123456"

# Design envelope: used to evaluate `bdp` in expressions
[network]
target_rtt       = "80ms"
target_bandwidth = "1Gbit"          # bdp = 1Gbit/8 × 80ms ≈ 10 MB

# ---------------- Tokio ----------------
[runtime.main]
flavor                 = "multi_thread"
worker_threads         = "cgroup"
max_blocking_threads   = 64
event_interval         = 61         # default; searched
global_queue_interval  = "auto"     # "auto" = Tokio's adaptive tuning (unset)
max_io_events_per_tick = 1024

[[runtime.main.when]]               # per-CPU-class overrides from CI fan-out
# Emitted with the full host class that passed confirmation (§9.2), never a
# broader group unless that group was confirmed too. Unseen classes use the
# common values above.
match = { cpu_vendor = "AuthenticAMD", cpu_model = "EPYC 7763", arch = "x86_64", cpus = 4 }
event_interval = 31

# ---------------- Sockets ----------------
[socket.quic_public]
recv_buffer = "bdp"                 # must be <= net.core.rmem_max (checked, see §7.2)
send_buffer = "bdp"
reuse_port  = false

# ---------------- QUIC (quinn) ----------------
[quinn.public]
socket                      = "quic_public"
endpoints                   = 1      # >1 = SO_REUSEPORT shards (see caveat §5)
congestion                  = "cubic" # cubic | new_reno | bbr
initial_rtt                 = "100ms"
receive_window              = "bdp * 2"
stream_receive_window       = "bdp"
send_window                 = "bdp * 2"
max_concurrent_bidi_streams = 256
initial_mtu                 = 1200
mtu_discovery               = true
keep_alive_interval         = "15s"
max_idle_timeout            = "60s"
# ack_frequency = { ack_eliciting_threshold = 1, max_ack_delay = "25ms" }

# ---------------- gRPC (tonic / h2) ----------------
[h2.grpc]
tcp_nodelay               = true
adaptive_window           = false
initial_stream_window     = "bdp"
initial_connection_window = "bdp * 4"
max_concurrent_streams    = 512
max_frame_size            = "16KiB"
keepalive_interval        = "20s"

# ---------------- REST (hyper http1) ----------------
[http1.rest]
tcp_nodelay  = true
max_buf_size = "400KiB"
```

**New host-match fields:** `cpu_vendor`, `cpu_model` (regex), `arch`, `cpus`, `l3_cache`, `kernel` (semver range), `numa_nodes`.

**New expression variable:** `bdp` (from `[network]`), clamped to safe bounds.

### 4.2 Library API

```rust
#[tokio_tune::main(runtime = "main", embed = "tuning/api-server/profile.toml")]
async fn main(profile: tokio_tune::Profile) -> anyhow::Result<()> {
    // QUIC
    let sock   = profile.udp_socket("quic_public", "0.0.0.0:4433".parse()?)?; // buffers applied + verified
    let server = tokio_tune_quinn::server_config(&profile, "public", tls)?;    // TransportConfig from profile
    let ep     = quinn::Endpoint::new(tokio_tune_quinn::endpoint_config(&profile, "public")?,
                                      Some(server), sock, quinn::default_runtime().unwrap())?;
    // gRPC
    let grpc = tokio_tune_tonic::server(&profile, "grpc")?  // -> tonic::transport::Server builder
        .add_service(MySvc::new());
    // REST
    let rest = tokio_tune_hyper::http1(&profile, "rest")?;
    // ...
}
```

At startup the core library **verifies the effective values**. For example, after `setsockopt(SO_RCVBUF)` it reads `getsockopt` back and logs a loud warning if the kernel clamped the value: *"quic_public recv_buffer: requested 10 MiB, got 416 KiB — install sysctl/99-api-server.conf"*.

---

## 5. Knob regime matrix

This table drives search-space design. Knobs that only take effect under load are "free" with respect to low-load latency neutrality.

| Knob | Low load | High load | High RTT | Notes |
|---|:-:|:-:|:-:|---|
| Tokio `event_interval` | – | ●● | – | Workers park and poll I/O when idle, so it only bites when queues are busy. Lower = fresher I/O, higher = more batching |
| Tokio `global_queue_interval` | – | ● | – | `auto` (adaptive) is a candidate value |
| Tokio `max_io_events_per_tick` | – | ● | – | Burst batching of readiness events |
| Tokio `disable_lifo_slot` (unstable) | ● | ● | – | Affects wake-to-run latency of ping-pong tasks |
| Tokio `worker_threads` | ● | ●● | – | Topology; express relative to `cgroup` |
| quinn windows / socket buffers | – | ● | ●●● | Must be ≥ BDP or throughput is capped |
| quinn `congestion` | – | ● | ●● | BBR vs Cubic on lossy long paths |
| quinn `initial_rtt` | ● | – | ● | First-flight latency on new connections |
| quinn `ack_frequency` | ● | ●● | ● | Fewer ACKs = less CPU, but risky for latency; guarded by the neutrality constraint |
| quinn `endpoints` (REUSEPORT) | – | ●● | – | One endpoint driver ≈ one core. ⚠ Breaks connection migration unless routing is by CID (BPF); off by default |
| h2 windows / `adaptive_window` | – | ● | ●●● | gRPC streaming over WAN |
| `tcp_nodelay` | ●● | ● | ● | Almost always on for RPC |
| `net.ipv4.tcp_notsent_lowat` | ● | ● | ●● | Limits send-side bufferbloat. Key for "neutral at low load, big buffers for WAN" |
| `net.core.default_qdisc=fq` + `tcp_congestion_control=bbr` | – | ● | ●● | TCP only (quinn does its own CC + pacing) |
| `net.ipv4.tcp_slow_start_after_idle=0` | ● | – | ●● | Bursty RPC over WAN after idle periods |
| `net.ipv4.tcp_autocorking` | ● | ● | – | Kernel-level batching of small writes; latency vs throughput |
| `net.core.busy_poll` / `busy_read` | ●● | ● | – | Cuts low-load latency but burns CPU; CPU-per-request constraint applies |
| `net.core.netdev_max_backlog`, `netdev_budget` | – | ●● | – | Burst absorption |
| `rmem_max`/`wmem_max`, `tcp_rmem`/`tcp_wmem`, `udp_mem` | – | ● | ●●● | **Derived** from the app profile (§7) |

(● = matters, ●●● = dominant)

---

## 6. Regime-aware objective

### 6.1 Target shape

```mermaid
xychart-beta
    title "Target: p99 latency vs offered load (illustrative)"
    x-axis "Offered load (% of baseline knee)" [5, 25, 50, 75, 90, 100, 110]
    y-axis "p99 latency (ms)" 0 --> 60
    line "baseline (defaults)" [2.1, 2.2, 2.6, 4.0, 9.0, 25, 58]
    line "tuned" [2.1, 2.2, 2.5, 3.4, 6.0, 12, 30]
```

The curves must overlap at the left (neutral) and separate at the right (better), and the knee should move right.

### 6.2 Procedure

1. **Calibrate** (per host class × scenario): ramp an open-loop rate against the baseline until p99 > SLO or errors appear. That gives the **baseline knee**. All candidates are then tested at the *same absolute rates*.
2. **Regimes** (open-loop / constant arrival rate, so results don't suffer coordinated omission):

   | Regime | Rate | Role |
   |---|---|---|
   | `idle` | 5% knee | **Constraint**: latency equivalence |
   | `moderate` | 50% knee | **Constraint**: latency equivalence |
   | `peak` | 90% knee | **Objective**: minimize p99 |
   | `overload` | 110% knee | **Constraint**: no collapse (goodput ≥ baseline, errors bounded) |
   | `knee` | search | **Objective**: maximize sustainable rate at SLO |

3. **"Latency-neutral" is tested with an equivalence test, not "no significant difference."** Use TOST on p50/p99 with margin `max(3%, 50µs)`. The low-load constraint passes only if equivalence is *demonstrated*.
4. **CPU guard**: at `idle`, CPU-seconds per request ≤ baseline × 1.05. This stops busy-polling from "winning" by burning cores.
5. **Network health guard**: UDP `RcvbufErrors`/`SndbufErrors` = 0 and no TCP retransmit increase in `lan`.
6. **Across scenarios**: final ranking uses **minimax regret** across `{lan, cross_region}`, so a profile that wins big on WAN can't quietly regress LAN.

---

## 7. Companion sysctl generation

### 7.1 Three kinds of kernel knobs

```mermaid
flowchart LR
    P["profile.toml<br/>(buffers, windows, bdp)"] --> D["Derived<br/>formula, always consistent"]
    S["Harness results"] --> E["Searched<br/>empirical, per class/scenario"]
    B["Curated baseline"] --> F["Baseline<br/>safe, workload-agnostic"]
    D & E & F --> X{"Coherence checks"}
    X --> C["99-svc.conf<br/>(annotated)"]
    X --> K["k8s-sysctls.yaml<br/>(namespaced subset)"]
    X --> W["Warnings in report<br/>(host-only knobs)"]
```

| Kind | Examples | How it's chosen |
|---|---|---|
| **Derived** | `net.core.rmem_max`, `wmem_max`, `tcp_rmem`/`tcp_wmem` max, `udp_mem`, `optmem_max` | From the app profile: `rmem_max ≥ max(socket.*.recv_buffer)`, `tcp_rmem.max ≈ 2 × bdp` (kernel buffer accounting includes skb overhead, so the advertised window is a fraction of the buffer), `udp_mem` sized for expected connections × windows. HTTP/2 windows are **not** an input to `tcp_rmem`: h2 flow control counts data already read into userspace but not yet released by the application, so each layer is sized against its own throughput and memory needs |
| **Searched** | `default_qdisc` + `tcp_congestion_control`, `tcp_notsent_lowat`, `tcp_slow_start_after_idle`, `tcp_autocorking`, `busy_poll`/`busy_read`, `netdev_max_backlog`, `netdev_budget` | Part of the search space, scope `host` or `netns`. In trials, the qdisc candidate is attached explicitly with `tc` rather than through `default_qdisc` (§8) |
| **Baseline** | `somaxconn`, `tcp_max_syn_backlog`, `ip_local_port_range`, `tcp_fastopen`, `tcp_mtu_probing` | Curated defaults; overridable |

### 7.2 Coherence checks (fail the emit step unless marked as a warning)
- Every `socket.*.recv_buffer`/`send_buffer` ≤ `rmem_max`/`wmem_max`. Otherwise the kernel silently clamps.
- `tcp_congestion_control = bbr` requires the module to be available, and `fq` is recommended.
- A searched `default_qdisc` value is emitted only if the trials that selected it verified that the qdisc was active in the measured path (§8).
- *Warning:* an h2 connection or stream window below `bdp` caps per-connection or per-stream throughput at the design envelope. The report also lists worst-case userspace buffering (expected connections × `initial_connection_window`) so it can be checked against the service's memory budget. h2 windows are deliberately **not** compared with `tcp_rmem.max`.
- `busy_poll > 0` only if the CPU guard passed.
- Kernel version supports UDP GSO (≥ 4.18) / GRO (≥ 5.0) if the profile assumes quinn-udp offloads.

### 7.3 Example output

```ini
# /etc/sysctl.d/99-api-server.conf
# Generated by cargo-tokio-tune 0.2.0 · profile api-server @ abc1234
# Run: https://github.com/acme/api/actions/runs/123456
# Envelope: rtt=80ms bw=1Gbit (bdp≈10MB) · classes: intel-xeon-8370c, amd-epyc-7763

# --- derived (from profile.toml) ---
# quinn.public socket recv/send_buffer = bdp (10 MB) → needs rmem/wmem_max ≥ 10 MB
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
# TCP autotuning ceiling ≈ 2 × bdp (buffer accounting includes skb overhead).
# h2.grpc windows (stream = bdp, connection = 4 × bdp) live in userspace and don't raise this.
net.ipv4.tcp_rmem = 4096 131072 20971520
net.ipv4.tcp_wmem = 4096 16384 16777216

# --- searched ---
# cross_region peak p99 −31% [−36, −25], lan idle equivalent (TOST p=0.01)
# fq was attached explicitly to the server egress in trials (verified active, §8).
# default_qdisc only affects qdiscs created after it's set, and virtual devices (veth)
# ignore it. Apply before NIC init (sysctl.d + reboot) or run `tc qdisc replace ... fq`.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
# limits unsent data in socket → low-load latency neutral with large buffers
net.ipv4.tcp_notsent_lowat = 131072
net.ipv4.tcp_slow_start_after_idle = 0
# busy_poll rejected: idle CPU/req +38% (guard 5%)

# --- baseline ---
net.core.somaxconn = 4096
net.ipv4.tcp_max_syn_backlog = 8192
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_mtu_probing = 1
```

`k8s-sysctls.yaml` contains only the **network-namespaced** knobs (for example `net.ipv4.tcp_*`, `net.core.somaxconn`). Host-only knobs (for example `net.core.rmem_max`) are listed separately for node-level config such as a DaemonSet or node image.

---

## 8. Trial environment (single VM)

Running client and server on loopback is unrealistic (MTU 65536, no delay), so each trial uses **network namespaces + veth + netem** on one VM. Path emulation is kept separate from the endpoints, so the endpoint qdisc under test and netem are both active in the measured path:

```mermaid
flowchart LR
    subgraph VM["Runner VM (e.g. 4 vCPU)"]
        subgraph NS1["netns: client · cpus 2-3"]
            LG["tokio-tune-loadgen<br/>open-loop QUIC / gRPC / HTTP"]
        end
        subgraph NSR["netns: path (router)"]
            RT["ip_forward=1<br/>netem on both egress ifaces:<br/>delay/jitter/loss/rate"]
        end
        subgraph NS2["netns: server · cpus 0-1"]
            SVC["service under test<br/>TOKIO_TUNE_PROFILE=candidate.toml<br/>+ netns-scoped sysctls"]
        end
        LG <-->|"veth, MTU 1500<br/>candidate qdisc (tc)"| RT
        RT <-->|"veth, MTU 1500<br/>candidate qdisc (tc)"| SVC
        H["harness (root ns)<br/>host sysctls · /proc/stat steal<br/>nstat via ip netns exec (client, server)"]
    end
```

- **CPU isolation**: the server is pinned with `taskset`/cgroup `AllowedCPUs`. `std::thread::available_parallelism` respects affinity, so `worker_threads = "cgroup"` resolves correctly.
- **Scenarios** (netem on the router namespace's two egress interfaces, so each direction gets half the RTT, and the rate bottleneck queue sits in the path as it would on a real link):
  ```toml
  [[scenario]]
  name  = "lan"
  netem = {}
  [[scenario]]
  name  = "cross_region"            # ≈ 80 ms RTT
  netem = { delay = "40ms", jitter = "2ms", loss = "0.05%", rate = "1gbit", limit = 20000 }
  ```
  ⚠ netem's default `limit` (1000 packets) is far below BDP at 1 Gbit × 80 ms (~7k packets), so the harness computes and sets it automatically.
- **Qdisc candidates**: veth devices ignore `net.core.default_qdisc` and default to `noqueue` ([kernel docs](https://docs.kernel.org/admin-guide/sysctl/net.html#default-qdisc)), so the harness never relies on that sysctl in trials. It maps the searched `default_qdisc` value to an explicit `tc qdisc replace dev <veth> root <qdisc>` on the server and client endpoint veths. These are the sender-side egress queues where `fq` pacing matters. The harness verifies each trial with `tc -s qdisc show`: the candidate must be installed before the run and show non-zero packet counters after it. A trial that fails this check is discarded rather than scored.
- **Sysctls**: snapshot → apply candidate → run → restore. Netns-scoped knobs are set inside the server namespace. Host-scoped knobs are applied globally (the runner is ephemeral anyway).
- **Transport counters are per network namespace.** `nstat` and `/proc/net/snmp` in the root namespace don't see the endpoints' UDP `RcvbufErrors`, retransmits or drops. The harness takes before/after snapshots inside each endpoint namespace (`ip netns exec server nstat -az`, and likewise for `client`) and cross-checks them against the deltas the in-process `tokio-tune-probe` reports. The §6.2 guards use the server and client namespace deltas. A trial with missing counters is discarded rather than scored as "no drops".
- **Contamination detection**: sample `/proc/stat` steal time and the load generator's own CPU saturation during each trial. If either exceeds its threshold, the trial is discarded and re-queued.

---

## 9. GitHub Actions pipeline

### 9.1 Facts it's built around
- GitHub-hosted x64 Linux runners are Azure VMs whose CPU model **varies by assignment** (Intel Xeon, e.g. Platinum 8272CL/8370C, or AMD EPYC, e.g. 7763). **You can't pick the model**, but you can fingerprint it.
- ARM64 runners (`ubuntu-24.04-arm`) add a third class (availability depends on repo visibility and plan; verify).
- Passwordless `sudo` lets the harness use netns, netem, and sysctl. `sch_netem` may need `linux-modules-extra-$(uname -r)`; `env setup` handles this.
- Limits that shape the design: 6 h per job, 256 jobs per matrix, plan-dependent concurrency (for example, 20 jobs on Free).

### 9.2 Strategy: oversample, fingerprint, bucket
Since the CPU model is random, the workflow **oversamples shards** and groups results afterwards by *host class* = `{vendor, model, vCPU, arch}`. Every shard carries work for **all** classes and runs whichever matches the VM it lands on. The aggregate job reports coverage gaps, such as "amd-epyc: only 2 confirm runs (< 3 required)."

### 9.3 Job graph

```mermaid
flowchart TD
    T["trigger: workflow_dispatch (tune)<br/>schedule weekly (verify)<br/>PR touching Cargo.lock or tuning/ (verify)"] --> B
    B["build (matrix: x64, arm64)<br/>release binaries, generic target-cpu<br/>same binary for every class"] --> P
    P["plan<br/>Sobol design → shard matrix JSON"] --> E
    E["explore (matrix: N shards × runner labels)<br/>env setup → fingerprint → calibrate knee<br/>→ run assigned design points → trials.jsonl"] --> A
    A["fit (aggregate)<br/>bucket by host class · surrogate model (TPE/GP)<br/>→ top-K candidates per class + global"] --> C
    C["confirm (matrix: M shards)<br/>fingerprint → paired A/B/A/B vs baseline<br/>all regimes × scenarios"] --> F
    F["emit + summary<br/>per-class when-overrides · sysctl · report.md<br/>GITHUB_STEP_SUMMARY · open PR"]
    E -. per-shard mini summary .-> S[(Job summaries)]
    C -. per-shard mini summary .-> S
```

**Budget math (example):** 2 scenarios × 4 fixed regimes × 3 reps × 20 s, plus warmup ≈ 9 min per trial, so about 35 trials per 6 h job. 16 explore shards ≈ 500 trials. 12 confirm shards ≈ 3–4 confirmations per class.

### 9.4 Workflow sketch

```yaml
name: tokio-tune
on:
  workflow_dispatch:
    inputs:
      mode:   { type: choice, options: [tune, verify], default: tune }
      shards: { type: string, default: "16" }
  schedule: [{ cron: "0 6 * * 1" }]
  pull_request: { paths: ["Cargo.lock", "tuning/**"] }

permissions: { contents: write, pull-requests: write }

jobs:
  build:
    # Ephemeral GitHub-hosted runners only; never add self-hosted labels to a
    # pull_request-triggered workflow (§9.5).
    strategy: { matrix: { runner: [ubuntu-24.04, ubuntu-24.04-arm] } }
    runs-on: ${{ matrix.runner }}
    steps:
      - uses: actions/checkout@v4
      - run: cargo build --release --locked -p api --features tokio-tune-probe
      - run: cargo install --locked cargo-tokio-tune tokio-tune-loadgen --root dist
      # Ship one flat tarball: download-artifact resets modes to 644 and keeps
      # multi-path directory structure, so a tar preserves exec bits and layout.
      - run: cp target/release/api dist/bin/ && tar -C dist -cf bin.tar bin
      - uses: actions/upload-artifact@v4
        with: { name: "bin-${{ runner.arch }}", path: bin.tar }

  plan:
    needs: build
    runs-on: ubuntu-24.04
    outputs: { matrix: "${{ steps.p.outputs.matrix }}" }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4               # fresh runner: fetch the harness
        with: { name: "bin-${{ runner.arch }}" }
      - run: tar -xf bin.tar                              # → ./bin/{cargo-tokio-tune,tokio-tune-loadgen,api}
      - id: p
        run: ./bin/cargo-tokio-tune plan -c tokio-tune.toml --mode ${{ inputs.mode || 'verify' }}
             --shards ${{ inputs.shards || 6 }} --gha-output >> "$GITHUB_OUTPUT"

  explore:
    needs: plan
    if: ${{ inputs.mode == 'tune' }}
    strategy:
      fail-fast: false
      matrix: ${{ fromJSON(needs.plan.outputs.matrix) }}   # {shard:[…], runner:[…]}
    runs-on: ${{ matrix.runner }}
    timeout-minutes: 350
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with: { name: "bin-${{ runner.arch }}" }
      - run: tar -xf bin.tar                              # restores exec bits
      - run: sudo ./bin/cargo-tokio-tune env setup        # netns, veth, netem module, cpusets
      # Unique per shard × arch: fit downloads with merge-multiple, where
      # colliding filenames are last-writer-wins.
      - run: echo "TRIALS=trials-${{ matrix.shard }}-${{ runner.arch }}.jsonl" >> "$GITHUB_ENV"
      - run: ./bin/cargo-tokio-tune explore --shard ${{ matrix.shard }} --out "$TRIALS"
      - run: ./bin/cargo-tokio-tune summary --shard "$TRIALS" >> "$GITHUB_STEP_SUMMARY"
        if: always()
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: "explore-${{ matrix.shard }}-${{ runner.arch }}", path: "${{ env.TRIALS }}" }

  # Every job below that runs the harness starts with the same
  # download-artifact bin-${{ runner.arch }} + `tar -xf bin.tar` steps.
  fit:      # download pattern explore-*, merge-multiple → trials-*.jsonl (one per shard × arch)
            # → cross-checks files against the plan; missing shards are reported, never silently dropped
  confirm:  # same shape as explore (confirm-<shard>-<arch>.jsonl); paired A/B for the matching class
  emit:     # download confirm-* → profile.toml, sysctl/, report.md
            # → summary >> $GITHUB_STEP_SUMMARY → gh pr create (tune) / fail on regression (verify)
```

**Build note:** binaries use a generic `target-cpu`, so every class runs the *same* code and differences can be attributed to tuning, not codegen.

### 9.5 Transferability (be honest in the report)
| Learned on GH runners | Transfers to prod? |
|---|---|
| Kernel/network knobs, buffer coherence, CC choice, WAN scenarios | ✅ mostly |
| Micro scheduler knobs (`event_interval`, LIFO, `max_io_events_per_tick`) | 🟡 direction usually holds; magnitude varies |
| CPU-vendor deltas (Intel vs AMD vs ARM) | 🟡 same micro-arch family only |
| Topology (`worker_threads`, `endpoints`, separate runtimes) at 2 server cores | ❌ re-confirm on prod-shaped larger GitHub-hosted runners, or on self-hosted runners in a **separate default-branch-only workflow** (`workflow_dispatch`/`schedule` + protected environment; **never** add self-hosted labels to the `pull_request`-triggered workflow, since fork PRs touching `tuning/**` run `cargo build` / `build.rs` and would gain code execution on a persistent host). Enforce that separation on the runner side too: restrict the self-hosted runner group to the specific confirmation workflow at the protected default-branch ref so no other workflow in the repo can schedule jobs onto it; where runner-group workflow restrictions are unavailable, place the self-hosted runner in a separate trusted repository with no PR workloads |

### 9.6 Workflow summary (rendered by `cargo tokio-tune summary`)

Each explore/confirm job writes a short summary: class, steal %, trials completed, best-so-far. The **emit** job writes the main report:

```markdown
## 🎛️ tokio-tune · api-server · `tune` @ abc1234

| Host class | Runs | Verdict | Peak p99 (cross_region) | Knee rps (lan) | Low-load latency |
|---|---|---|---|---|---|
| intel-xeon-8370c · 4 vCPU | 7 | ✅ adopt | 41.0 → 28.3 ms (−31%) | 18.2k → 19.9k (+9%) | ➖ equivalent |
| amd-epyc-7763 · 4 vCPU    | 5 | ✅ adopt | 38.5 → 27.9 ms (−28%) | 21.0k → 22.6k (+8%) | ➖ equivalent |
| arm64-neoverse-n2 · 4 vCPU| 4 | ➖ keep defaults (tokio) · ✅ sysctl | — | +1% (n.s.) | ➖ equivalent |

<details><summary>Per-regime detail (amd-epyc-7763, cross_region)</summary>

| Regime | p50 | p99 | CPU/req | UDP RcvbufErrors |
|---|---|---|---|---|
| idle 5% | 80.4 → 80.4 ms | 81.9 → 81.8 ms | 1.00× | 0 → 0 |
| peak 90% | … | … | 0.94× | 1,204 → 0 |
</details>

**Top knob effects:** `quinn.receive_window` ▇▇▇▇▇ · `rmem_max` ▇▇▇▇ · `tcp_notsent_lowat` ▇▇ · `event_interval` ▇ (AMD only)
**Rejected:** `busy_poll=50` (idle CPU/req +38%), `endpoints=2` (migration risk, +2% n.s.)
📦 Artifacts: profile.toml · sysctl/ · report.md · trials.jsonl · 🔀 PR #482
```

Tables and `<details>` render in job summaries. If Mermaid charts turn out not to render in step summaries, `report.md` in the PR still renders them (verify during Phase 3).

`verify` mode posts the same table, comparing the **committed** profile against defaults. It fails the check if any class regresses or a coherence check fails, which catches drift after Tokio, quinn, or kernel image upgrades.

---

## 10. Optional realistic tier: AWS Lightsail across regions

Once the free GitHub pipeline is validated, an **opt-in** tier confirms candidates on **real inter-region paths**: real RTT and jitter, real loss patterns, real path MTU, real host-level sysctls, and real NIC/hypervisor behavior. Netem can't fully emulate any of these.

### 10.1 Role in the pipeline: confirm and calibrate, not search

| | Free tier (GHA + netem) | Lightsail tier |
|---|---|---|
| Purpose | Broad search, CPU-class bucketing | **Confirm** top-K, **calibrate** netem, test host-only knobs |
| Trials | Hundreds | Tens (top-K + baseline, paired) |
| Network | Emulated | Real AWS inter-region paths (public IPs, AWS backbone) |
| Cost | Free (public repo) | Hourly-billed instances + egress beyond bundle allowance |
| Trigger | Every `tune`/`verify` | `lightsail: true` on a `workflow_dispatch`/scheduled run **of the default branch only**, **plus environment approval**. Never from pull-request code (§10.5) |

It answers three questions:
1. Do the free-tier winners still win on real paths? (sim-to-real agreement)
2. Are the netem scenarios realistic? Measured path stats are fed back into the `[[scenario]]` definitions.
3. Do host-scoped sysctls (`rmem_max`, qdisc, CC) behave as derived on a real kernel and NIC?

### 10.2 Provider abstraction

```mermaid
classDiagram
    class Provider {
        <<trait>>
        +provision(topology) Nodes
        +fingerprint(node) HostClass
        +exec(node, cmd)
        +push(node, files)
        +teardown(run_id)
        +estimate_cost(topology, duration) Usd
    }
    class LocalNetns {
        netns, veth, netem
    }
    class GhaRunner {
        LocalNetns on a hosted runner
    }
    class Lightsail {
        OIDC creds, tags, TTL, SSH
    }
    class SelfHosted {
        future: EC2 or bare metal
    }
    Provider <|.. LocalNetns
    Provider <|.. GhaRunner
    Provider <|.. Lightsail
    Provider <|.. SelfHosted
```

Trial logic (regimes, TOST, paired A/B, summary) is **provider-agnostic**. Only node lifecycle and transport differ. The same code also leaves room for EC2 later.

### 10.3 Topology: hub server, multi-region clients

```mermaid
flowchart LR
    subgraph USE1["us-east-1"]
        S["server node<br/>service under test<br/>candidate profile + sysctl"]
        C0["client: same_region<br/>(private IP)"]
    end
    C1["client · us-east-2<br/>cross_region_near ~12ms"]
    C2["client · eu-west-1<br/>cross_region_far ~70ms"]
    C3["client · ap-northeast-1<br/>intercontinental ~150ms"]
    GHA["GHA orchestrator job<br/>(SSH over ephemeral keys)"]

    C0 <--> S
    C1 <--> S
    C2 <--> S
    C3 <--> S
    GHA -. control .-> S & C0 & C1 & C2 & C3
```

RTTs are illustrative; the harness measures them. Several hub topologies (for example a `use1-hub` and an `euw1-hub`) run as **parallel matrix jobs**. Each job owns its nodes end to end.

```toml
[lightsail]
enabled        = false
role_arn       = "arn:aws:iam::123456789012:role/tokio-tune-lightsail"
budget_usd     = 25            # preflight cap on *estimated* spend for the whole run (summed across
                               # topologies); not a real-time billing cutoff (§10.5, §10.7)
ttl            = "4h"          # age (by Lightsail's createdAt) at which an orphaned instance becomes
                               # eligible for janitor cleanup; budget ≥1h + cron delay (§10.5)
max_egress_gb  = 200           # hard traffic cap for the run, split per job by lightsail-plan (§10.5)
# dedicated_account_id = "123456789012"  # opt-in: enables age-only janitor sweep after STS check (§10.5)
blueprint      = "ubuntu_24_04"
ip_address_type = "dualstack"

[[lightsail.topology]]
name   = "use1-hub"
server = { region = "us-east-1", bundle = "large_3_0" }      # ids from `aws lightsail get-bundles`
clients = [
  { region = "us-east-1",      bundle = "medium_3_0", scenario = "same_region" },
  { region = "us-east-2",      bundle = "medium_3_0", scenario = "cross_region_near" },
  { region = "eu-west-1",      bundle = "medium_3_0", scenario = "cross_region_far" },
  { region = "ap-northeast-1", bundle = "medium_3_0", scenario = "intercontinental" },
]
```

### 10.4 Lightsail specifics the design must handle

| Concern | Handling |
|---|---|
| **Burstable CPU.** General-purpose bundles run on CPU burst credits. Sustained load drains them, the instance is throttled, and results become garbage | Poll `BurstCapacityPercentage` (GetInstanceMetricData) and `/proc/stat` steal time. Short load blocks with cool-downs. A trial is **void** if credits fall below a threshold. Prefer larger bundles for the server, and non-burstable bundle types if they exist in your regions (verify). Client nodes are oversized relative to the load they generate |
| **x86 only** (no ARM bundles, to verify) | ARM classes remain free-tier-only. The report marks them as "not real-path validated" |
| **Unknown CPU model** | Same fingerprinting as GHA. Results bucket into the same host classes |
| **No cross-region private networking** | Clients reach the server over public IPv4/IPv6. That's realistic for cross-region callers. Same-region clients use the private IP |
| **Firewall** | `put-instance-public-ports`: UDP 4433 (QUIC), TCP 50051/8080 open **only to client node IPs**. SSH 22 open **only to the GHA runner's current egress IP** |
| **Stopped instances still bill** | Nodes are never just stopped, always **deleted** (teardown + janitor) |
| **Egress** | `estimate_cost` adds expected bytes (rate × payload × duration × trials) against the bundle transfer allowance. The plan aborts if the **sum over all topologies** would exceed `budget_usd` (§10.7) |
| **Pricing** | Read from `get-bundles` at plan time (monthly price → hourly), never hard-coded |

### 10.5 Auth (OIDC "WIF") and least privilege

- GHA authenticates through **GitHub OIDC → `sts:AssumeRoleWithWebIdentity`** using `aws-actions/configure-aws-credentials` (`role-to-assume`). No long-lived AWS keys.
- **Trust policy** pins `token.actions.githubusercontent.com:sub` to `repo:acme/api:environment:aws-lightsail`. Only jobs bound to the protected environment, which has required reviewers, can assume the role.
- **Permissions policy** (sketch, scoped by tag; verify tag-condition support per Lightsail action):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid": "ReadOnly", "Effect": "Allow", "Resource": "*",
      "Action": ["lightsail:GetBundles", "lightsail:GetBlueprints", "lightsail:GetRegions",
                 "lightsail:GetInstances", "lightsail:GetInstance", "lightsail:GetInstanceMetricData"] },
    { "Sid": "CreateOnlyTagged", "Effect": "Allow", "Resource": "*",
      "Action": ["lightsail:CreateInstances"],
      "Condition": { "StringEquals": { "aws:RequestTag/tokio-tune": "true" },
                     "Null": { "aws:RequestTag/run_id": "false", "aws:RequestTag/topology": "false",
                               "aws:RequestTag/expires_at": "false" },
                     "ForAllValues:StringEquals": { "aws:TagKeys": ["tokio-tune", "run_id", "topology", "expires_at"] } } },
    { "Sid": "TagOnlyOwned", "Effect": "Allow", "Resource": "*",
      "Action": ["lightsail:TagResource"],
      "Condition": { "StringEquals": { "aws:RequestTag/tokio-tune": "true",
                                       "aws:ResourceTag/tokio-tune": "true" },
                     "ForAllValues:StringEquals": { "aws:TagKeys": ["tokio-tune", "run_id", "topology", "expires_at"] } } },
    { "Sid": "MutateOnlyTagged", "Effect": "Allow", "Resource": "*",
      "Action": ["lightsail:DeleteInstance", "lightsail:PutInstancePublicPorts"],
      "Condition": { "StringEquals": { "aws:ResourceTag/tokio-tune": "true" } } }
  ]
}
```

- **The ownership tag can't be self-assigned.** Tags are only ever supplied in the `CreateInstances` request, never in a separate `TagResource` call afterwards. Lightsail authorizes tag-on-create through `lightsail:TagResource` as well, so `TagOnlyOwned` requires the **target resource to already carry** `tokio-tune=true` (`aws:ResourceTag`) in addition to the request tag. A newly created instance satisfies this from its creation-time tags. A pre-existing instance without the tag doesn't, so it can't be adopted and then deleted through `MutateOnlyTagged`. `UntagResource` isn't granted, and `aws:TagKeys` limits tags to the harness's four keys. Verify during rollout that Lightsail populates `aws:ResourceTag` for tag-on-create, as other services do. If it doesn't, `TagOnlyOwned` would deny creation. In that case, the tier **requires** a dedicated account (below), where a `RequestTag`-only grant is safe because there are no unrelated instances to adopt.
- **Prefer a dedicated AWS account** (or Organizations member account) for the Lightsail tier. Tags are then defense in depth rather than the only boundary between the harness and unrelated resources.
- **Only trusted code gets AWS credentials.** Once credentials are issued, IAM can't enforce the workflow's own checks: Lightsail offers no condition keys for bundle, instance count or spend (verify against the service authorization reference), and `expires_at` is whatever the caller writes. So the job holding them must not run code an attacker controls:
  - The `aws-lightsail` environment's deployment-branch rule allows only the default branch.
  - The OIDC trust policy's `sub` pins that environment, so pull-request runs can't assume the role, approved or not.
  - Lightsail jobs build their binaries from the trusted ref in the same run, never from pull-request artifacts.
  - Pull requests run only the free tier. A change gets real-path testing after it merges.
- **Limits and cleanup outside the job:**
  - **Preflight estimate vs. actual exposure.** `budget_usd` is a preflight cap on *estimated* spend, not a real-time billing cutoff. An AWS Budgets **action** that attaches a deny policy for `lightsail:CreateInstances` to the role when the monthly `tokio-tune` budget is exceeded evaluates **delayed billing data** (hours behind usage). While billing data catches up, running workflows can still incur charges, and denying future `CreateInstances` calls does not stop existing instances or halt their data transfer. Treat the Budgets action as a delayed monthly circuit breaker against runaway repeat runs, not a per-run hard cap.
  - **Operational bounds on actual exposure** are sized and enforced independently of the monthly budget action:
    - **Runtime:** per-job `timeout-minutes` bounds normal runs. If teardown fails, `ttl` is only the age at which an instance becomes **eligible** for cleanup: an hourly janitor adds up to one full sweep interval (~5 h billed for a 4 h `ttl` even when every sweep runs on time), and delayed or missed GitHub Actions `schedule` runs extend that window further. Preflight orphaned-instance budgeting therefore includes `ttl` plus at least one sweep interval and a delay margin (§10.7).
    - **Instance count & bundle:** fixed topology definitions in the default branch plus account-level Lightsail instance quotas sized to the largest topology matrix (where Service Quotas allows lowering them).
    - **Traffic / data transfer:** `max_egress_gb` is split across topologies by `lightsail-plan` and enforced as a hard cap on total bytes transferred (client + server) by the loadgen and harness, alongside firewall rules that restrict traffic to the known client IPs — keeping egress bounded even on already-running nodes.
  - **Janitor (default branch, separate delete-only role), scoped by account mode.** In both modes cleanup eligibility is measured from Lightsail's own `createdAt` + `ttl` (never from a creator-supplied `expires_at` tag), and the hourly schedule is best-effort rather than an instant shutoff at `ttl`:
    - *Shared account (default, `dedicated_account_id` unset):* deletes only instances that carry `tokio-tune=true` **and** have `createdAt + ttl < now`. The janitor's IAM role enforces `"aws:ResourceTag/tokio-tune": "true"` on `lightsail:DeleteInstance`, so unrelated instances in the account can never be deleted.
    - *Dedicated account (opt-in):* age-only deletion (`createdAt + ttl < now`, ignoring tags) is enabled **only** when `dedicated_account_id` is explicitly configured, and the janitor verifies `sts:GetCallerIdentity` returns that exact account ID before sweeping (aborting on any mismatch).

- **Tags on every node**: `tokio-tune=true`, `run_id`, `topology`, `expires_at`.
- **SSH without stored secrets.** The job generates an ephemeral client keypair **and** an ephemeral host keypair, and injects both via `user-data`. The runner then connects with `StrictHostKeyChecking=yes` against the known host key. No Lightsail key pairs are used and nothing is persisted.
- **Binaries are pushed with `scp`** from the build artifact. The job downloads `bin-X64` and copies `bin.tar` to each node, where it's extracted, so exec bits survive (§9.4). The same generic-`target-cpu` x86_64 binary used in the free tier runs here too.

### 10.6 Per-topology job flow

```mermaid
sequenceDiagram
    participant J as GHA job (topology)
    participant A as AWS STS / Lightsail
    participant N as Nodes (server + clients)

    J->>A: OIDC → AssumeRole (env: aws-lightsail)
    J->>A: get-bundles → re-estimate ≤ this job's allocation (from lightsail-plan) ?
    J->>A: create-instances (per region, tagged, user-data: keys + bootstrap)
    J->>A: put-instance-public-ports (scoped CIDRs)
    J->>N: wait SSH ready · push binaries · fingerprint
    J->>N: path probe: ping/mtr, iperf3 TCP+UDP, PMTU, clock offset
    loop blocks (A/B/A/B interleaved, short)
        J->>N: apply candidate sysctl + profile on server · restart
        J->>N: clients: open-loop load per regime (rate split across clients)
        N-->>J: latency histograms · nstat · burst credits · steal
        J->>J: void block if path shift / credit drain / steal
    end
    J->>A: delete-instances (if: always())
    J-->>J: upload realpath-*.jsonl · mini job summary
```

**Path drift control:** an internet path can change mid-run. Short, interleaved A/B blocks cancel slow drift. A sidecar `ping` keeps running, and any block where median RTT moves more than X% or loss spikes is voided and re-queued.

### 10.7 Extended job graph

```mermaid
flowchart TD
    FREE["Free tier<br/>build → plan → explore → fit → confirm"] --> G{"lightsail requested<br/>and free tier passed?"}
    G -- no --> EMIT
    G -- yes --> LP["lightsail-plan<br/>sum all topology estimates ≤ budget_usd ?<br/>→ per-job allocations"]
    LP -- over budget --> EMIT
    LP -- ok --> APP["environment: aws-lightsail<br/>(required reviewers · total estimate + allocations shown)"]
    APP --> RP["realpath (matrix: topologies)<br/>provision → probe → paired confirm → teardown"]
    RP --> CAL["calibrate<br/>measured path stats → updated netem scenarios"]
    RP --> EMIT["emit + summary + PR"]
    CAL --> EMIT
    JAN["janitor.yml (cron hourly, default branch, delete-only role)<br/>createdAt + ttl < now (tagged + IAM-gated; age-only if verified dedicated account)"] -.-> RP
```

- **Estimated spend is capped for the whole matrix before anything is provisioned.** Parallel topology jobs can each fit under `budget_usd` while together exceeding it. So a `lightsail-plan` job sums the estimates of **all** topologies (instances × hours + egress beyond allowance, budgeting orphaned-instance exposure as `ttl` + at least one hourly janitor sweep interval + an allowance for delayed/missed scheduled runs) and skips the tier if the total exceeds `budget_usd`. It writes the total and each job's cost and egress allocations to the job summary, which is what the `aws-lightsail` approver sees. Each topology job re-estimates with live `get-bundles` prices and aborts before `create-instances` if it would exceed **its allocation** (allocations sum to at most the approved total). `lightsail-plan` only needs read-only pricing (`GetBundles`, `GetRegions`), through a separate role that isn't bound to the protected environment and has no create or delete rights. Because `budget_usd` is a preflight cap on *estimated* spend, actual exposure is bounded independently by job timeouts, instance quotas, loadgen egress caps, and the janitor (§10.5).
- **Teardown and limits:** a teardown step in each job (`if: always()`, which also runs on cancel), the hourly **janitor** (`createdAt + ttl < now` plus `tokio-tune=true` enforced in its IAM role by default; age-only only after verifying an explicitly configured `dedicated_account_id`), operational bounds (job timeouts, instance quotas, loadgen traffic caps), and a delayed monthly AWS Budgets **action** that denies new `CreateInstances` calls as a circuit breaker against repeat runs (§10.5).
- **Decision rule in `emit`:** a candidate that regresses on **any** real path (by the same TOST/CPU/health guards) is downgraded, even if it won in the free tier. Real paths have veto power.
- **Netem calibration:** `emit` proposes updated `[[scenario]]` values (delay, jitter, loss distribution, rate) from measured paths and adds them to the same PR. Future free-tier runs then get more realistic.

### 10.8 Outputs and summary additions

`profile.toml` provenance gains:

```toml
[[meta.validated_on]]
provider = "lightsail"
topology = "use1-hub"
paths    = [{ to = "eu-west-1", rtt_p50 = "68ms", loss = "0.01%", pmtu = 1500, verdict = "adopt" },
            { to = "ap-northeast-1", rtt_p50 = "147ms", loss = "0.03%", pmtu = 1500, verdict = "adopt" }]
cost_usd = 6.40
```

The workflow summary gains a **Real-path validation** section:

```markdown
### 🌍 Real-path validation (Lightsail · use1-hub · $6.40)

| Path | RTT p50 / loss | Peak p99 baseline → tuned | Low-load | Verdict |
|---|---|---|---|---|
| us-east-1 (same region) | 0.4 ms / 0% | 3.1 → 2.7 ms | ➖ equivalent | ✅ |
| → us-east-2 | 12 ms / 0% | 19.8 → 17.0 ms | ➖ equivalent | ✅ |
| → eu-west-1 | 68 ms / 0.01% | 121 → 84 ms (−31%) | ➖ equivalent | ✅ |
| → ap-northeast-1 | 147 ms / 0.03% | 262 → 171 ms (−35%) | ➖ equivalent | ✅ |

**Sim-to-real agreement:** Kendall τ = 0.78 across top-8 candidates (free-tier rank vs real-path rank)
**Netem calibration drift:** cross_region_far emulated 80 ms / 0.05% vs measured 68 ms / 0.01% → PR updates scenario
**Voided blocks:** 3 / 96 (2 burst-credit drain on server, 1 RTT shift on ap-northeast-1)
```

A low Kendall τ is itself a finding: it means the free tier's emulation needs work before its results can be trusted.

---

## 11. Harness config (`tokio-tune.toml`) excerpt

```toml
[target]
run   = "./bin/api --quic 0.0.0.0:4433 --grpc 0.0.0.0:50051 --http 0.0.0.0:8080"   # path inside the extracted bin.tar (§9.4)
ready = { tcp = "127.0.0.1:8080" }   # probed inside the server netns
server_cpus = "half"                 # rest go to loadgen

# mixed traffic, weights by request share
[[workload]]
name             = "quic-rpc"
driver           = "quinn"
weight           = 0.5
payload          = "1KiB..64KiB"
streams_per_conn = 8

[[workload]]
name   = "grpc-unary"
driver = "grpc"
weight = 0.3
proto  = "proto/api.proto"
method = "api.V1/Get"

[[workload]]
name   = "rest-get"
driver = "http1"
weight = 0.2
path   = "/items/{rand}"

[slo]
p99 = "50ms"                         # for knee calibration (lan); cross_region adds RTT

[objective]
equivalence_margin = { rel = "3%", abs = "50us" }
cpu_guard_idle     = 1.05
aggregate          = "minimax_regret"

[space.tokio.main]
event_interval         = { range = [7, 255], log = true }
global_queue_interval  = ["auto", 15, 31, 61, 127]
max_io_events_per_tick = [256, 1024, 4096]

[space.quinn.public]
receive_window = ["bdp", "bdp * 2", "bdp * 4"]
congestion     = ["cubic", "bbr"]
ack_frequency  = ["off", { ack_eliciting_threshold = 2, max_ack_delay = "25ms" }]

[space.h2.grpc]
adaptive_window = [true, false]

[space.sysctl]                        # derived knobs are NOT searched
"net.ipv4.tcp_notsent_lowat"         = [4294967295, 524288, 131072, 16384]
"net.ipv4.tcp_congestion_control"    = ["cubic", "bbr"]
"net.ipv4.tcp_autocorking"           = [0, 1]
"net.core.busy_poll"                 = [0, 50]
"net.ipv4.tcp_slow_start_after_idle" = [0, 1]
```

---

## 12. Roadmap

| Phase | Deliverable |
|---|---|
| **0 – Core** | Schema v2, Tokio builder, host fingerprint, `cgroup`/`bdp` exprs, `explain`, effective-value verification |
| **1 – Adapters + sysctl** | quinn/tonic/hyper adapters, derived + baseline sysctl emitter, coherence checks, k8s split |
| **2 – Local harness** | netns/veth/netem env, open-loop loadgen (QUIC/gRPC/HTTP), calibration, regimes, TOST, paired A/B |
| **3 – GHA fan-out** | plan/explore/fit/confirm/emit, class bucketing, workflow summary, auto-PR, `verify` gate |
| **4 – Smarter search** | Surrogate model + successive halving, sensitivity analysis, searched sysctls, per-class `when` emission |
| **5 – Lightsail tier** | `Provider` trait, Lightsail provider (OIDC, tags, TTL, janitor), path probing, real-path confirm, netem calibration feedback, sim-to-real report |
| **6 – Prod-shaped** | Self-hosted / larger-runner / EC2 providers for topology knobs, REUSEPORT + CID-steering exploration |

---

## 13. Open questions

1. **Deployment envelope:** what RTT and bandwidth should `bdp` target (for example 80 ms / 1 Gbit, or worst-case intercontinental ~150 ms)? Should there be one profile for all deployments, or separate `internal` vs `edge` profiles?
2. **Workload realism:** do you have request mixes, payload sizes, or a trace we could turn into `[[workload]]` weights, or are synthetic mixes OK for v1?
3. **Deployment target for sysctl:** bare VMs (`/etc/sysctl.d`), Kubernetes (namespaced subset + node config), or both?
4. **quinn usage:** standard HTTP/3, or a custom protocol over quinn streams/datagrams? This decides whether the loadgen needs your `Workload` impl.
5. **Runner budget:** public repo (free standard + ARM runners) or private (minutes billed; larger runners available)? This sets default shard counts.
6. **`tokio_unstable`:** acceptable in tuning builds only, so the probe gets richer metrics and LIFO can be searched?
7. **Lightsail topology:** which server regions match your real deployments, and which client regions represent your real cross-region callers?
8. **Lightsail spend:** what's an acceptable per-run preflight cap on estimated spend (the default `budget_usd = 25` is illustrative), and who should approve the `aws-lightsail` environment?
9. **Lightsail role:** should Lightsail stay **confirm-only**, or also run a small search on host-only knobs (`rmem_max`, qdisc/CC) where netem is least trustworthy?
