# Self-Hosted & Production-Shaped Runner Deployment Guide (`design.md` §9.5)

Small 2–4 vCPU GitHub-hosted runners accurately tune kernel/network buffers,
congestion control, and WAN profiles, but **multi-core topology knobs**
(`worker_threads` ratios, separate I/O vs compute runtimes, `quinn.endpoints > 1`,
NUMA locality, and NIC RSS/IRQ scaling) MUST be confirmed on production-shaped
multi-core hardware using either:

1. **Larger GitHub-hosted runners** (ephemeral 8–64 vCPU Linux VMs), or
2. **Self-hosted bare-metal / dedicated EC2 runners** wired strictly into
   `.github/workflows/tokio-tune-prod-confirm.yml`.

## Mandatory Security Boundary: Zero `pull_request` Execution

> **NEVER add `self-hosted` runner labels to `.github/workflows/tokio-tune.yml`**
> or any workflow with a `pull_request` or `pull_request_target` trigger.

Fork pull requests touching `tuning/**` or `Cargo.lock` run `cargo build` and
Rust `build.rs` build scripts. If a `pull_request`-triggered workflow can
schedule jobs onto a persistent self-hosted runner, untrusted PR code gains
arbitrary code execution on that host (and access to its VPC, NICs, or cached
credentials).

All production-shaped confirmation therefore lives in a **separate
default-branch-only workflow** (`.github/workflows/tokio-tune-prod-confirm.yml`):

- Triggered **only** by `workflow_dispatch` and `schedule` (enforced statically
  by `scripts/ci/check-prod-confirm-workflow.sh`).
- Every job enforces `github.ref == format('refs/heads/{0}', github.event.repository.default_branch)`.
- The `confirm` job binds the protected GitHub Environment **`prod-confirm`**:
  - **Deployment branches:** default branch only (e.g. `main`).
  - **Required reviewers:** explicit maintainer approval before any job is
    dispatched to production-shaped runners.
- The `build` job runs on **ephemeral GitHub-hosted Linux X64 and ARM64
  runners** (`ubuntu-24.04`, `ubuntu-24.04-arm`), uploading
  `prod-confirm-bin-${{ runner.arch }}` so both x86-64 and ARM64
  production-shaped confirmation hosts execute pre-built native default-branch
  binaries from `bin.tar`.
- For `runner_tier: larger-hosted` (and weekly `schedule` runs), configure the
  repository variable **`PROD_CONFIRM_LARGER_RUNNER_LABEL`** (for example,
  `ubuntu-24.04-16core`) or pass the `larger_runner_label` dispatch input. The
  workflow fails fast if that label is unset or points at a standard 2–4 vCPU
  image (`ubuntu-24.04`, `ubuntu-latest`, etc.) so an ordinary runner can never
  produce the production confirmation artifact.

## Runner-Side Enforcement (Defense in Depth)

Workflow YAML alone is not a complete security boundary if another workflow in
the repository could later add `runs-on: [self-hosted, ...]`. Enforce the
restriction **on the runner side** as well (§9.5):

### Option A: GitHub Organization / Enterprise Runner-Group Workflow Restriction (Recommended)

1. Place the confirmation runner(s) into a dedicated runner group (for example,
   `tokio-tune-prod-confirm`) carrying labels `["self-hosted", "linux", "x64", "tokio-tune-prod-confirm"]`.
2. In **Organization Settings → Actions → Runner groups → `tokio-tune-prod-confirm`**:
   - **Repository access:** select **Selected repositories** and allow ONLY the
     target repository.
   - **Workflow access:** enable **Selected workflows** and pin strictly to:
     `<owner>/<repo>/.github/workflows/tokio-tune-prod-confirm.yml@refs/heads/<default-branch>`
   - **Allow public repositories:** **disabled** (or strictly gated behind the
     selected-workflow ref pin above).
3. Configure the runner agent as **ephemeral** (`./config.sh --ephemeral`) when
   running on re-imageable EC2 / VM hosts so every job receives a clean OS image.

### Option B: Separate Trusted Repository Fallback

Where GitHub plan/tier limitations prevent runner-group workflow-ref
restrictions (for example, personal accounts or standard repository-level
self-hosted runners):

1. Create a **separate private trusted repository** (e.g. `<owner>/tokio-tune-prod-ops`)
   with **zero `pull_request` workflows** and strict write-access control.
2. Register the self-hosted runner exclusively with that trusted repository.
3. Mirror `.github/workflows/tokio-tune-prod-confirm.yml` there and check out
   the target repository at an immutable commit SHA from the protected default
   branch before running confirmation.

## Connecting Multi-Host Infrastructure (`SelfHostedProvider` & `Ec2Provider`)

- **`SelfHostedProvider` (`crates/cargo-tokio-tune/src/prod_providers.rs`):**
  - Requires an explicit pinned `known_hosts` file (`StrictHostKeyChecking=yes`;
    zero TOFU).
  - Isolates each run under `<remote_work_root>/<run_id>` (`chmod 0700`) and
    removes only that per-run directory on `teardown` (never modifies persistent
    system files outside the run directory).
- **`Ec2Provider` (`crates/cargo-tokio-tune/src/prod_providers.rs`):**
  - Supports multi-core non-burstable compute instances (`c7i.4xlarge`,
    `c7g.4xlarge`, optional Cluster placement group for deterministic LAN
    jitter).
  - Enforces a preflight `budget_usd` check **before** `RunInstances`, injects
    ephemeral Ed25519 client + host SSH keypairs via cloud-init `user-data`
    (zero stored EC2 key pairs), tags every instance `tokio-tune=true`, and
    always calls `TerminateInstances` on error or teardown (never `StopInstances`).
