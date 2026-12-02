# AWS Lightsail Real-Path Validation — OIDC, IAM & Budget Setup (`design.md` §10.5)

This directory provides reference IAM policies, GitHub OIDC trust policies, and
delayed monthly AWS Budgets deny-action guidance for the optional AWS Lightsail
real-path validation tier.

## Recommended Rollout Architecture

1. **Prefer a dedicated AWS account** (or AWS Organizations member account) for
   the Lightsail tier so tag conditions are defense-in-depth rather than the
   sole isolation boundary from production resources.
2. **Create a protected GitHub Environment named `aws-lightsail`**:
   - **Deployment branches:** restrict strictly to the default branch (e.g., `main`).
   - **Required reviewers:** require explicit human approval before any Lightsail
     job receives AWS credentials (reviewers inspect the `lightsail-plan` cost
     table and per-job caps in the workflow summary first).
3. **Create three separate least-privilege IAM roles** using GitHub OIDC
   (`https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`;
   never store long-lived AWS access keys):

| Role | Trust Policy | Permissions Policy | Scope |
|---|---|---|---|
| `tokio-tune-lightsail-plan` | `oidc-trust-policy-plan.json` (default branch ref) | `iam-policy-plan.json` | Read-only pricing (`GetBundles`, `GetRegions`, `GetBlueprints`); zero create/delete rights |
| `tokio-tune-lightsail-runner` | `oidc-trust-policy-runner.json` (`environment:aws-lightsail`) | `iam-policy-runner.json` | Tag-scoped create (`tokio-tune=true`, `run_id`, `topology`, `expires_at`), port scoping, metrics, and delete only (no `UntagResource`, no `StopInstance`) |
| `tokio-tune-lightsail-janitor` | `oidc-trust-policy-janitor.json` (default branch ref) | `iam-policy-janitor-shared.json` (default) or `iam-policy-janitor-dedicated.json` (opt-in) | Hourly delete-only cleanup (`createdAt + ttl < now`); shared-account role enforces `aws:ResourceTag/tokio-tune=true` |

Replace `<ACCOUNT_ID>`, `<OWNER>`, `<REPO>`, and `<DEFAULT_BRANCH>` (typically
`main`) in each JSON template before applying.

## Verifying Tag-on-Create (`TagOnlyOwned`)

`cargo-tokio-tune` only ever supplies tags at `CreateInstances` time and never
calls `TagResource` separately. Because AWS Lightsail authorizes tag-on-create
through `lightsail:TagResource`, `iam-policy-runner.json` includes `TagOnlyOwned`
requiring both `aws:RequestTag/tokio-tune=true` and `aws:ResourceTag/tokio-tune=true`,
preventing adoption of pre-existing untagged instances. Verify during initial
rollout in your AWS account/region that Lightsail populates `aws:ResourceTag`
during `CreateInstances`; if not, use a dedicated AWS account where a
`RequestTag`-only grant cannot affect unrelated workloads.

## Delayed Monthly AWS Budgets Action vs. Operational Bounds

> **Important:** AWS Budgets evaluates **delayed billing data** (often several
> hours behind real-time usage). Attaching `budgets-monthly-deny-action.json` to
> `tokio-tune-lightsail-runner` via an AWS Budgets Action acts as a **delayed
> monthly circuit breaker** against runaway repeat runs — it does **not** halt
> already-running instances or in-flight data transfer, and it is **not** a
> real-time per-run cutoff.

Actual spend exposure per run is bounded independently by operational controls:

1. **Matrix-wide preflight cap (`lightsail-plan`):** sums live `GetBundles`
   estimates across **all** `[[lightsail.topology]]` entries — including egress
   overage and worst-case orphan exposure (`ttl` + ≥1 h janitor sweep interval +
   cron delay margin) — against `[lightsail].budget_usd`.
2. **Per-job live re-estimation:** every matrix job queries live `GetBundles`
   again and aborts **before** `CreateInstances` if its estimate exceeds its
   allocated job cap.
3. **Hard traffic cap (`max_egress_gb`) + strict firewall:** `lightsail-plan`
   splits `max_egress_gb` across jobs for `tokio-tune-loadgen --max-bytes`, and
   `PutInstancePublicPorts` opens SSH 22 only to the runner `/32` (or `/128`)
   and app ports only to client node host CIDRs.
4. **Teardown + hourly janitor + quotas:** every job runs `DeleteInstance` under
   `if: always()` (never stop), per-job `timeout-minutes` bounds active runtime,
   account-level Lightsail instance quotas bound blast radius, and the hourly
   janitor sweeps orphaned instances using Lightsail's own `createdAt + ttl`
   (ignoring creator-supplied `expires_at` tags).
