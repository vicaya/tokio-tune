#!/usr/bin/env sh
# Static security & isolation verification for `.github/workflows/tokio-tune-prod-confirm.yml`
# and cross-check that `.github/workflows/tokio-tune.yml` never uses self-hosted runners
# (`docs/design.md` §9.5; `docs/task-plan.md` P6.1).
#
# Usage: sh scripts/ci/check-prod-confirm-workflow.sh [prod-confirm.yml] [tokio-tune.yml]
set -eu

PROD_WF="${1:-.github/workflows/tokio-tune-prod-confirm.yml}"
PR_WF="${2:-.github/workflows/tokio-tune.yml}"

for wf in "$PROD_WF" "$PR_WF"; do
  if [ ! -f "$wf" ]; then
    echo "error: workflow file not found: $wf" >&2
    exit 1
  fi
done

python3 - "$PROD_WF" "$PR_WF" <<'PY'
import json
import re
import subprocess
import sys

prod_path, pr_path = sys.argv[1], sys.argv[2]


def load_yaml(path: str):
    try:
        import yaml  # type: ignore
    except ImportError:
        out = subprocess.check_output(
            [
                "ruby",
                "-ryaml",
                "-rjson",
                "-e",
                (
                    "doc = YAML.safe_load(File.read(ARGV[0]), aliases: true); "
                    "doc['on'] = doc.delete(true) if doc.is_a?(Hash) && doc.key?(true) && !doc.key?('on'); "
                    "puts JSON.generate(doc)"
                ),
                path,
            ],
            text=True,
        )
        doc = json.loads(out)
    else:
        with open(path, "r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    if isinstance(doc, dict) and "on" not in doc:
        if True in doc:
            doc["on"] = doc.pop(True)
        elif "true" in doc:
            doc["on"] = doc.pop("true")
    return doc


EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.S)
errors: list[str] = []

prod_doc = load_yaml(prod_path)
pr_doc = load_yaml(pr_path)

# 1. Prod-confirm workflow MUST NEVER trigger on pull_request, pull_request_target, or push (§9.5).
triggers = prod_doc.get("on")
if not isinstance(triggers, dict):
    errors.append(f"{prod_path}: missing `on:` trigger mapping")
    triggers = {}
for forbidden in ("pull_request", "pull_request_target", "push"):
    if forbidden in triggers:
        errors.append(
            f"{prod_path}: self-hosted / prod-confirm workflow must NEVER trigger on `{forbidden}` (§9.5)"
        )
if not any(k in triggers for k in ("workflow_dispatch", "schedule")):
    errors.append(f"{prod_path}: must trigger on `workflow_dispatch` and/or `schedule`")

# 2. Top-level permissions strictly read-only.
top_perms = prod_doc.get("permissions")
if top_perms != {"contents": "read"}:
    errors.append(f"{prod_path}: top-level permissions must be {{contents: read}}, got {top_perms!r}")

jobs = prod_doc.get("jobs")
if not isinstance(jobs, dict) or not jobs:
    errors.append(f"{prod_path}: missing jobs")
    jobs = {}

for req_job in ("resolve-runner", "build", "confirm", "emit"):
    if req_job not in jobs:
        errors.append(f"{prod_path}: missing required job `{req_job}`")

for jname, job in jobs.items():
    if not isinstance(job, dict):
        errors.append(f"{prod_path}: job `{jname}` must be a mapping")
        continue
    cond = str(job.get("if") or "")
    if "default_branch" not in cond:
        errors.append(f"{prod_path}: job `{jname}` must guard execution to default_branch ref")
    tmo = job.get("timeout-minutes")
    if not isinstance(tmo, int) or tmo <= 0:
        errors.append(f"{prod_path}: job `{jname}` must set positive `timeout-minutes`")
    if jname == "resolve-runner":
        if "self-hosted" in json.dumps(job.get("runs-on") or "").lower():
            errors.append(
                f"{prod_path}: `resolve-runner` job must run on ephemeral GitHub-hosted runner, not self-hosted"
            )
        resolve_text = json.dumps(job)
        if "PROD_CONFIRM_LARGER_RUNNER_LABEL" not in resolve_text:
            errors.append(
                f"{prod_path}: `resolve-runner` job must resolve larger-hosted runners via `PROD_CONFIRM_LARGER_RUNNER_LABEL`"
            )
    if jname == "build":
        if "self-hosted" in json.dumps(job.get("runs-on") or "").lower():
            errors.append(
                f"{prod_path}: `build` job should run on ephemeral GitHub-hosted runner, not self-hosted"
            )
        strat = job.get("strategy")
        matrix = strat.get("matrix") if isinstance(strat, dict) else None
        runners = matrix.get("runner") if isinstance(matrix, dict) else None
        if not (isinstance(runners, list) and "ubuntu-24.04" in runners and "ubuntu-24.04-arm" in runners):
            errors.append(
                f"{prod_path}: `build` job must build both X64 (`ubuntu-24.04`) and ARM64 (`ubuntu-24.04-arm`) release artifacts"
            )
        if any("self-hosted" in str(r).lower() for r in (runners or [])):
            errors.append(
                f"{prod_path}: `build` job matrix must NEVER include self-hosted runners"
            )
        build_text = json.dumps(job)
        if "prod-confirm-bin-${{ runner.arch }}" not in build_text:
            errors.append(
                f"{prod_path}: `build` job must upload architecture-keyed `prod-confirm-bin-${{{{ runner.arch }}}}`"
            )
    if jname == "confirm":
        if job.get("environment") != "prod-confirm":
            errors.append(
                f"{prod_path}: `confirm` job MUST bind protected `environment: prod-confirm` (§9.5)"
            )
        confirm_runs_on = json.dumps(job.get("runs-on") or "")
        for std_runner in ("ubuntu-24.04", "ubuntu-24.04-arm", "ubuntu-22.04", "ubuntu-latest"):
            if std_runner in confirm_runs_on:
                errors.append(
                    f"{prod_path}: `confirm` job `runs-on` must NEVER fall back to standard runner `{std_runner}`"
                )
        confirm_text = json.dumps(job.get("steps") or [])
        if "prod-confirm-bin-${{ runner.arch }}" not in confirm_text:
            errors.append(
                f"{prod_path}: `confirm` job must download host-matching `prod-confirm-bin-${{{{ runner.arch }}}}` instead of hard-coding X64"
            )
        if "prod-confirm-bin-X64" in confirm_text:
            errors.append(
                f"{prod_path}: `confirm` job must not hard-code `prod-confirm-bin-X64` (breaks ARM64 larger runners)"
            )
        plan_has_explicit_arch = False
        for step in job.get("steps") or []:
            run_s = str(step.get("run") or "") if isinstance(step, dict) else ""
            if "cargo-tokio-tune plan" in run_s:
                plan_block = run_s.split("cargo-tokio-tune plan", 1)[1].split("cargo-tokio-tune confirm", 1)[0]
                if '--runner-arch "$RUNNER_ARCH_TOKEN"' in plan_block:
                    plan_has_explicit_arch = True
        if not plan_has_explicit_arch:
            errors.append(
                f"{prod_path}: `confirm` job must pass `--runner-arch \"$RUNNER_ARCH_TOKEN\"` into `cargo-tokio-tune plan` so custom ARM64 runner labels produce matching ARM64 shards"
            )
        if "--ca-cert ./.tokio-tune-work/ca.pem" not in confirm_text:
            errors.append(
                f"{prod_path}: `confirm` job must pass `--ca-cert ./.tokio-tune-work/ca.pem` so Quinn workloads can verify the generated CA"
            )
        if "--loadgen-bin ./bin/tokio-tune-loadgen" not in confirm_text:
            errors.append(
                f"{prod_path}: `confirm` job must pass `--loadgen-bin ./bin/tokio-tune-loadgen`"
            )
        if "./.tokio-tune-work" not in confirm_text or "65534" not in confirm_text:
            errors.append(
                f"{prod_path}: `confirm` job must prepare `./.tokio-tune-work` owned by UID 65534 before running confirm"
            )
    jperms = job.get("permissions")
    if isinstance(jperms, dict):
        for pk, pv in jperms.items():
            if str(pv).strip().lower() == "write":
                errors.append(f"{prod_path}: job `{jname}` grants unexpected write permission `{pk}: write`")

    for idx, step in enumerate(job.get("steps") or []):
        if not isinstance(step, dict):
            continue
        label = step.get("name") or f"step[{idx}]"
        uses = str(step.get("uses") or "")
        with_map = step.get("with") if isinstance(step.get("with"), dict) else {}
        if uses.startswith("actions/checkout@") and with_map.get("persist-credentials") is not False:
            errors.append(
                f"{prod_path}: job `{jname}` ({label}) checkout must set `persist-credentials: false`"
            )
        run_script = step.get("run")
        if isinstance(run_script, str):
            if EXPR_RE.search(run_script):
                errors.append(
                    f"{prod_path}: job `{jname}` ({label}) uses `${{{{ ... }}}}` directly in `run:` (pass via `env:`)"
                )
            if "target-cpu=native" in run_script:
                errors.append(f"{prod_path}: job `{jname}` ({label}) must not set target-cpu=native")

# 3. Cross-check: PR-triggered `tokio-tune.yml` MUST NEVER reference `self-hosted` runners!
pr_triggers = pr_doc.get("on") or {}
if "pull_request" in pr_triggers:
    for jname, job in (pr_doc.get("jobs") or {}).items():
        if isinstance(job, dict) and "self-hosted" in json.dumps(job.get("runs-on") or "").lower():
            errors.append(
                f"{pr_path}: PR-triggered workflow job `{jname}` must NEVER use self-hosted runners (§9.5)"
            )

if errors:
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print(f"OK: {prod_path} (and cross-check against {pr_path}) passed all §9.5 prod-confirm security checks.")
PY
