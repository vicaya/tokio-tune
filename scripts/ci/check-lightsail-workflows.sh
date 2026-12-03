#!/usr/bin/env sh
# Static security & isolation verification for `.github/workflows/tokio-tune-lightsail.yml`
# and `.github/workflows/tokio-tune-janitor.yml` (`docs/design.md` §10.5, §10.7;
# `docs/task-plan.md` P5.3).
#
# Usage: sh scripts/ci/check-lightsail-workflows.sh [lightsail.yml] [janitor.yml]
set -eu

LIGHTSAIL_WF="${1:-.github/workflows/tokio-tune-lightsail.yml}"
JANITOR_WF="${2:-.github/workflows/tokio-tune-janitor.yml}"

for wf in "$LIGHTSAIL_WF" "$JANITOR_WF"; do
  if [ ! -f "$wf" ]; then
    echo "error: workflow file not found: $wf" >&2
    exit 1
  fi
done

python3 - "$LIGHTSAIL_WF" "$JANITOR_WF" <<'PY'
import json
import re
import subprocess
import sys

lightsail_path, janitor_path = sys.argv[1], sys.argv[2]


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


ALLOWED_GH_RUNNERS = {"ubuntu-24.04", "ubuntu-24.04-arm"}
EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.S)

errors: list[str] = []


def check_common(path: str, doc: dict) -> None:
    if not isinstance(doc, dict):
        errors.append(f"{path}: did not parse to a YAML mapping")
        return

    # 1. Top-level permissions strictly read-only.
    top_perms = doc.get("permissions")
    if top_perms != {"contents": "read"}:
        errors.append(f"{path}: top-level permissions must be {{contents: read}}, got {top_perms!r}")

    # 2. Triggers MUST NEVER include pull_request or pull_request_target (§10.5).
    triggers = doc.get("on")
    if not isinstance(triggers, dict):
        errors.append(f"{path}: missing `on:` trigger mapping")
        return
    for forbidden in ("pull_request", "pull_request_target", "push"):
        if forbidden in triggers:
            errors.append(
                f"{path}: AWS Lightsail/janitor workflow must NEVER trigger on `{forbidden}` (§10.5)"
            )
    if not any(k in triggers for k in ("workflow_dispatch", "schedule")):
        errors.append(f"{path}: workflow must trigger on `workflow_dispatch` and/or `schedule`")

    # 3. Inspect all jobs.
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errors.append(f"{path}: missing jobs")
        return

    for jname, job in jobs.items():
        if not isinstance(job, dict):
            errors.append(f"{path}: job `{jname}` must be a mapping")
            continue

        # Default-branch guard on every job.
        cond = str(job.get("if") or "")
        if "default_branch" not in cond:
            errors.append(f"{path}: job `{jname}` must guard execution to default_branch ref")

        # Timeout bound on every job (§10.5).
        tmo = job.get("timeout-minutes")
        if not isinstance(tmo, int) or tmo <= 0:
            errors.append(f"{path}: job `{jname}` must set positive integer `timeout-minutes`")

        # Ephemeral GitHub-hosted runner only (never self-hosted).
        runs_on = job.get("runs-on")
        items = runs_on if isinstance(runs_on, list) else [runs_on]
        for item in items:
            s = str(item).strip()
            if "self-hosted" in s.lower() or s not in ALLOWED_GH_RUNNERS:
                errors.append(f"{path}: job `{jname}` uses disallowed runner `{s}`")

        # No write permissions other than `id-token: write` for OIDC.
        jperms = job.get("permissions")
        if isinstance(jperms, dict):
            for pk, pv in jperms.items():
                if str(pv).strip().lower() == "write" and pk != "id-token":
                    errors.append(
                        f"{path}: job `{jname}` grants unexpected write permission `{pk}: write`"
                    )

        steps = job.get("steps") or []
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            label = step.get("name") or f"step[{idx}]"
            uses = str(step.get("uses") or "")
            with_map = step.get("with") if isinstance(step.get("with"), dict) else {}
            if uses.startswith("actions/checkout@") and with_map.get("persist-credentials") is not False:
                errors.append(
                    f"{path}: job `{jname}` ({label}) checkout must set `persist-credentials: false`"
                )
            run_script = step.get("run")
            if isinstance(run_script, str):
                if EXPR_RE.search(run_script):
                    errors.append(
                        f"{path}: job `{jname}` ({label}) uses `${{{{ ... }}}}` directly in `run:` (pass via `env:` instead)"
                    )
                if "target-cpu=native" in run_script:
                    errors.append(f"{path}: job `{jname}` ({label}) must not set target-cpu=native")
                if "stop-instance" in run_script:
                    errors.append(f"{path}: job `{jname}` ({label}) must NEVER call stop-instance (§10.4)")


ls_doc = load_yaml(lightsail_path)
jan_doc = load_yaml(janitor_path)

check_common(lightsail_path, ls_doc)
check_common(janitor_path, jan_doc)

# Specific Lightsail workflow checks (§10.5, §10.7).
ls_jobs = ls_doc.get("jobs") or {}
for req_job in ("build", "lightsail-plan", "realpath", "calibrate", "emit"):
    if req_job not in ls_jobs:
        errors.append(f"{lightsail_path}: missing required job `{req_job}`")

plan_job = ls_jobs.get("lightsail-plan") or {}
plan_text = json.dumps(plan_job)
if "LIGHTSAIL_PLAN_ROLE_ARN" not in plan_text:
    errors.append(f"{lightsail_path}: `lightsail-plan` must assume read-only `LIGHTSAIL_PLAN_ROLE_ARN`")
if "LIGHTSAIL_RUNNER_ROLE_ARN" in plan_text or "LIGHTSAIL_JANITOR_ROLE_ARN" in plan_text:
    errors.append(f"{lightsail_path}: `lightsail-plan` must NOT assume runner or janitor roles")
if "environment" in plan_job:
    errors.append(f"{lightsail_path}: `lightsail-plan` should not require protected `aws-lightsail` environment")
if "profile.toml" not in plan_text:
    errors.append(f"{lightsail_path}: `lightsail-plan` must verify committed `tuning/<svc>/profile.toml` exists before approval/provisioning")

rp_job = ls_jobs.get("realpath") or {}
if rp_job.get("environment") != "aws-lightsail":
    errors.append(
        f"{lightsail_path}: `realpath` job MUST bind protected `environment: aws-lightsail` (§10.5)"
    )
rp_text = json.dumps(rp_job)
if "LIGHTSAIL_RUNNER_ROLE_ARN" not in rp_text:
    errors.append(f"{lightsail_path}: `realpath` must assume `LIGHTSAIL_RUNNER_ROLE_ARN`")
if "within_budget == 'true'" not in str(rp_job.get("if") or ""):
    errors.append(f"{lightsail_path}: `realpath` must be gated on `lightsail-plan.outputs.within_budget == 'true'`")

has_always_teardown = False
has_realpath_runner = False
has_strict_realpath_upload = False
for step in rp_job.get("steps") or []:
    if isinstance(step, dict):
        run_text = str(step.get("run") or "")
        uses_text = str(step.get("uses") or "")
        with_map = step.get("with") if isinstance(step.get("with"), dict) else {}
        if (
            "lightsail-realpath" in run_text
            and "--allocated-budget-usd" in run_text
            and "--max-egress-gb" in run_text
            and "--profile" in run_text
            and "profile.toml" in run_text
        ):
            has_realpath_runner = True
            if 'if [ -f "$PROFILE" ]' in run_text:
                errors.append(
                    f"{lightsail_path}: `realpath` must require `$PROFILE` before provisioning instead of skipping `--profile` when absent"
                )
        if str(step.get("if") or "").strip() == "always()" and "delete-instance" in run_text:
            has_always_teardown = True
            if "|| true" in run_text:
                errors.append(
                    f"{lightsail_path}: `realpath` teardown step must NOT suppress AWS CLI failures with `|| true`"
                )
        if uses_text.startswith("actions/upload-artifact@"):
            if str(step.get("if") or "").strip() == "always()":
                errors.append(
                    f"{lightsail_path}: `realpath` artifact upload must NOT use `if: always()`"
                )
            if with_map.get("if-no-files-found") != "error":
                errors.append(
                    f"{lightsail_path}: `realpath` artifact upload must set `if-no-files-found: error`"
                )
            else:
                has_strict_realpath_upload = True
if not has_realpath_runner:
    errors.append(
        f"{lightsail_path}: `realpath` job MUST invoke `cargo-tokio-tune lightsail-realpath` with matrix budget/egress caps"
    )
if not has_always_teardown:
    errors.append(
        f"{lightsail_path}: `realpath` job MUST include an `if: always()` DeleteInstance teardown step (§10.7)"
    )
if not has_strict_realpath_upload:
    errors.append(
        f"{lightsail_path}: `realpath` job MUST upload its per-topology result with `if-no-files-found: error`"
    )

# Specific janitor workflow checks (§10.5).
jan_triggers = jan_doc.get("on") or {}
if "schedule" not in jan_triggers:
    errors.append(f"{janitor_path}: janitor workflow must define an hourly `schedule:` trigger")
jan_jobs = jan_doc.get("jobs") or {}
if "janitor" not in jan_jobs:
    errors.append(f"{janitor_path}: missing required `janitor` job")
else:
    jan_text = json.dumps(jan_jobs["janitor"])
    if "LIGHTSAIL_JANITOR_ROLE_ARN" not in jan_text:
        errors.append(f"{janitor_path}: `janitor` must assume separate delete-only `LIGHTSAIL_JANITOR_ROLE_ARN`")
    if "LIGHTSAIL_RUNNER_ROLE_ARN" in jan_text or "LIGHTSAIL_PLAN_ROLE_ARN" in jan_text:
        errors.append(f"{janitor_path}: `janitor` must NOT share runner or plan roles")
    if "lightsail-janitor" not in jan_text:
        errors.append(f"{janitor_path}: `janitor` must invoke `cargo-tokio-tune lightsail-janitor`")

if errors:
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print(f"OK: {lightsail_path} and {janitor_path} passed all Lightsail & janitor §10.5/§10.7 security checks.")
PY
