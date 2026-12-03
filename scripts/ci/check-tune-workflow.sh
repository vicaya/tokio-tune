#!/usr/bin/env sh
# Static security & isolation verification for `.github/workflows/tokio-tune.yml`
# (`docs/design.md` §9.4, §9.5; `docs/task-plan.md` P3.2).
#
# Usage: sh scripts/ci/check-tune-workflow.sh [path/to/tokio-tune.yml]
set -eu

WORKFLOW="${1:-.github/workflows/tokio-tune.yml}"

if [ ! -f "$WORKFLOW" ]; then
  echo "error: workflow file not found: $WORKFLOW" >&2
  exit 1
fi

python3 - "$WORKFLOW" <<'PY'
import json
import re
import subprocess
import sys

workflow_path = sys.argv[1]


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
            # PyYAML follows YAML 1.1 and parses unquoted `on:` as boolean True.
            doc = yaml.safe_load(fh)
    if isinstance(doc, dict) and "on" not in doc:
        if True in doc:
            doc["on"] = doc.pop(True)
        elif "true" in doc:
            doc["on"] = doc.pop("true")
    return doc


doc = load_yaml(workflow_path)
if not isinstance(doc, dict):
    print(f"error: {workflow_path} did not parse to a YAML mapping", file=sys.stderr)
    sys.exit(1)

errors: list[str] = []

ALLOWED_GH_RUNNERS = {
    "ubuntu-24.04",
    "ubuntu-24.04-arm",
    "ubuntu-22.04",
    "ubuntu-latest",
}


def has_write_permission(perms) -> bool:
    if perms is None:
        return False
    if isinstance(perms, str):
        return perms.strip().lower() != "read-all"
    if isinstance(perms, dict):
        return any(str(v).strip().lower() == "write" for v in perms.values())
    return True


# 1. Top-level permissions must be strictly read-only (`contents: read`).
top_perms = doc.get("permissions")
if not isinstance(top_perms, dict) or top_perms != {"contents": "read"}:
    errors.append(
        f"top-level permissions must be strictly {{contents: read}}, got: {top_perms!r}"
    )

# 2. Triggers (normalized from YAML 1.1 boolean `true` / `"true"` -> `"on"`).
triggers = doc.get("on")
if not isinstance(triggers, dict):
    errors.append("workflow must define an `on:` trigger mapping")
    triggers = {}
if "pull_request_target" in triggers:
    errors.append(
        "workflow must NEVER use `pull_request_target` while building or executing PR code"
    )

jobs = doc.get("jobs")
if not isinstance(jobs, dict) or not jobs:
    errors.append("workflow must define a non-empty `jobs:` mapping")
    jobs = {}

required_exec_jobs = ["build", "plan", "explore", "fit", "confirm", "emit"]
for jname in required_exec_jobs:
    if jname not in jobs:
        errors.append(f"missing required pipeline job `{jname}`")

# Track top-level env for target-cpu=native guard.
top_env = doc.get("env") or {}
if isinstance(top_env, dict):
    for ek, ev in top_env.items():
        if "target-cpu=native" in str(ev):
            errors.append(f"top-level env `{ek}` must not set target-cpu=native (§9.4)")


def check_runs_on(job_name: str, runs_on) -> None:
    if runs_on is None:
        errors.append(f"job `{job_name}` is missing `runs-on`")
        return
    items = runs_on if isinstance(runs_on, list) else [runs_on]
    for item in items:
        s = str(item).strip()
        if "self-hosted" in s.lower():
            errors.append(
                f"job `{job_name}` must NEVER use self-hosted runners on a PR workflow (`{s}`, §9.5)"
            )
            continue
        if s.startswith("${{") and s.endswith("}}"):
            # Allowed dynamic runner reference only from matrix.runner.
            if "matrix.runner" not in s:
                errors.append(
                    f"job `{job_name}` uses unexpected dynamic runs-on expression `{s}`"
                )
        elif s not in ALLOWED_GH_RUNNERS:
            errors.append(
                f"job `{job_name}` uses non-allowlisted runner label `{s}` (allowed: {sorted(ALLOWED_GH_RUNNERS)})"
            )


expr_re = re.compile(r"\$\{\{.*?\}\}", re.S)

for job_name, job in jobs.items():
    if not isinstance(job, dict):
        errors.append(f"job `{job_name}` must be a mapping")
        continue

    runs_on = job.get("runs-on")
    check_runs_on(job_name, runs_on)
    uses_matrix_runner = any(
        "matrix.runner" in str(item)
        for item in (runs_on if isinstance(runs_on, list) else [runs_on])
    )

    # Inspect matrix runner labels; any job with `runs-on: ${{ matrix.runner }}`
    # MUST declare a static allowlisted `matrix.runner` list in YAML so planner
    # outputs or PR-built binaries can NEVER select `self-hosted` (§9.5).
    strat = job.get("strategy")
    matrix = strat.get("matrix") if isinstance(strat, dict) else None
    if uses_matrix_runner:
        if not isinstance(matrix, dict):
            errors.append(
                f"job `{job_name}` uses `matrix.runner` in `runs-on` but `strategy.matrix` is dynamic ({matrix!r}); hard-code an allowlisted `matrix.runner` list in YAML (§9.5)"
            )
        else:
            runners = matrix.get("runner")
            includes = matrix.get("include")
            has_static_runners = isinstance(runners, list) and len(runners) > 0
            has_static_include_runners = (
                isinstance(includes, list)
                and len(includes) > 0
                and all(isinstance(inc, dict) and "runner" in inc for inc in includes)
            )
            if not (has_static_runners or has_static_include_runners):
                errors.append(
                    f"job `{job_name}` uses `matrix.runner` in `runs-on` without a static YAML allowlist of hosted runners (§9.5)"
                )

    if isinstance(matrix, dict):
        runners = matrix.get("runner")
        if isinstance(runners, list):
            for r in runners:
                rs = str(r).strip()
                if "self-hosted" in rs.lower() or rs not in ALLOWED_GH_RUNNERS:
                    errors.append(
                        f"job `{job_name}` matrix.runner contains disallowed runner `{rs}`"
                    )
        includes = matrix.get("include")
        if isinstance(includes, list):
            for inc in includes:
                if isinstance(inc, dict) and "runner" in inc:
                    rs = str(inc["runner"]).strip()
                    if "self-hosted" in rs.lower() or rs not in ALLOWED_GH_RUNNERS:
                        errors.append(
                            f"job `{job_name}` matrix.include runner contains disallowed runner `{rs}`"
                        )

    job_env = job.get("env") or {}
    if isinstance(job_env, dict):
        for ek, ev in job_env.items():
            if "target-cpu=native" in str(ev):
                errors.append(f"job `{job_name}` env `{ek}` must not set target-cpu=native")

    job_write = has_write_permission(job.get("permissions"))
    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        errors.append(f"job `{job_name}` must define non-empty `steps`")
        continue

    downloads_bin = False
    extracts_bin_tar = False
    packs_bin_tar = False
    uploads_bin = False
    runs_summary_shard = False
    runs_summary_report = False
    writes_step_summary = False
    runs_project_binaries = False
    has_allowlist_and_symlink_check = False

    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        step_label = step.get("name") or f"step[{idx}]"
        uses = str(step.get("uses") or "")
        with_map = step.get("with") if isinstance(step.get("with"), dict) else {}
        step_env = step.get("env") if isinstance(step.get("env"), dict) else {}
        run_script = step.get("run")

        for ek, ev in step_env.items():
            if "target-cpu=native" in str(ev):
                errors.append(
                    f"job `{job_name}` ({step_label}) env `{ek}` must not set target-cpu=native"
                )

        if uses.startswith("actions/checkout@"):
            if not job_write and with_map.get("persist-credentials") is not False:
                errors.append(
                    f"read-only job `{job_name}` ({step_label}) checkout must set `persist-credentials: false`"
                )

        if uses.startswith("actions/download-artifact@"):
            art_name = str(with_map.get("name") or "")
            if art_name.startswith("bin-"):
                downloads_bin = True

        if uses.startswith("actions/upload-artifact@"):
            art_name = str(with_map.get("name") or "")
            art_path = str(with_map.get("path") or "")
            if art_name.startswith("bin-") and "bin.tar" in art_path:
                uploads_bin = True

        if isinstance(run_script, str):
            # 3. Zero `${{ ... }}` interpolation inside any `run:` block.
            m = expr_re.search(run_script)
            if m:
                errors.append(
                    f"job `{job_name}` ({step_label}) interpolates `{m.group(0)}` directly inside `run:` (pass via `env:` instead)"
                )

            # 4. Zero `target-cpu=native` in build/run commands (ignore comment lines)
            #    and never pipe PR-built `./bin/` stdout directly to GITHUB_OUTPUT.
            for raw_line in run_script.splitlines():
                stripped = raw_line.strip()
                if stripped.startswith("#"):
                    continue
                if "target-cpu=native" in stripped:
                    errors.append(
                        f"job `{job_name}` ({step_label}) must not pass `target-cpu=native` (§9.4)"
                    )
                if "./bin/" in stripped and "GITHUB_OUTPUT" in stripped:
                    errors.append(
                        f"job `{job_name}` ({step_label}) must not redirect built binary stdout directly to GITHUB_OUTPUT (§9.5)"
                    )

            if re.search(r"\btar\b.*\s-cf\s+bin\.tar\b", run_script):
                packs_bin_tar = True
            if re.search(r"\btar\b.*\s-xf\s+bin\.tar\b", run_script):
                extracts_bin_tar = True
            if "summary --shard" in run_script:
                runs_summary_shard = True
            if "summary" in run_script and ("--report" in run_script):
                runs_summary_report = True
            if "GITHUB_STEP_SUMMARY" in run_script:
                writes_step_summary = True
            if "./bin/" in run_script or re.search(r"(^|\s)cargo\s+", run_script):
                runs_project_binaries = True
            if "is_allowed_rel" in run_script and "[ -L " in run_script:
                has_allowlist_and_symlink_check = True

    if job_name == "plan":
        plan_scripts = "\n".join(
            str(s.get("run") or "") for s in steps if isinstance(s, dict)
        )
        has_git_diff = "git diff" in plan_scripts or '"git", "diff"' in plan_scripts
        if (
            not has_git_diff
            or "services=" not in plan_scripts
            or "confirm_service_batches=" not in plan_scripts
            or "emit_service_batches=" not in plan_scripts
            or "256" not in plan_scripts
        ):
            errors.append(
                "job `plan` must derive affected services from PR diff (`git diff`) and emit bounded `services`, `confirm_service_batches`, and `emit_service_batches` outputs capped at 256 matrix jobs"
            )

    if job_name in {"confirm", "emit"}:
        if not isinstance(matrix, dict) or "service_batch" not in matrix:
            errors.append(
                f"job `{job_name}` must declare a `matrix.service_batch` dimension so every affected service is verified within the 256-job GitHub Actions matrix limit"
            )

    if job_name == "build":
        if not packs_bin_tar or not uploads_bin:
            errors.append("job `build` must pack flat `bin.tar` and upload `bin-${{ runner.arch }}` (§9.4)")

    if job_name in {"plan", "explore", "fit", "confirm", "emit"}:
        if not downloads_bin or not extracts_bin_tar:
            errors.append(
                f"job `{job_name}` must download `bin-${{{{ runner.arch }}}}` and extract `bin.tar` (§9.4)"
            )

    if job_name in {"explore", "confirm"}:
        if not (runs_summary_shard and writes_step_summary):
            errors.append(
                f"job `{job_name}` must write a shard summary via `summary --shard` to `$GITHUB_STEP_SUMMARY` (§9.6)"
            )

    if job_name == "emit":
        if not (runs_summary_report and writes_step_summary):
            errors.append(
                "job `emit` must write the full summary via `summary --report` to `$GITHUB_STEP_SUMMARY` (§9.6)"
            )

    if job_write:
        if downloads_bin or runs_project_binaries:
            errors.append(
                f"write-privileged job `{job_name}` must NOT download `bin-*` or execute built binaries/cargo"
            )
        cond = str(job.get("if") or "")
        for required_guard in [
            "workflow_dispatch",
            "mode == 'tune'",
            "github.event.repository.default_branch",
        ]:
            if required_guard not in cond:
                errors.append(
                    f"write-privileged job `{job_name}` `if:` condition must enforce `{required_guard}`"
                )
        if not has_allowlist_and_symlink_check:
            errors.append(
                f"write-privileged job `{job_name}` must enforce a strict relative-path allowlist and symlink refusal before copying staged bundle files"
            )
        write_scripts = "\n".join(
            str(s.get("run") or "") for s in steps if isinstance(s, dict)
        )
        if "emit-report.json" not in write_scripts or "tune_bundle" not in write_scripts:
            errors.append(
                f"write-privileged job `{job_name}` must consult the previous `emit-report.json` `tune_bundle` inventory when retiring obsolete generated files"
            )

if errors:
    for err in errors:
        print(f"FAIL: {err}", file=sys.stderr)
    sys.exit(1)

print(f"OK: {workflow_path} passed all §9.4/§9.5 security and isolation checks.")
PY
