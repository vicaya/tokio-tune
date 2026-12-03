# AGENTS.md

## Pull request branches

Name pull request branches `<agent-name>/<name-describing-the-task>`, in
lowercase kebab-case, for example `claude/add-coverage-gate`.

- `<agent-name>` names the coding agent, not the model: use `claude` for all
  Claude models, `codex` for Codex, `copilot` for GitHub Copilot.
- `<name-describing-the-task>` is a short summary of the change.

Automated workflow pull requests are the exception, using dedicated prefixes so
automation never collides with interactive agent branches:

- `.github/workflows/ai-maintenance.yml` uses `ai-maintenance/`
  (`AI_MAINTENANCE_BRANCH_PREFIX`, defaulting to `ai-maintenance/<date>-<run>`)
  so its gate, review watcher, and publisher only match its own pull requests.
- `.github/workflows/tokio-tune.yml` uses `tokio-tune/<service>-<run_id>` when
  default-branch `tune` runs open a profile-update pull request.
