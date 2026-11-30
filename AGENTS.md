# AGENTS.md

## Pull request branches

Name pull request branches `<agent-name>/<name-describing-the-task>`, in
lowercase kebab-case, for example `claude/add-coverage-gate`.

- `<agent-name>` names the coding agent, not the model: use `claude` for all
  Claude models, `codex` for Codex, `copilot` for GitHub Copilot.
- `<name-describing-the-task>` is a short summary of the change.

Automated pull requests opened by `.github/workflows/ai-maintenance.yml` are
the exception: they use the dedicated `ai-maintenance/` prefix
(`AI_MAINTENANCE_BRANCH_PREFIX`, defaulting to `ai-maintenance/<date>-<run>`)
so the workflow's gate, review watcher, and publisher only match its own pull
requests and never touch interactive agent branches.
