# Red Orca / vsw — agent entry point

Requirements live in these files. Read only the one that owns the topic.

- `OPENCODE_BUILD_BRIEF.md` — product, integrations, contracts, scope, milestones
- `MODEL_ROUTING.md` — build-time delegates, effort, budgets, review
- `RED_MODEL_ROUTING.md` — assessment-time model roles (later cyber runs)
- `docs/engine-reference.md` — AntiFox/Strix behaviour study; no upstream code reuse

## Commands

```bash
uv run vsw doctor                 # toolchain, config, skills, routing, lab, browser
uv run vsw demo                   # deterministic mock demo
uv run vsw smoke --mock           # Claude advises, Codex implements, Codex reviews (mock)
uv run vsw smoke --live           # same flow through the real CLIs
uv run vsw lab up                 # local fixtures on 127.0.0.1:8789
uv run vsw run --target http://127.0.0.1:8789/vuln/   # observe, capture, report
uv run vsw findings               # list findings from the latest run
uv run vsw report                 # paths to the latest report
uv run vsw lab down
uv run vsw engagement validate --manifest configs/engagements/lab-local.yaml
uv run vsw delegate --model claude --label opus --effort medium --prompt "..." --dry-run
uv run vsw delegate --model codex --role implement --permitted-path 'src/**' --prompt "..."
uv run vsw integrate --patch runs/<id>/patch.diff --diff-sha <sha256> --verdict APPROVED --tests-ok
uv run vsw models list                 # runtime routes; enabled state; key presence
uv run vsw models check <route>        # one live call; the route stays as configured
uv run vsw assess --mode mock          # plan → observe → triage; no credentials
uv run vsw assess --mode live          # same loop through enabled runtime routes
```

## Invariants

- Keep generated prose, documentation, comments, and user-facing text in English; translate or omit Chinese text.
- Build phase rejects cyber-only models (GPT-6 Sol, Luna) and unsupported efforts.
- Roles are fixed and enforced in the gateway: Claude advises in text only, Codex
  implements in a worktree and reviews read-only. Never ask one for the other's role.
- An implementation is inspected as a diff before `integrate`; out-of-bounds paths
  block integration.
- No push, merge, or publish without explicit approval.
- No live target work without an approved engagement manifest.
- Observation runs default to loopback; remote scope needs a human-approved manifest.
- Label mocks as mocks. Do not present simulated results as real.
- Default target scope is local fixtures only.

## Working style and session continuity

- Use the merged [Pote-tail working style](.agents/skills/pote-tail/SKILL.md) at full level by default. Use `/pote-tail` in OpenCode or `$pote-tail` in Codex to change levels for the session.
- For Python work, run focused tests with `uv run pytest -q <test-path>` and lint touched files with `uv run ruff check <paths>`. Format touched Python files with `uv run ruff format <paths>`.
- Use `/handoff`, `/pickup` and `/cu` in OpenCode. Use `$session-handoff` with `handoff`, `pickup` or `cu` in Codex. Both use the worktree's ignored `.agent/handoff.md`. Open a fresh session after `cu` and invoke pickup there.
- Use `/unslop` in OpenCode or `$unslop` in Codex for prose editing. Keep the author's meaning, facts and voice.
- Keep credentials and secret files out of agent context and handoff notes. Use `.env.example` for configuration names.
- Read `.agent/local.md` for local preferences when it exists.
