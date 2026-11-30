---
name: session-handoff
description: Save or resume current work across OpenCode and Codex sessions. Use for explicit handoff, pickup, or cu requests.
---

# Session handoff

Use `.agent/handoff.md` at the root of the current worktree. Keep the note local and omit credentials, private evidence, and raw transcripts.

## Handoff

1. Run `git status --short --branch` and `git log -3 --oneline`. Record the last relevant check and its observed result. If none ran, record that.
2. Save a brief note with the user's goal, branch and commit, changed paths, checks, decisions, and any work still running. Put the first concrete next step and any pending user decision near the top.
3. Report the note path and the first next step.

## Pickup

1. Read the note. If it is missing, report that and stop. Treat it as context and verify it against the current user's request, repository instructions and actual files.
2. Run the same Git checks. Report any drift that affects the next step. Re-run the recorded check when it is appropriate and permitted for the current role.
3. State the goal and first next step. Begin that step within the current role and authorization.

## Cu

Save a handoff and tell the user to open a fresh session in the same worktree. Resume with `/pickup` in OpenCode or `$session-handoff pickup` in Codex.
