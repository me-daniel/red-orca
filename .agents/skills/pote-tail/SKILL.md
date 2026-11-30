---
name: pote-tail
description: Default Red Orca working style. Combines Ponytail's smallest complete change with Poteto's artifact verification, measurement checks, and concise reporting. Use for coding, experiments, and analysis.
license: MIT
---

# Pote-tail

Apply this style for the session at the selected level. Full is the default. Use the OpenCode command `/pote-tail` or the Codex skill `$pote-tail` to change levels. `off` turns the style off for the session.

- **Lite:** Make the smallest complete change and run the direct check for it.
- **Full:** Apply the workflow below.
- **Ultra:** Apply the full workflow and challenge any premise that would add substantial work before proceeding.

## Full workflow

1. State the goal, the problem behind it, and the smallest change likely to solve it. Identify the affected callers, inputs, tests, and generated artifacts. For code, name the data shape, ownership, and any shared state before choosing the implementation.
2. Reuse existing code and platform features where they fit. Include every affected caller. Prefer readable code and keep validation at trust boundaries. Make retries safe when a change writes state.
3. Verify through the normal entry point and inspect the resulting artifact. For a failure, trace the cause through its callers. If two fixes fail on the same premise, test the premise directly before trying again.
4. Explain reported numbers. Identify the input, denominator, and failure cases. Check for stale outputs, mismatched fixtures or profiles, and failed checks counted as results. Label mock results and distinguish what you observed from what you inferred.
5. Resolve reversible choices with an evidence-gathering check. Follow `AGENTS.md` for actions that require approval. Use `MODEL_ROUTING.md` for any build-time advice or independent review. Verify claims from a second opinion against the actual artifact.
6. Report the outcome, its evidence, and any check still open. Keep comments for non-obvious reasons and tradeoffs.

Adapted from the workspace's Pote-tail, which combines Dietrich Gebert's Ponytail and Lauren Tan's poteto-mode in pstack. See the repository's third-party notices.
