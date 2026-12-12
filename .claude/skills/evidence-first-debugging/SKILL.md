---
name: evidence-first-debugging
description: "Investigate bugs and failures in this SOC platform using reproducible evidence, targeted searches, logs, and tests. Use for debugging, root-cause analysis, flaky behavior, and when avoiding guesses or hallucinated conclusions matters."
---

# Evidence-First Debugging

Diagnose the actual cause before proposing or changing code. Be explicit about what is observed, inferred, and still unknown.

## Workflow

1. Restate the reported behavior and the expected behavior. Identify the smallest reproducible case and the affected layer.
2. Read the relevant implementation, its callers, nearby tests, and directly related documentation before editing. Search for existing helpers and established patterns.
3. Gather direct evidence: reproduce with a focused test or command, inspect the exact error/trace/log, and trace the relevant data or control flow. Do not treat a symptom, stale comment, or guessed configuration as proof.
4. Form one falsifiable root-cause hypothesis at a time. Verify it against code and runtime/test evidence before acting. If the evidence does not distinguish plausible causes, state the uncertainty and ask for the missing information rather than inventing a cause.
5. Make the smallest complete fix for the confirmed cause. Preserve existing behavior and surface failures through repository-standard errors/logging; do not hide them with broad catches or silent defaults.
6. Add or update a regression test that fails for the original defect and passes with the fix. Run the narrowest relevant tests, then expand only if needed.
7. Report the root cause, evidence, change, validation command and result. Clearly label anything not verified; never claim a test, endpoint, or configuration was checked if it was not.

## Repository Evidence

- The backend is FastAPI. Follow the dependency direction `api -> modules -> core`; do not introduce imports from `core` back into modules or domain logic into API routers.
- Central backend configuration lives in `backend/app/core/config.py`. Do not read environment variables directly elsewhere.
- The frontend centralizes HTTP behavior in `frontend/src/lib/api.ts`; do not add direct `fetch` calls elsewhere without first verifying an existing exception/pattern.
- The repository's normalized event contract is in root `schemas/`, distinct from Pydantic models in `backend/app/schemas/`. Verify both producer behavior and the published JSON Schema when changing event shapes.
- Documentation and roadmap descriptions are useful context, not proof that a feature is implemented. Verify the current code and tests.

## Evidence and Safety Rules

- Prefer focused tests, narrow file searches, and bounded log excerpts over dumping large outputs.
- Separate observed facts from hypotheses in your reasoning and final summary.
- Do not fabricate stack traces, test results, API behavior, model availability, or configuration values.
- Never ask users to paste credentials, tokens, private logs, or sensitive event data. Redact secrets from any diagnostic output.
- Do not change unrelated files or "fix" pre-existing failures unless they block or are tightly coupled to the confirmed issue.
