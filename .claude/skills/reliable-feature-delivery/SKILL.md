---
name: reliable-feature-delivery
description: "Implement or refactor features in this SOC platform with minimal, complete changes and verified contracts. Use for backend, frontend, integrations, event normalization, API, database, and documentation work."
---

# Reliable Feature Delivery

Deliver the requested behavior end to end while preserving the platform's architecture, security boundaries, and published contracts.

## Workflow

1. Convert the request into observable acceptance criteria. Identify affected user flows, API contracts, persisted data, and failure cases. Ask a focused question if a consequential behavior or scope choice cannot be inferred safely.
2. Inspect the target code, callers, tests, adjacent modules, and documentation. Reuse existing types, helpers, conventions, and localization; do not create a parallel mechanism without evidence that one is needed.
3. Trace the full path affected by the change. Check every relevant surface so behavior stays consistent across API, domain logic, persistence, frontend, schemas, and docs as applicable.
4. Implement a precise change that fully meets the acceptance criteria. Avoid unrelated cleanup and speculative abstractions. Keep types explicit and inputs validated.
5. Preserve security and failure semantics: enforce authorization on the server, keep secrets out of responses/logs, report errors explicitly, and avoid broad catches, silent fallbacks, and success-shaped failures.
6. Add focused tests for the requested behavior, important boundaries, and regression risks. Update directly related documentation when behavior or operation changes.
7. Run the smallest useful validation first, inspect its complete result, and fix issues caused by the change. Expand to additional checks when the changed surface warrants it.
8. Summarize changed behavior, files, tests run and outcomes. Distinguish verified results from anything not run.

## Project Constraints

- Keep backend dependencies flowing `api -> modules -> core`. Routers should route and validate; domain behavior belongs in modules.
- Keep backend environment access centralized in `backend/app/core/config.py`; use the established settings object and safe secret handling.
- Keep frontend API access in `frontend/src/lib/api.ts` and follow existing React Query and component patterns.
- Treat root `schemas/` JSON Schemas as published contracts. When changing normalized events, check relevant normalization mappings, backend schemas/logic, fixtures, and consumer-facing contract tests.
- Preserve the boundary that the server owns authorization and security decisions; hiding a frontend control is not authorization.
- For database changes, inspect existing Alembic conventions, model relationships, constraints, and migration tests before editing. Do not rewrite or discard migration history.
- Maintain the documented non-goals and architectural boundaries unless the user explicitly changes scope.

## Completion Criteria

- Every acceptance criterion is covered by implementation or a clearly explained blocker.
- Relevant tests assert behavior rather than merely implementation details.
- No credentials or sensitive data are added to source, fixtures, logs, or documentation.
- Validation is reported honestly with exact commands and pass/fail status.
