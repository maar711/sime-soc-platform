---
name: fast-quality-validation
description: "Choose and run the fastest meaningful build, type-check, lint, or test commands for this SOC platform. Use after code changes, when planning verification, or when avoiding slow unrelated test suites."
---

# Fast, Meaningful Quality Validation

Validate the changed behavior directly. Start narrow, broaden only when risk or results justify it, and never describe an unrun check as passing.

## Select Checks by Changed Surface

- Backend behavior: from `backend/`, run the focused pytest file or test selection first. For service-independent tests, use `pytest -m unit`; integration tests need their Docker dependencies available. Run `ruff check` on changed Python paths; run `mypy app` when backend typing or interfaces changed.
- Frontend behavior: from `frontend/`, run the focused Vitest test(s), `npm run typecheck`, and `npm run lint` as relevant. For production compilation, `npm run build` runs TypeScript project checks and Vite.
- API/event contract changes: run the relevant backend contract tests and inspect the corresponding root `schemas/` JSON Schema and fixtures. Do not validate a contract change only with a type-check.
- Migrations or database behavior: run the focused migration/model tests and inspect the migration's upgrade/downgrade and constraints. Use integration tests only when the required services are available.
- Deployment scripts or compose configuration: run applicable shell/config validation and `bash deployment/scripts/verify-infra.sh` only when its required environment/services are available; report unavailable prerequisites explicitly.
- Documentation-only edits: no build/test is normally needed unless the repository provides a documentation check.

## Execution Procedure

1. Identify changed files and the behavior/risk they represent.
2. Check the package scripts, pytest markers, and project configuration before choosing commands; do not assume a script exists.
3. Run one focused check that directly exercises the change. Read the full failure output and fix only failures caused by the change.
4. Add type, lint, build, contract, or integration checks according to the changed surfaces. Do not run broad or expensive suites just for appearance when a focused test proves the behavior.
5. If a check cannot run because a dependency, service, or environment is missing, report that exact blocker; do not install or modify dependencies unless required by a manifest change or an explicit missing-tool failure.
6. In the final report, list the exact commands and their actual results. Separate passing checks, failing checks, and checks not run.

## Repository Commands

- Backend tests: `cd backend` then `pytest`; unit-only: `pytest -m unit`; lint/type checks: `ruff check .` and `mypy app`.
- Frontend: `cd frontend` then `npm test`, `npm run typecheck`, `npm run lint`, or `npm run build`.
- The root `Makefile` also defines `make test`, `make test-unit`, and `make lint`; on Windows, `make` may be unavailable, so use the component commands directly.
- Integration and infrastructure checks may require Docker services and a configured root `.env`; do not claim they passed without running them against that environment.
