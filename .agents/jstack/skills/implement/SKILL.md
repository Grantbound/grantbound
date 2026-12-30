---
name: implement
description: >-
  Language-agnostic senior software engineering implementation skill bridging
  architecture/specs and verification. Covers four execution modes: FEATURE
  (Make It Work -> Make It Right -> Make It Fast, Rule of Three, defensive
  defaults, concurrency and mutex/locking safety, code-level performance, OTel
  observability, 2 AM readable code, explicit scope discipline), TDD (failing
  regression test first, root-cause fix, behavior-first and property/mutation
  testing), REFACTOR (Strangler Fig, rollback-safe Dual-Write migrations,
  subtract-before-add, migrate callers and delete legacy in one wave), and
  SCAFFOLD (pure domain core, inward boundary dependencies, strict table
  ownership, health endpoints, feature flags, custom linters). Includes
  on-demand references for concurrency/locking/performance, Python asyncio and
  FastAPI, TypeScript constructive typing, and creating custom linters (Ruff,
  Python AST, ast-grep, ESLint, SQL). Use whenever writing, fixing, optimizing,
  refactoring, migrating, or scaffolding production code.
---

# Senior Software Implementation (`implement`)

Turn an approved design (`architect`), spec (`spec-prd`), or reproduced bug into clean, resilient, 2 AM readable production code. Pairs upstream with [`../architect/SKILL.md`](../architect/SKILL.md) (shape and boundaries) and downstream with [`../unslop/SKILL.md`](../unslop/SKILL.md) + [`../verify/SKILL.md`](../verify/SKILL.md) (quality gate and live proof).

| Mode | When to Use | Load Reference |
|---|---|---|
| **`FEATURE`** | Building new or changed product behavior from a spec or design | [`references/patterns-and-reliability.md`](references/patterns-and-reliability.md), [`references/concurrency-and-performance.md`](references/concurrency-and-performance.md) |
| **`TDD`** | Fixing a reproduced bug or locking down an invariant with a failing test first | [`references/tdd-and-testing.md`](references/tdd-and-testing.md) |
| **`REFACTOR`** | Restructuring code, removing tech debt, or replacing legacy systems/schemas safely | [`references/patterns-and-reliability.md`](references/patterns-and-reliability.md) |
| **`SCAFFOLD`** | Creating a new service, package, or module with clean boundaries and linters from day one | [`references/patterns-and-reliability.md`](references/patterns-and-reliability.md), [`references/custom-linters.md`](references/custom-linters.md) |

---

## Core Implementation Discipline (All Modes)

0. **Verify the Pre-Implementation Approval Gate first (mandatory):** Never start editing production code for features, UI, refactors, scaffolding, or schema migrations until the user has explicitly approved a **final prototype** (`playbooks/prototype.md`) or a **final design/spec document** (`docs/specs/<slug>-prd.md`, `docs/specs/<slug>-plan.md`, ADR, or concise design spec). If neither has been approved yet, stop before editing production files, deliver the prototype or design/spec, and wait for approval. Only trivial 1-file bug fixes/typos (after reproducing root cause) or an explicit user instruction to skip the spec may proceed directly.
1. **Read system context and code map first (when present).** Check `docs/system-context.md` (actual user load, Architecture Stage, worker/replica counts, invariants, and any registered read-only live telemetry scripts for current p95/RPS/DB sizes) and `docs/code-map.md` (module entry points and dependency edges) before grepping or choosing locking, caching, or async patterns.
2. **Declare the proof before editing.** Name the exact command, test, or live-surface check that will prove your change works before modifying code.
3. **Work in small verifiable units.** Land one atomic vertical slice or refactoring step, verify it passes on the real artifact, then move to the next. Never batch five unverified edits together.
4. **Respect explicit scope.** If implementing X reveals that Y and Z also need changes, stop and report the scope expansion instead of silently rewriting adjacent subsystems. Never guess around ambiguity; escalate or record it under `Unresolved Assumptions`.
5. **Kill and restart on divergence.** If an implementation fights the architecture, accumulates workaround patches, or fails the same gate twice, stop patching. Discard the polluted branch/worktree, tighten the design or spec with what you learned, and restart cleanly.
6. **Write code for the 2 AM incident.** Keep functions short, put guard clauses and error exits early so the happy path reads top-to-bottom, name symbols for *what* they do, and reserve comments for *why* (never restate the code).

---

## Mode 1: FEATURE (Build Resilient Production Code)

1. **Make It Work -> Make It Right -> Make It Fast (always in that order):**
   - **Make it work:** Write the simplest concrete implementation that satisfies the contract and passes behavior tests.
   - **Make it right:** Refactor for clarity, single state ownership, and clean boundaries once tests are green.
   - **Make it fast:** Measure first via [`../jstack-mode/playbooks/performance.md`](../jstack-mode/playbooks/performance.md). Never add caches, queues, or micro-optimizations without profiling an actual bottleneck.
2. **Apply the Rule of Three and Design for Deletability:**
   - One occurrence: write concrete code. Two: tolerate small duplication. Three: extract a shared abstraction. Never create interfaces with one implementation or speculative plugin hooks.
   - Keep modules small with narrow interfaces so a feature can be disabled or deleted cleanly. Wrap risky launches in feature flags (prefer vendor-neutral OpenFeature SDKs) to separate deployment from release.
3. **Enforce Boundary and Type Discipline (Language-Agnostic):**
   - Validate and parse untrusted inputs (HTTP, CLI, env, webhooks, external APIs, DB rows) once at the boundary into validated domain types or branded primitives.
   - Keep core business logic in pure domain functions that test without booting servers or databases.
   - Handle variants/unions exhaustively and derive types from authoritative schemas (OpenAPI, SQL, JSON Schema, Protobuf) rather than hand-rolling parallel definitions (`../architect/references/api-contracts.md`). For `.ts`/`.tsx` codebases, load [`references/typescript-patterns.md`](references/typescript-patterns.md) (constructive types, branded types, `satisfies` over `as`, verifying type guards, `never` exhaustiveness).
4. **Ship Defensive Defaults, Concurrency Safety, and Observability by Default:**
   - Put explicit timeouts on every network, DB, and subprocess call.
   - Use idempotency keys on every write or side effect that may be retried (payments, webhooks, emails, jobs).
   - Separate mutable state before locking; enforce consistent lock ordering, never hold a mutex across I/O or `await`, eliminate TOCTOU races with atomic DB updates (`CAS` / `FOR UPDATE SKIP LOCKED`), and never rely on in-process locks across multi-worker or multi-replica deployments (see [`references/concurrency-and-performance.md`](references/concurrency-and-performance.md)).
   - For Python `async`/`asyncio` and FastAPI services, load [`references/python-async-fastapi.md`](references/python-async-fastapi.md) before coding (event-loop blocking, `TaskGroup`/`Semaphore`/`CancelledError`, `lifespan`, `AsyncSession`, multi-worker safety).
   - Fail closed on errors: propagate typed errors and return clear status codes. Never swallow exceptions in silent `try/catch` blocks or return hardcoded mock/fallback data in production code.
   - Wire production observability via [`../operate/SKILL.md`](../operate/SKILL.md) (`INSTRUMENT` mode): structured JSON logs with `request_id`/`trace_id`/`release` (`GIT_SHA`), OpenTelemetry hooks, error-tracking capture (Sentry, CloudWatch, GCP Cloud Logging, Datadog) with mandatory PII scrubbing, and SLO alert hooks so an operator can diagnose issues without SSHing into a host.
5. **Run pre-review quality checks and lock down repeated mistakes:** Run `unslop` (`CODE` + `NO-COMMENTS`), prove behavior on the real surface (`verify`), and encode recurring bugs as permanent linters via [`references/custom-linters.md`](references/custom-linters.md) + `compound`.

---

## Mode 2: TDD (Failing-Test-First Bug Fix & Behavior Testing)

Use whenever fixing a bug with a clear, cheap local test path, or locking down critical business/money/security invariants. Read [`references/tdd-and-testing.md`](references/tdd-and-testing.md) for the full protocol.

1. **Reproduce on the real surface first.** Confirm the exact broken behavior and state a one-line mechanism: `Root cause: <X> because <Y>`.
2. **Write the smallest failing behavior test first.** Encode the intended user or caller contract, not internal implementation details. Run it and confirm it fails for the exact intended reason before editing production code.
3. **Skip brittle tests honestly when impractical.** If writing a unit test would require giant mock scaffolding, timing hacks, or expensive infra for a tiny fix, skip the unit test and use the closest real executable check (targeted repro script, integration check, or browser verification). Prefer no unit test over a mock-mirroring test.
4. **Fix the root cause across all affected instances.** Make the smallest clean fix that resolves `<Y>`. Never hide an invalid state behind `?.`, empty `try/catch`, sleep/retry loops, `.skip`, or weakened assertions.
5. **Rerun and harden invariants.** Confirm the failing test now passes and nearby checks stay green. For parsers, state machines, billing, or concurrency logic, add property-based tests (`Hypothesis` / `fast-check`) and verify critical tests catch real faults (mutation testing via `mutmut` / `Stryker` when available).

---

## Mode 3: REFACTOR (Safe Restructuring & Zero-Downtime Migrations)

Preserve observable behavior strictly while lowering reader load and structural complexity.

1. **Pin observable behavior first.** Capture a characterization test or behavioral equivalence check against real inputs and outputs before moving code (lint and typecheck alone are never enough).
2. **Subtract before adding.** Delete dead code, unused feature flags, redundant checks, and single-caller pass-through wrappers before introducing new structure.
3. **Migrate callers and delete legacy APIs in one wave.** Unless an external contract requires a deprecation window (`../architect/references/api-contracts.md`), update every internal caller and delete the legacy API plus tests that only guarded old internals in the same PR.
4. **Use incremental migration patterns for legacy systems and live data:**
   - **Legacy replacement:** Use **Strangler Fig** (route new traffic through a thin seam to the new implementation and shrink the legacy path incrementally). Never attempt a Big Bang rewrite.
   - **Live schema/storage changes:** Follow [`../architect/references/data-lifecycle.md`](../architect/references/data-lifecycle.md) and `../jstack-mode/playbooks/db-migration.md` (**Dual-Write / Expand-Contract** with `lock_timeout`, `CREATE INDEX CONCURRENTLY`, throttled backfills, and N-1 rollback safety). Use soft deletes + audit logs for data that may need recovery.
5. **Verify lower complexity.** Confirm the Step 1 equivalence harness passes and trace depth actually dropped. If the refactor added indirection without reducing reader load, revert it.

---

## Mode 4: SCAFFOLD (Clean Language-Agnostic Project & Module Layout)

Use when starting a new service, package, or major vertical module after `architect` (`SYSTEM` / `MICRO`).

1. **Enforce inward-pointing dependencies:**
   - `domain/`: Pure business rules, state machines, invariants, and domain types. Zero HTTP, ORM, or cloud SDK imports; runs fast in unit tests with no external services.
   - `adapters/` or `api/` + `data/`: Thin shells translating HTTP/RPC/CLI requests and DB/queue/third-party calls to and from `domain/` interfaces.
   - **Strict data ownership:** Each module owns its own tables or storage keys. Cross-module communication goes through explicit module interfaces or events, never direct cross-module table queries.
2. **Wire operational readiness and mechanical linters on day one:**
   - Health endpoints (`/health` liveness and `/ready` dependency readiness)
   - Externalized configuration validated at startup (fail fast on missing required env vars) plus `.env.example`
   - Structured logging, OTel trace propagation, and error-tracking/PII scrubbing (`../operate/SKILL.md` `INSTRUMENT` mode)
   - Local reproducible dev/test entry point (`Makefile`, package scripts, or `cloud-dev-env` `env-ctl`)
   - Fast unified lint/format gate (`ruff` with `ASYNC`/`BLE`/`S` for Python, `biome` or strict ESLint/TS for JS/TS, native formatter/linter for Go/Rust) plus repo-specific AST rules from [`references/custom-linters.md`](references/custom-linters.md)
3. **Keep infrastructure boring and reversible.** Default to a modular monolith + PostgreSQL until proven scaling or team boundaries justify extracting a service. Place Type 1 architectural choices in an ADR (`../architect/scripts/generate_adr.py`).

---

## Bundled References

Load on demand when implementing matching patterns:

| Path | Load When |
|---|---|
| [`references/patterns-and-reliability.md`](references/patterns-and-reliability.md) | Defensive defaults, idempotency, circuit breakers, transactional outbox, DLQ, Strangler Fig, Dual-Write migrations, OpenFeature flags, OTel logging |
| [`references/tdd-and-testing.md`](references/tdd-and-testing.md) | Failing-test-first TDD protocol, behavior-first testing pyramid, property-based & mutation testing, anti-gamed-test guardrails |
| [`references/concurrency-and-performance.md`](references/concurrency-and-performance.md) | Mutex/locking safety, deadlock prevention, TOCTOU/CAS/DB row locks, distributed fencing tokens, backpressure, graceful shutdown, and hot-path performance |
| [`references/python-async-fastapi.md`](references/python-async-fastapi.md) | Writing Python `async`/`asyncio` or FastAPI code (event-loop blocking, `TaskGroup`/`Semaphore`/`CancelledError`, `lifespan`, `AsyncSession`, `httpx.AsyncClient`, multi-worker Uvicorn) |
| [`references/typescript-patterns.md`](references/typescript-patterns.md) | Writing or refactoring `.ts`/`.tsx` code (constructive types, branded types, discriminated unions, schemas before hand-rolled guards, `satisfies` over `as`, `never` exhaustiveness) |
| [`references/custom-linters.md`](references/custom-linters.md) | Creating custom mechanical linters (`ruff` `ASYNC`, Python `ast` concurrency checks, `ast-grep` YAML rules, ESLint, SQL migration checks) and wiring them into CI |
