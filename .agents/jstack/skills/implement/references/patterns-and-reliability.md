# Implementation Patterns & Reliability Recipes

Load this reference when building production features, network integrations, async workers, or live migrations under `implement` (`FEATURE`, `REFACTOR`, or `SCAFFOLD`).

## 1. Defensive Defaults & Network Safety

- **Explicit timeouts everywhere:** Set connect and read/request timeouts on every HTTP client, RPC stub, DB query, and subprocess. Never rely on infinite library defaults.
- **Bounded retries with jitter:** Retry only transient errors (timeouts, HTTP 429/502/503/504) with capped max attempts, exponential backoff, and jitter. Never retry non-idempotent writes without an idempotency key.
- **Idempotency keys:** Accept a caller-supplied `Idempotency-Key` (or deterministic natural key) on payment, webhook, email, and job-creation endpoints. Persist the key and response inside the same database transaction as the state change so retries return the original result safely.
- **Circuit breakers & graceful degradation:** Wrap flaky third-party dependencies in a failure-rate breaker that trips open fast instead of tying up worker pools. Keep core workflows alive when non-critical peripherals fail.
- **Fail closed:** On auth, permission, signature, or schema validation failure, reject the request with an explicit typed error. Never catch an exception and return a synthetic success payload or placeholder mock data.

## 2. Async & Data Consistency Patterns

- **Transactional Outbox:** When a request must update the database *and* publish an event, write the domain row and an `outbox_events` row inside the same ACID transaction. Have a background relay publish pending outbox rows to your queue/Pub/Sub so you never lose events on crash.
- **Dead-Letter Queue (DLQ) with bounded replay:** Route messages that exhaust retries to a DLQ storing payload, error reason, attempt count, and tenant/owner ID. Expose a tenant-scoped replay command capped at a safe batch size (for example, `<= 100` events per request) so operators can recover after an outage without flooding queues.
- **Durable execution & Sagas:** For multi-step workflows spanning external APIs (billing cycles, provisioning, multi-service bookings), use durable execution (Temporal, Restate, or explicit state-machine tables) with compensating actions on partial failure rather than fragile in-memory chains.
- **Make operations idempotent:** Design scripts, migrations, workers, and IaC loops to reconcile current observed state to target state so rerunning after a crash at any line converges cleanly. Use atomic write-to-temp-and-rename for local files.

## 3. Safe Evolution & Zero-Downtime Migrations

- **Strangler Fig (replacing legacy code):**
  1. Place a thin routing seam or facade in front of the legacy component.
  2. Implement new behavior in the new module behind the seam.
  3. Route traffic slice-by-slice (by endpoint, tenant, or feature flag) and compare outputs.
  4. Delete the legacy module and seam once 100% of traffic has migrated and stabilized.
- **Dual-Write Migration (live schema/storage moves):**
  1. **Expand:** Add the new column/table/store in a backward-compatible way (nullable or defaulted).
  2. **Dual-write:** Write to both old and new targets on every mutation.
  3. **Backfill & verify:** Backfill historical rows in bounded batches and diff old vs. new reads until discrepancies hit zero.
  4. **Switch reads:** Flip reads to the new target behind a feature flag with instant rollback.
  5. **Contract:** Stop writing to the old target, wait one safe soak window, then drop the old column/table.
- **Feature flags:** Wrap risky features and read/write cutovers behind flags (prefer vendor-neutral OpenFeature SDKs) to roll out incrementally (1% -> 10% -> 100%) and kill regressions in seconds without redeploying. Delete stale flags once a rollout is permanent.
- **Soft deletes & audit logs:** For financial, user-owned, or compliance-sensitive records, store `deleted_at` (or append-only ledger rows) instead of destructive hard deletes.

## 4. Observability & 2 AM Readability

- **Structured logs:** Emit single-line JSON logs with timestamp, severity, `request_id`/`trace_id`, `tenant_id` (never secrets or raw PII), operation name, latency, and typed error code.
- **Health probes:** Expose `/health` (process alive, zero external calls) and `/ready` (critical DB/queue reachable with tight timeout).
- **2 AM code structure:**
  - Validate preconditions and return early (guard clauses) so the main path stays unindented.
  - Keep functions focused on one level of abstraction.
  - Prefer explicit state machines or discriminated unions over synchronized boolean flags (`isLoading`, `hasError`, `isRetrying`).
  - Document non-obvious Type 1 trade-offs in a short ADR (`../architect/scripts/generate_adr.py`) rather than sprawling inline comments.

## 5. Anti-Patterns to Reject While Coding

| Anti-Pattern | Red Flag While Implementing | Concrete Fix |
|---|---|---|
| Premature Abstraction | Interface with 1 implementation; factory with 1 type | Wait for 3 concrete cases (Rule of Three) |
| Speculative Scope (YAGNI) | "While I am in this file, let me also add..." | Stick to the active spec; log ideas separately |
| Silent Fallback | `catch (err) { return []; }` masking real outages | Propagate typed error or fail closed with logs |
| Tight Coupling | Domain logic importing HTTP request/ORM models | Pass plain domain types across thin adapters |
| Big Bang Rewrite | Replacing a working module from scratch in one PR | Strangler Fig behind behavior tests |
| Shared Mutable State | Parallel workers writing to the same file or key | Separate per-worker state first; merge at read |
