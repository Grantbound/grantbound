# Playbook: Zero-Downtime Database & Schema Migration

**Evolve live database schemas and data safely with strict N-1 compatibility, lock-timeout guards, throttled backfills, realistic rehearsal, and clean rollback paths.**

Read `../../architect/references/data-lifecycle.md` before writing any migration touching production tables.

1. **Ground in Real Production Scale:**
   - Read `docs/system-context.md` (and run any registered read-only telemetry script) to check live table row counts, write RPS, replica lag, and peak traffic windows. Never treat a 50M-row table like a 10-row dev fixture.
2. **Design as Expand-Contract (N-1 Compatible) & Pause for Approval:**
   - Confirm the old application revision (`N-1`) keeps working after the migration runs (instant rollback safety).
   - If renaming/dropping columns, changing types, or adding strict constraints, split explicitly across releases: **PR 1 (Expand + dual-write)** -> **Batched backfill + parity check** -> **PR 2 (Switch reads)** -> **Soak** -> **PR 3 (Contract / drop old)**.
   - **Pre-Implementation Gate:** Present the phased migration spec (table sizes, lock level, rollback path, backfill plan) and wait for explicit operator approval before writing migration code.
3. **Enforce Mechanical Lock-Safety Rules:**
   - Prefix DDL with `SET lock_timeout = '3s'; SET statement_timeout = '30s';`.
   - Use `CREATE INDEX CONCURRENTLY` (outside transaction blocks) and `ADD CONSTRAINT ... NOT VALID` followed by `VALIDATE CONSTRAINT`.
   - Run any SQL migration linter (`implement/references/custom-linters.md`) and confirm zero unsafe table-locking operations.
4. **Rehearse Against Realistic Data & Verify Query Plans:**
   - Run the migration forward **and** verify `N-1` compatibility on an isolated staging DB or `cloud-dev-env` seeded with realistic synthetic/anonymized data (never raw production PII).
   - For new indexes or query changes, run `EXPLAIN (ANALYZE, BUFFERS)` and confirm no unexpected sequential scans or disk sorts.
   - For data backfills, verify the backfill script is **idempotent, resumable, and batch-throttled**, and prove `0` discrepancies between old and new columns.
5. **Ship with Human Review Gate & Post-Deploy Watch:**
   - Tag the PR as **Human Review Gate** (`opening-a-pr.md`) listing table sizes, lock level acquired, rollback path, and rehearsal output.
   - After merge/deploy, monitor DB locks, query latency, replication lag, and error telemetry via `../../operate/SKILL.md` (`MONITOR` mode) before proceeding to contract cleanup.

**Reply:** Migration plan (expand/backfill/contract phases), lock-safety checks passed, staging rehearsal & `EXPLAIN ANALYZE` output, rollback procedure, and post-deploy verification checklist.
