# Database Schema & Data Lifecycle Engineering

Load this reference under `architect` (`SYSTEM` / `MICRO`), `implement` (`FEATURE` / `REFACTOR`), or `playbooks/db-migration.md` whenever designing schemas, writing SQL migrations, tuning queries, or handling PII/retention.

---

## 1. Schema Design & Ownership Invariants

1. **Strict module table ownership:** Every domain module owns its own tables. Cross-module access goes through explicit domain interfaces or events — never cross-module `JOIN`s or direct writes into another module's tables.
2. **Primary keys, timestamps & money types:**
   - Use opaque IDs (`UUIDv7` for time-ordered B-tree locality or `BIGINT` identity); never expose sequential integer IDs in public URLs without authorization checks.
   - Store all timestamps in UTC (`TIMESTAMPTZ`), money in integer minor units (`BIGINT` cents + ISO-4217 currency code — never `FLOAT`), and enums/states with explicit `CHECK` constraints or narrow lookup tables.
3. **N-1 compatibility invariant:** Every schema migration deployed alongside application code MUST remain compatible with the **previous** running revision (`N-1`) so rolling deploys and instant rollbacks never crash.

---

## 2. Zero-Downtime Expand-Contract & Lock-Safety Rules

Database outages during deploys almost always come from `ACCESS EXCLUSIVE` lock queues blocking production traffic. Enforce these mechanically via SQL migration linters (`implement/references/custom-linters.md`):

| Operation | Unsafe (Blocks Production) | Safe Zero-Downtime Pattern |
|---|---|---|
| **Set timeouts** | Unbounded `ALTER TABLE` waiting behind a long query | Always prefix DDL with `SET lock_timeout = '3s'; SET statement_timeout = '30s';` (fail fast and retry instead of piling up blocked queries) |
| **Add an index** | `CREATE INDEX idx_x ON t(col);` | `CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_x ON t(col);` (outside a transaction block; verify `pg_index.indisvalid = true`) |
| **Add a `NOT NULL` or `CHECK` constraint** | `ALTER TABLE t ALTER COLUMN c SET NOT NULL;` (full table scan under `ACCESS EXCLUSIVE`) | `ALTER TABLE t ADD CONSTRAINT c_not_null CHECK (c IS NOT NULL) NOT VALID;` -> separate migration: `ALTER TABLE t VALIDATE CONSTRAINT c_not_null;` (`SHARE UPDATE EXCLUSIVE`, non-blocking) |
| **Add a column with a volatile default** | `ADD COLUMN x TEXT NOT NULL DEFAULT gen_random_uuid()` (table rewrite) | Add nullable -> backfill in bounded batches -> add `NOT VALID` check -> validate -> set default for new writes |
| **Rename or drop a column/table** | `ALTER TABLE t RENAME COLUMN a TO b;` or `DROP COLUMN a;` in one PR | **Expand-Contract:** (1) add `b`, (2) dual-write `a` & `b`, (3) throttled backfill + diff check, (4) switch reads to `b`, (5) deploy code stopping reads/writes to `a`, (6) soak one release cycle, (7) `DROP COLUMN a` |
| **Change column type** | `ALTER COLUMN id TYPE BIGINT` (full rewrite + lock) | Add new typed column -> dual-write -> batched backfill -> swap reads -> drop old |

### Throttled Batched Backfills
Never run an unbounded `UPDATE huge_table SET ...` across millions of rows (causes dead-tuple bloat, replication lag, and lock exhaustion):
- Iterate by primary key range in bounded batches (`1,000-5,000` rows per transaction) with short sleeps (`50-200ms`) or replication-lag checks between batches.
- Make the backfill script **idempotent and resumable** (store cursor/checkpoint; re-running skips already-migrated rows).
- Verify parity (`COUNT(*)` where old != new == 0) before switching reads.

---

## 3. Query & Index Forensics (`EXPLAIN ANALYZE`)

Before shipping queries on tables expected to exceed 100K rows (check `docs/system-context.md` DB sizes):
1. Run `EXPLAIN (ANALYZE, BUFFERS)` against a **realistic seeded dataset** (skewed/Zipfian distribution, never a 10-row local dev table).
2. Inspect and eliminate:
   - Unexpected `Seq Scan` on large tables or `Filter:` discarding >90% of scanned rows.
   - `Sort Method: external merge Disk` (missing composite index matching `WHERE` equality -> `ORDER BY` -> range columns).
   - N+1 query loops inside ORM/endpoint handlers (verify exact SQL query count per request).
   - Unbounded `OFFSET` pagination (use keyset/cursor pagination `(created_at, id) < ($1, $2)`).
3. Monitor connection-pool saturation (`PgBouncer` transaction pooling, pool wait time, idle-in-transaction timeouts).

---

## 4. Data Privacy, Retention, Deletion & Anonymization

1. **Classify PII at schema creation:** Tag columns containing direct or indirect PII (`email`, `phone`, `ip_address`, `name`, `address`, billing tokens) in schema comments or a lightweight data catalog (`docs/data-classification.md`).
2. **Retention & Right-to-Erasure (GDPR / CCPA):**
   - Separate financial/legal audit ledgers (append-only, pseudonymized user reference) from mutable user profile PII so deleting a user account (`deleted_at` -> scheduled purge/crypto-shredding) satisfies erasure without breaking accounting integrity.
   - Enforce TTLs on high-volume ephemeral tables (sessions, webhook deliveries, idempotency keys, outbox rows) via scheduled partitioned drops (`DROP TABLE partition_YYYY_MM` beats massive `DELETE`).
3. **Staging, Local Dev & Digital Twins:**
   - **Never copy raw production databases to local machines, staging, or ephemeral `cloud-dev-env` sandboxes.**
   - Use deterministic synthetic factories or an automated PII-anonymization pipeline (salted irreversible hashes, fake names/emails, stripped tokens) with realistic row counts and key skew.
4. **Backup & Restore Drills:**
   - Enable Point-in-Time Recovery (PITR) for production databases and test restore-to-isolated-instance on a scheduled cadence (an untested backup is not a backup).
