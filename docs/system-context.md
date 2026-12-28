# System Context & Production Profile — Grantbound Core

> Concise operational profile (~65 lines) for coding agents. Pair with auto-generated `docs/code-map.md` and `PSP.md`.

## 1. Current Scale, Stage & Budgets

<!-- PROD-STATS:START -->
| Metric | Current Reality | 6-Month Target |
|---|---|---|
| **Architecture Stage** | Stage 1 (Dual-language OSS library + CLI, v0.5–v0.7 hardening) | Stage 2 (Multi-host enterprise adoption) |
| **Active Users (DAU / MAU)** | Library/SDK consumers (`@grantbound/core` npm, `grantbound` PyPI, downstream `agent-harness` & `workforce`); no hosted multi-tenant SaaS | Broad OSS + enterprise SDK installs |
| **Traffic (Avg / Peak RPS)** | In-process library calls inside host runtimes (zero hosted API servers) | Sub-millisecond in-process policy evaluation |
| **Primary Data Size** | Host-owned SQLite (`node:sqlite` / `sqlite3`) or PostgreSQL 16 (`sql/001`–`005`) | Multi-million receipt chains per host DB |
| **Latency Budget (p50 / p95 / p99)** | <1ms in-memory `authorizeSync`; single-tx SQLite/Postgres persistence | Maintain sub-ms authorization hot path |
| **Availability SLO & Error Budget** | N/A (embedded SDK; governed by CI release gates & zero-regression parity) | 100% deterministic TS/Python parity CI |
| **Telemetry & Error Providers** | None (library emits structured receipts via `ReceiptSink`; zero telemetry) | Host-plugged OTel / SIEM sinks only |
| **Monthly Infra & AI Budget** | $0 hosted runtime (GitHub Actions CI + npm/PyPI Trusted Publishing) | $0 hosted runtime |
<!-- PROD-STATS:END -->

**Scale Rule for Agents:** Optimize for deterministic correctness, zero runtime dependencies, and multi-process database safety (`BEGIN IMMEDIATE` in SQLite, atomic SQL transactions in PostgreSQL). Never introduce background daemons, telemetry beacons, or hosted service dependencies.

## 2. Runtime & Packaging Topology

| Artifact / Surface | Runtime & Distribution | Concurrency / Multi-Process Model | State / External Connections |
|---|---|---|---|
| `@grantbound/core` (TS) | Node.js >= 22.5 ESM (`dist/src/`, `bin/grantbound.js`) via npm & GitHub Releases | Embedded in single-node or multi-replica host services | Optional `openNodeSqlite()` (`node:sqlite`) or host `PostgresPersistence` client |
| `grantbound` (Python) | Python >= 3.11 (`python/src/grantbound/`, `grantbound-core` CLI) via PyPI | Embedded in Python host apps / MCP servers | Optional `open_sqlite()` (`sqlite3`) or host `PostgresPersistence` client |
| `sql/` migrations | PostgreSQL 16 (`001` initial + `002`–`005` idempotent upgrades) | Shared concurrently across TS and Python hosts | Enforces unique `gb_receipts.seq`, hash chain, and atomic reversal flags |
| `examples/` & `docs/` | Local demo hosts (Meridian, Clearline, Keel) & Docusaurus docs site | Dev/demo only (not shipped in npm/PyPI packages) | Local `sql.js` / SQLite demo DBs |

**Multi-Process / Multi-Replica Warning:** Host applications (such as `workforce` or clustered MCP servers) run multiple Node/Python processes against the **same** SQLite or PostgreSQL database. Never rely on in-process counters or memory-only caches for receipt `seq`, confirmation single-use (`jti` / `inputHash`), action token consumption, or atomic `reverse()`. Always enforce atomicity in the database transaction (`BEGIN IMMEDIATE` + retry on SQLite; atomic SQL `UPDATE ... WHERE` / constraints on PostgreSQL).

## 3. State Ownership & Non-Negotiable Invariants

- **Zero runtime dependencies:** `package.json` and `python/pyproject.toml` must keep runtime `dependencies` empty.
- **Cross-language cryptographic parity:** Canonical JSON, HMAC confirmation/approval tokens, and SHA-256 receipt chains (`prev_hash` -> `event_hash`) must match byte-for-byte between `src/` and `python/src/grantbound/`.
- **Non-widening guardrails:** `policy.guardrail()` (`effect: 'escalate'`) and `maxCustomPolicyPriority` must never grant access or override an explicit `deny`.
- **Idempotent additive SQL:** Every schema change must ship in `sql/00N_grantbound_vXX_upgrade.sql` and pass repeated re-application in `.github/workflows/package.yml`.

## 4. Live Telemetry & Prod Stats Scripts

Not applicable (embedded zero-dependency SDK with no hosted production infrastructure).

## 5. Pointers for Coding Agents

- **Auto-generated Code Map:** `docs/code-map.md` (regenerate via `python3 -B .agents/jstack/skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md`)
- **Product Strategy:** `PSP.md`
- **Core Architecture & Data Model:** `docs/docs/architecture/data-model.md`, `docs/docs/architecture/source-architecture.md`
- **Visual Human Cockpit:** `docs/factory-cockpit.html`
