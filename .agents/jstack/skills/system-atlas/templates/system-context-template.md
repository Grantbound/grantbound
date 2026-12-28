# System Context & Production Profile

> Keep this file concise (~60-80 lines). Store only high-leverage facts the source code alone cannot tell a coding agent: current user load, production runtime topology, scale budgets, and non-negotiable invariants. Pair with auto-generated `docs/code-map.md`.

## 1. Current Scale, Stage & Budgets

<!-- PROD-STATS:START -->
| Metric | Current Reality | 6-Month Target |
|---|---|---|
| **Architecture Stage** | Stage 0 (MVP) / Stage 1 (PMF) / Stage 2 (Growth) / Stage 3 (Scale) | `<target stage>` |
| **Active Users (DAU / MAU)** | `<e.g. 500 DAU / 3K MAU>` | `<e.g. 5K DAU>` |
| **Traffic (Avg / Peak RPS)** | `<e.g. 2 avg / 25 peak RPS>` | `<e.g. 200 peak RPS>` |
| **Primary Data Size** | `<e.g. 4 GB Postgres, 12M rows>` | `<e.g. 50 GB>` |
| **Latency Budget (p50 / p95 / p99)** | `<e.g. 40ms / 200ms / 500ms>` | `<target>` |
| **Availability SLO & Error Budget** | `<e.g. 99.9% / 30d (43.2m budget)>` | `<target>` |
| **Telemetry & Error Providers** | `<e.g. OTel + Sentry + CloudWatch / GCP Cloud Logging>` | `<target>` |
| **Monthly Infra & AI Budget** | `<e.g. $150/mo infra, $100/mo AI>` | `<target>` |
<!-- PROD-STATS:END -->

**Scale Rule for Agents:** Design and code for the **Current Reality** with 10x headroom. Do not add distributed queues, microservices, or caches for imaginary scale.

## 2. Production Runtime & Deployment Topology

List what actually runs in production (including worker and replica counts so locking, caching, and async choices stay safe):

| Service / Component | Runtime & Hosting | Replicas / Workers | State / External Connections |
|---|---|---|---|
| `<web-app>` | `<e.g. Static SPA on Cloud CDN>` | Edge cached | Calls `<api-service>` over HTTPS |
| `<api-service>` | `<e.g. FastAPI / Cloud Run>` | `<e.g. min 1, max 8, 2 Uvicorn workers each>` | Postgres primary, Redis, Stripe HTTPS |
| `<worker>` | `<e.g. Background container>` | `<e.g. 2 replicas>` | Pulls Pub/Sub, writes Postgres + DLQ |
| `<primary-db>` | `<e.g. Cloud SQL Postgres 16>` | Primary + automated backups | Row-Level Security (RLS) enabled |

**Multi-Process / Multi-Replica Warning:** Any service with `>1` worker or `>1` replica CANNOT rely on in-process memory caches or in-process `asyncio.Lock` / `threading.Lock` for cross-request correctness. Use Postgres row locks, advisory locks, or Redis lease + fencing tokens.

## 3. State Ownership & Non-Negotiable Invariants

- **Data ownership:** `<e.g. services/ledger owns ledger_entries; services/billing owns invoices; zero cross-module table writes.>`
- **Tenant & auth boundary:** `<e.g. Every query on customer tables must scope by tenant_id and pass RLS.>`
- **Idempotency & money safety:** `<e.g. All payment and webhook endpoints require an Idempotency-Key persisted in the same ACID transaction.>`
- **Zero-downtime deploy constraint:** `<e.g. Schema changes must be expand-contract / dual-write safe; CREATE INDEX must use CONCURRENTLY.>`

## 4. Live Telemetry, Incident Polling & Prod Stats Scripts (Optional)

If this repo has production observability (Sentry, CloudWatch, GCP Cloud Logging, Datadog) or a read-only replica, register reusable read-only CLI scripts here (built with `task-as-code` + `operate` `MONITOR` mode) so agents can pull live load, p95/p99, error spikes, replica counts, and table sizes on demand:

| Command | Returns (Aggregate-Only / Redacted) | Auth / Source |
|---|---|---|
| `<e.g. python3 -B scripts/fetch_prod_stats.py --window 7d>` | DAU/MAU, avg/peak RPS, p50/p95/p99, 5xx rate, active replicas | Ambient OIDC / `gcloud` / metrics API env var |
| `<e.g. python3 -B scripts/poll_telemetry.py --errors --since 24h>` | Top unresolved Sentry/CloudWatch/GCP error fingerprints & release SHAs for Incident Reports | Read-only provider token / ambient CLI auth |
| `<e.g. python3 -B scripts/fetch_prod_stats.py --db-sizes>` | Top table row estimates (`pg_stat_user_tables`) & GB sizes | Read-only replica env var |
| `<e.g. python3 -B scripts/fetch_prod_stats.py --update docs/system-context.md>` | Refreshes only the `PROD-STATS` table above atomically | Run on a cadence (e.g. weekly), not on every feature PR |

**Telemetry Script Guardrails:**
- **Read-only & zero PII:** Query aggregate metrics APIs or DB catalog stats only; never query user rows or mutate prod state.
- **Keyless & offline-safe:** Never commit tokens; if prod credentials are absent, exit cleanly with a short notice so local dev and PR CI stay green.
- **Clean PR diffs:** Run to stdout on demand for architecture, indexing, or performance decisions; commit `--update` refreshes only intentionally.

## 5. Pointers for Coding Agents

- **Auto-generated Code Map:** `docs/code-map.md` (regenerate via `python3 -B skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md`)
- **Product Strategy:** `PSP.md` (or `docs/psp/INDEX.md`)
- **Active ADRs:** `docs/architecture/decisions/` (or `docs/adr/`)
- **Visual Human Cockpit:** `docs/factory-cockpit.html`
