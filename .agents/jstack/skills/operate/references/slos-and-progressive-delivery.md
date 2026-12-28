# SLOs, Error Budgets & Progressive Delivery Gates

Load this reference under `operate` (`INSTRUMENT` or `TRIAGE` mode) or `pr-delivery.md` (`deploy` phase) to define reliability targets, noise-free alerts, and safe rollout/rollback gates.

---

## 1. Service Level Indicators (SLIs) & Objectives (SLOs)

Record active SLOs in `docs/system-context.md` so both engineers and coding agents know the exact reliability bar. Pick **2-4 user-facing SLIs** per service:

| SLI Type | Definition Formula | Typical Starting SLO (Stage 1-2) |
|---|---|---|
| **Availability** | `1 - (5xx_responses / total_valid_requests)` | `99.9%` over rolling 30d (`43.2m` error budget) |
| **Latency** | `requests_under_threshold_ms / total_valid_requests` | `p95 < 300ms`, `p99 < 1000ms` |
| **Async Freshness** | `jobs_completed_within_sla / total_jobs_enqueued` | `99.5%` within `60s`, DLQ growth `== 0` |
| **Data Correctness** | `reconciled_records / total_records` (billing, webhooks, sync) | `100%` (zero silent drops) |

---

## 2. Multi-Window Burn-Rate Alerting (Stop Alert Fatigue)

Avoid paging on single-request blips or raw CPU percentages. Page on **error-budget burn rate** so alerts mean real user pain:

| Severity | Burn-Rate Window | Meaning | Action |
|---|---|---|---|
| **SEV-1 (Page Now)** | 2% of 30d budget burned in `1h` (AND confirmed over `5m` short window) | Fast outage; budget exhausts in <2 days | Immediate triage (`incident-response.md`) + rollback/kill switch |
| **SEV-2 (Urgent Ticket / Page)** | 5% of 30d budget burned in `6h` (AND confirmed over `30m` short window) | Elevated errors or severe latency regression | Investigate same day; freeze non-essential deploys |
| **SEV-3 (Next Business Day)** | 10% of 30d budget burned in `3d`, OR new unhandled exception class with low volume | Slow leak, edge-case bug, or approaching saturation | Generate Incident Report -> route to `bug-fix.md` / `compound` |
| **SEV-4 (Backlog)** | Minor warning, degraded non-critical telemetry, or approaching quota | No immediate user impact | Track in backlog; do not wake humans |

---

## 3. Progressive Delivery & Automated Rollback Gates

Pair trunk-only immutable deploys and monotonic SHA fencing (`skills/jstack-mode/references/merge-and-deploy-safety.md`) with staged traffic shifts for customer-facing services:

### Rollout Progression
1. **Canary (`5%` traffic, `5-10 min` soak):** Route 5% of live traffic (or internal/staff tenant ring) to the new immutable digest.
2. **Ramp (`25%` -> `50%`, `10-15 min` soak each):** Confirm zero new error fingerprints and stable tail latency.
3. **Full (`100%`):** Keep the previous immutable revision warm for fast traffic-split rollback during the soak window.

### Automatic Rollback / Halt Triggers
Abort the rollout and shift 100% of traffic back to `LAST_GOOD_DIGEST` immediately if any gate trips:
- `5xx` rate on canary exceeds `2x` baseline (or `> 1%` absolute over 3 consecutive minutes).
- `p95` or `p99` latency regresses `> 25%` over baseline (and crosses SLO budget).
- New unhandled exception fingerprint spikes in Sentry / CloudWatch / Cloud Error Reporting tied to `NEW_SHA`.
- `/ready` probes fail or crash-loop restarts (`OOMKilled`, `CrashLoopBackOff`) exceed threshold.

### Feature Flag Kill-Switch Rule
For risky business logic, billing paths, or third-party integrations:
- Wrap behind a runtime flag (prefer vendor-neutral OpenFeature SDK) so operators can disable the path in seconds **without** waiting for a CI rebuild.
- Verify the "flag OFF" fallback path works cleanly before launch and delete the flag once the rollout has been stable at 100% for one release cycle.
