# Incident Report & Postmortem: `INC-NNN` — [Short Descriptive Title]

- **Status:** `INVESTIGATING` | `MITIGATED` | `RESOLVED`
- **Severity:** `SEV-1` | `SEV-2` | `SEV-3` | `SEV-4`
- **Detected At (UTC):** `YYYY-MM-DD HH:MM UTC`
- **Mitigated At (UTC):** `YYYY-MM-DD HH:MM UTC` *(Time to Mitigate: Xm)*
- **Service / Environment:** `<service-name>` (`production` | `staging`)
- **Telemetry Source:** Sentry / CloudWatch / GCP Cloud Logging / Datadog *(link or exact read-only query)*
- **Suspected / Triggering Release:** `<GIT_SHA>` (PR `#NNN`) -> Rolled back / Fixed in `<GIT_SHA>`

---

## 1. Customer & System Impact
- **What broke for users:** [1-2 plain sentences]
- **Blast radius (measured):** [e.g., `12.4%` of `POST /api/checkout` requests returned HTTP `500` for `18 minutes`; ~`420` affected requests]
- **SLO / Error Budget Impact:** [e.g., Burned `14%` of 30-day availability error budget]

---

## 2. Observed Evidence (Redacted — Zero Raw PII/Secrets)
- **Top Error Fingerprint / Metric Anomaly:**
  - Error: `[ExceptionType: message]` at `path/to/file:line`
  - Latency / Error Delta: `p95 180ms -> 2,400ms`, `5xx 0.02% -> 12.4%`
- **Query / Command Used:**
  ```bash
  # Exact read-only command that surfaced this evidence
  ```

---

## 3. Immediate Containment & Mitigation
- **Action Taken:** [Rollback to immutable digest `...` | Disabled OpenFeature flag `...` | Traffic fence]
- **Verification of Recovery:** [`/ready` 200 OK, 5xx returned to `< 0.05%`, Sentry error rate `0/min` for 15m]

---

## 4. Root Cause (Blameless Mechanism)
- **One-line mechanism:** `Root cause: <X> because <Y>.`
- **Contributing Factors:**
  1. [Technical/architectural factor — e.g., missing timeout or lock timeout]
  2. [Verification gap — e.g., untested under multi-worker concurrency or empty-table staging DB]
  3. [Detection/mitigation gap — e.g., alert fired 12m late because threshold was absolute count]

---

## 5. Timeline (UTC)
| Time (UTC) | Event |
|---|---|
| `HH:MM` | Deploy `<GIT_SHA>` completed |
| `HH:MM` | Telemetry anomaly / alert fired (`<provider>`) |
| `HH:MM` | Containment executed (`<action>`) |
| `HH:MM` | SLOs confirmed healthy |

---

## 6. Shift-Left Action Items (`compound` `SHIFT-LEFT` / `CORRECT`)
Every preventive action item must target the highest enforceable tier (Architecture -> Types/Lint/CI -> Test/Alert -> Runbook last):

| Action | Tier (`Arch` / `Lint-CI` / `Test` / `Alert` / `Doc`) | Owner | Tracking Issue / PR | Status |
|---|---|---|---|---|
| [e.g., Add SQL `lock_timeout` linter rule in CI] | `Lint-CI` | `@owner` | `#NNN` | `OPEN` |
| [e.g., Add failing-first regression test for null webhook payload] | `Test` | `@owner` | `#NNN` | `OPEN` |
| [e.g., Add 5m/1h burn-rate alert on checkout 5xx] | `Alert` | `@owner` | `#NNN` | `OPEN` |
