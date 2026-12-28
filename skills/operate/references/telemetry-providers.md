# Production Telemetry, Logging & Provider Recipes

Load this reference under `operate` (`INSTRUMENT` or `MONITOR` mode) to wire production observability or poll live error/performance telemetry into Incident Reports.

---

## 1. Vendor-Neutral Foundation (OpenTelemetry + Structured Logs)

Every deployed service should ship these four defaults before adding vendor-specific dashboards:

1. **Single-line JSON logs** written to `stdout`/`stderr` (never local rotating files on ephemeral containers) with fixed fields:
   - `ts` (ISO-8601 UTC), `level`, `service`, `env`, `release` (`GIT_SHA`), `trace_id`, `span_id`, `request_id`, `route`, `status_code`, `duration_ms`, `error_code`, `msg`.
2. **OpenTelemetry (OTel) SDK** exporting traces and metrics via OTLP (`OTEL_EXPORTER_OTLP_ENDPOINT`) so backends remain swappable without rewriting app code.
3. **Mandatory PII & Secret Scrubbing:**
   - Redact headers (`authorization`, `cookie`, `x-api-key`, `set-cookie`), query tokens, passwords, payment fields, and raw user emails/SSNs at the logger/SDK boundary (`beforeSend` / log processor).
   - Never log full request bodies or database connection strings in production.
4. **Release & Commit Attribution:**
   - Inject `APP_RELEASE=$GITHUB_SHA` (or container digest) at build time and attach it to every log line, OTel `service.version` resource attribute, and error tracker release so spikes trace directly to a PR/commit.

---

## 2. Provider Wiring & Read-Only Query Recipes

Keep production monitoring scripts **strictly read-only**, **aggregate/redacted**, **keyless/ambient-auth**, and **offline-safe** (follow `task-as-code` patterns and register commands in `docs/system-context.md`).

### A. Sentry (Errors, Stack Traces, Performance Transactions)
- **App wiring:**
  - Initialize Sentry with `dsn`, `environment`, `release` (`GIT_SHA`), `tracesSampleRate` (start `0.05-0.2` in prod, `1.0` in staging), `sendDefaultPii: false`, and a `beforeSend` scrubber stripping tokens/PII.
  - Upload source maps in CI (`sentry-cli sourcemaps upload --release "$GITHUB_SHA"`) and delete `.map` files from public web artifacts.
  - Tag domain context (`tenant_tier`, `route`, `worker_queue`) as low-cardinality tags (never put unbounded user IDs in metric tag keys).
- **Read-only monitoring query (for `MONITOR` -> Incident Report):**
  ```bash
  # Query unresolved spikes or regressions in the last 24h via Sentry REST API (read-only token)
  curl -sf -H "Authorization: Bearer ${SENTRY_READ_TOKEN}" \
    "https://sentry.io/api/0/projects/${SENTRY_ORG}/${SENTRY_PROJECT}/issues/?query=is:unresolved+lastSeen:-24h&sort=freq&limit=20" \
    | jq '[.[] | {id, shortId, title, culprit, count, userCount, firstSeen, lastSeen, permalink}]'
  ```

### B. AWS CloudWatch (Logs Insights, Alarms, Metrics)
- **App wiring:**
  - Emit structured JSON to `stdout` (ECS/EKS/Lambda/App Runner auto-ships to CloudWatch Logs) or Embedded Metric Format (EMF) for zero-agent custom metrics.
  - Set explicit log retention (`retention_in_days = 30` or `90` in Terraform/OpenTofu) so log storage never grows unbounded.
  - Create CloudWatch Alarms on 5xx count/rate, ALB/API Gateway `TargetResponseTime` `p99`, SQS `ApproximateAgeOfOldestMessage`, and DLQ depth > 0.
- **Read-only monitoring query:**
  ```bash
  # List alarms currently in ALARM state
  aws cloudwatch describe-alarms --state-value ALARM \
    --query 'MetricAlarms[].{Name:AlarmName,Reason:StateReason,Updated:StateUpdatedTimestamp}' --output json

  # Run a bounded CloudWatch Logs Insights error aggregation query
  aws logs start-query \
    --log-group-name "/aws/service/${SERVICE_NAME}" \
    --start-time "$(date -u -d '1 hour ago' +%s)" \
    --end-time "$(date -u +%s)" \
    --query-string 'fields @timestamp, level, route, error_code, release, msg | filter level = "ERROR" | stats count() as hits by error_code, route, release | sort hits desc | limit 20'
  ```

### C. Google Cloud Logging, Monitoring & Error Reporting
- **App wiring:**
  - Emit structured JSON logs to `stdout` using `severity` (`INFO`, `WARNING`, `ERROR`, `CRITICAL`), `logging.googleapis.com/trace`, and `httpRequest` fields so Cloud Run / GKE / Cloud Functions parse severity and correlate traces automatically.
  - Include stack traces on `ERROR` logs (or `@google-cloud/error-reporting` / Sentry) so Cloud Error Reporting groups fingerprints automatically.
- **Read-only monitoring query:**
  ```bash
  # Fetch recent ERROR/CRITICAL entries (strictly bounded with --limit and field projection)
  gcloud logging read 'severity>=ERROR AND timestamp>="2026-01-01T00:00:00Z"' \
    --project="${PROJECT_ID}" --limit=50 --quiet \
    --format='json(timestamp,severity,resource.labels.service_name,jsonPayload.error_code,jsonPayload.route,jsonPayload.release,textPayload)'
  ```

### D. Datadog / OTel Backends (Grafana Cloud, Honeycomb, Axiom)
- **App wiring:**
  - Prefer OTLP export (`OTEL_EXPORTER_OTLP_ENDPOINT`) over proprietary SDK lock-in whenever the backend supports native OTLP ingest.
  - Inject `DD_VERSION` / `OTEL_RESOURCE_ATTRIBUTES="service.version=$GITHUB_SHA,deployment.environment=prod"` and correlate logs with `trace_id`/`span_id`.
- **Read-only monitoring query (Datadog monitors example):**
  ```bash
  curl -sf \
    -H "DD-API-KEY: ${DD_API_KEY}" -H "DD-APPLICATION-KEY: ${DD_APP_READ_KEY}" \
    "https://api.datadoghq.com/api/v1/monitor?group_states=alert,warn" \
    | jq '[.[] | {id, name, overall_state, tags, query}]'
  ```

---

## 3. Turning Raw Signals into an Incident Report

When `MONITOR` polls telemetry, do **not** paste raw log dumps into chat or PRs. Run noisy log aggregation inside a `ROLE: SCOUT` subagent (or read-only Python script) and emit:

1. **Fingerprint Table:** Top error codes / stack frames ranked by count, affected unique users/tenants (aggregate count only), `first_seen`, and `release` SHA.
2. **Performance Delta:** Baseline vs. current `p50`/`p95`/`p99` latency, 5xx %, and queue/DLQ lag grounded in `docs/system-context.md`.
3. **Commit Correlation:** `git log <last-good-sha>..<live-sha> --oneline` highlighting commits that touched the failing routes, schemas, or workers.
4. **Incident Report File:** Write `docs/incidents/INC-NNN-<slug>.md` (or `.audit/incident-<slug>.md` for early triage) from [`../templates/incident-report-template.md`](../templates/incident-report-template.md).
