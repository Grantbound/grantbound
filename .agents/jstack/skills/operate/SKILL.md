---
name: operate
description: >-
  Post-deploy production operations, telemetry, monitoring, and incident
  response skill with four modes: INSTRUMENT (vendor-neutral OpenTelemetry plus
  Sentry, AWS CloudWatch, GCP Cloud Logging/Monitoring, and Datadog wiring with
  release SHA tagging, PII scrubbing, and SLO alert rules), MONITOR (read-only
  telemetry polling that correlates error bursts and p95/p99 regressions to
  deployed commits and emits structured Incident Reports), TRIAGE (stabilize
  production via rollback, feature-flag kill switch, or traffic fence before
  debugging), and POSTMORTEM (blameless root-cause review feeding permanent
  lints, alerts, and regression tests via compound SHIFT-LEFT).
---

# Post-Deploy Production Operations (`operate`)

Shipping to production is half the loop. Wire telemetry before deploying, poll real error and latency signals safely, turn production anomalies into structured Incident Reports, stabilize fast, and shift every incident left into permanent checks.

| Mode | When to Use | Load Reference / Template |
|---|---|---|
| **`INSTRUMENT`** | Wiring structured logs, error tracking, metrics, traces, and SLO alerts during `implement` (`FEATURE` / `SCAFFOLD`) | [`references/telemetry-providers.md`](references/telemetry-providers.md), [`references/slos-and-progressive-delivery.md`](references/slos-and-progressive-delivery.md) |
| **`MONITOR`** | Checking post-deploy health, polling Sentry/CloudWatch/GCP/Datadog for error or latency regressions, and generating Incident Reports | [`references/telemetry-providers.md`](references/telemetry-providers.md), [`templates/incident-report-template.md`](templates/incident-report-template.md) |
| **`TRIAGE`** | Responding to an active outage, error spike, or latency degradation in staging/production | [`references/slos-and-progressive-delivery.md`](references/slos-and-progressive-delivery.md) |
| **`POSTMORTEM`** | Closing a SEV-1/SEV-2 incident and converting gaps into permanent lints, alerts, or tests | [`templates/incident-report-template.md`](templates/incident-report-template.md) |

---

## Mode 1: INSTRUMENT (Production Telemetry & Alerting by Default)

Read [`references/telemetry-providers.md`](references/telemetry-providers.md) before wiring or modifying production observability.

1. **Vendor-neutral foundation (OpenTelemetry + structured JSON logs):**
   - Emit single-line JSON logs with `timestamp`, `level`, `service`, `env`, `release` (`GIT_SHA`), `trace_id`, `request_id`, `route`/`operation`, `duration_ms`, and typed `error_code`.
   - Propagate W3C `traceparent` across HTTP, queues, and background workers so one user action links cleanly across services.
   - Expose `/health` (process alive, zero external calls) and `/ready` (critical DB/queue reachable with tight timeout).
2. **Error tracking & release attribution (Sentry, CloudWatch, GCP Error Reporting, Datadog):**
   - Tag every event with `release=<GIT_SHA>` and `environment=<prod|staging>` so error bursts map directly to the deploying commit.
   - Upload source maps / debug symbols during CI build, never in public runtime bundles.
   - **PII & secret scrubbing (mandatory):** Strip `Authorization`, `Cookie`, API keys, tokens, emails, and request bodies containing secrets via `beforeSend` / log processor hooks before telemetry leaves the process.
3. **Define SLIs, SLOs, and burn-rate alerts:**
   - Record latency (`p95`, `p99`), availability (5xx ratio), and freshness/queue-lag budgets in `docs/system-context.md` (see [`references/slos-and-progressive-delivery.md`](references/slos-and-progressive-delivery.md)).
   - Alert on **user-visible symptoms** (error-budget burn rate, sustained 5xx, dead-letter queue growth, p99 breach), not noisy single-host CPU spikes.
4. **AI I/O, confidence & user-outcome telemetry (AI-enabled products):**
   - Route every ML, LLM task, workflow, and agent step through a single logged wrapper emitting PII-scrubbed `ai_invocation_log` records (inputs, outputs, tool trajectory, `confidence: 0..1`, tier `L0–L4`, latency/cost) joined via `trace_id` to `user_outcome_event` records (`accepted`, `edited`, `rejected`, `abandoned`) and structured deterministic exceptions. See [`../llm-agent-architect/references/shift-left-and-distillation.md`](../llm-agent-architect/references/shift-left-and-distillation.md).

---

## Mode 2: MONITOR (Telemetry Polling -> Structured Incident Reports)

Turn live production error bursts, slow endpoints, or alarm triggers into grounded, developer-ready Incident Reports without touching production state.

1. **Enforce read-only telemetry guardrails:**
   - Build or run a reusable read-only CLI (`scripts/fetch_prod_stats.py` or `scripts/poll_telemetry.py` using [`../task-as-code/SKILL.md`](../task-as-code/SKILL.md) patterns) registered in `docs/system-context.md`.
   - Must be **strictly read-only**, **aggregate/redacted** (zero raw PII/user rows), **keyless/ambient-auth** (OIDC, `sentry-cli`, `aws`, `gcloud`, or read-only token env var), and **offline-safe** (never break local dev or PR CI).
   - Route huge raw log or trace dumps to a `ROLE: SCOUT` subagent so raw JSON never floods the main context window.
2. **Query & correlate against deployed commits:**
   - Pull new or spiked unresolved issues (Sentry), error log groups/alarms (CloudWatch / GCP Cloud Logging), or monitor triggers (Datadog) over the target window.
   - Group failures by normalized error fingerprint / stack top-frame and correlate `first_seen` / spike timestamp against deployed `GIT_SHA` releases (`git log --since=...`).
3. **Emit a structured Incident Report:**
   - Instantiate [`templates/incident-report-template.md`](templates/incident-report-template.md) at `docs/incidents/INC-NNN-<slug>.md` (or gitignored `.audit/incident-<slug>.md` during early triage).
   - Include: severity (`SEV-1`..`SEV-4`), customer impact, exact provider query/permalink, error count & affected endpoints/routes, p95/p99 delta, suspected release SHA/PR, top stack trace (redacted), and immediate containment options (rollback, feature-flag kill switch, or hotfix).
4. **Autonomous Error-to-Incident & Low-Confidence Analysis Job (Scheduled):**
   - Run a scheduled read-only job over deterministic exception logs and `ai_invocation_log` confidence drops.
   - Group recurring deterministic exceptions (count ≥ threshold or new fingerprint) and emit ready-to-triage Incident Reports or GitHub bug issues with reproduction context so coding agents can execute `playbooks/bug-fix.md` without waiting for manual ticket filing.
   - Route sustained low-confidence or high-override AI features to the HITL curation and shift-left distillation jobs (`../llm-agent-architect/references/shift-left-and-distillation.md`).

---

## Mode 3: TRIAGE (Stabilize First, Root-Cause Second)

Follow [`../jstack-mode/playbooks/incident-response.md`](../jstack-mode/playbooks/incident-response.md) during active production failures:

1. **Preserve evidence before restarting:** Capture active logs, stack traces, metrics snapshot, and currently live `GIT_SHA` before recycling containers or shifting traffic.
2. **Stabilize immediately (never debug live while users bleed):**
   - **Recent deploy correlation?** Roll back to the previous immutable revision/digest (`ALLOW_ROLLBACK=true` per `merge-and-deploy-safety.md`) or halt the canary rollout.
   - **Feature-flagged path?** Flip the OpenFeature kill switch immediately.
   - **External dependency or overload?** Shed non-critical traffic, open circuit breakers, or throttle offending callers.
   - Pause for explicit human approval before any irreversible production mutation (rollback, traffic cutover, DB kill) unless pre-authorized.
3. **Confirm recovery:** Verify 5xx rate, `/ready`, error-event ingress, and p95 latency return within SLO before moving to root-cause debugging (`../jstack-mode/playbooks/bug-fix.md`).

---

## Mode 4: POSTMORTEM (Blameless RCA -> Permanent Immunity)

Run after any `SEV-1` / `SEV-2` outage or customer-visible regression:

1. Complete the **Postmortem & Shift-Left** sections of `docs/incidents/INC-NNN-<slug>.md` using [`templates/incident-report-template.md`](templates/incident-report-template.md): factual UTC timeline, contributing factors (never blaming individuals), detection gap (why alerts caught or missed it), and mitigation gap (why rollback/containment took as long as it did).
2. Convert every preventive action item through [`../compound/SKILL.md`](../compound/SKILL.md) (`SHIFT-LEFT` / `CORRECT`):
   - Missing pre-merge guard -> type, custom lint, SQL migration check, or CI contract diff.
   - Missing test coverage -> behavior, property, or holdout regression test reproducing the exact prod trigger.
   - Late detection -> SLO burn-rate alert or Sentry/CloudWatch monitor rule.
   - Missing operational context -> update `docs/system-context.md` and runbooks.

---

## Bundled References & Templates

| Path | Purpose |
|---|---|
| [`references/telemetry-providers.md`](references/telemetry-providers.md) | OTel foundation + Sentry, AWS CloudWatch, GCP Cloud Logging/Monitoring, and Datadog wiring, PII scrubbing, and read-only query CLI patterns |
| [`references/slos-and-progressive-delivery.md`](references/slos-and-progressive-delivery.md) | SLI/SLO/error-budget templates, burn-rate alerting, canary/blue-green progressive rollout gates, and automated rollback triggers |
| [`templates/incident-report-template.md`](templates/incident-report-template.md) | Unified live Incident Report + Blameless Postmortem template wired to `compound` `SHIFT-LEFT` |
