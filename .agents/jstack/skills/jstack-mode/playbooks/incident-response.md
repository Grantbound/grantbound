# Playbook: Production Incident Response & Postmortem

**Stabilize production first, capture immutable evidence before restarting, generate a grounded Incident Report from live telemetry (Sentry, CloudWatch, GCP Cloud Logging, Datadog, OTel), root-cause cleanly, and shift every gap left into permanent checks.**

1. **Assess & Preserve Evidence (Read-Only First):**
   - Read `docs/system-context.md` for SLOs, replica/worker topology, live telemetry providers, and registered read-only health/log query scripts.
   - Query live error spikes, failing routes, and p95/p99 latency anomalies via `../../operate/SKILL.md` (`MONITOR` mode; route large raw log/trace dumps to a `ROLE: SCOUT` subagent so raw logs never flood the main context).
   - Capture the currently live deployed `GIT_SHA`, recent deploy history (`git log`), active error fingerprints, and metrics snapshot **before** restarting pods or clearing queues.
2. **Draft Live Incident Report (`docs/incidents/INC-NNN-<slug>.md` or `.audit/incident-<slug>.md`):**
   - Instantiate `../../operate/templates/incident-report-template.md` with severity (`SEV-1`..`SEV-4`), measured customer impact, redacted stack trace/query evidence, and suspected release SHA/PR.
3. **Stabilize Production (Human-Gated Irreversible Action):**
   - Follow `../../operate/SKILL.md` (`TRIAGE` mode): prefer the fastest reversible containment — rollback to the previous immutable revision (`ALLOW_ROLLBACK=true` per `references/merge-and-deploy-safety.md`), halt canary rollout, toggle an OpenFeature kill switch, or fence/throttle offending traffic.
   - **Pause at Human Interrupt Gate** before executing any production mutation (rollback, traffic shift, flag flip, DB query kill) unless explicitly pre-authorized.
   - Confirm recovery on real telemetry (`/ready`, 5xx rate, error ingress, p95 latency back inside SLO).
4. **Root-Cause & Fix Permanently:**
   - Hand off to `playbooks/bug-fix.md` (`Root cause: <X> because <Y>`, failing-first behavior test, root-cause fix, live proof).
5. **Blameless Postmortem & Shift-Left Immunity:**
   - Complete Sections 4-6 of `docs/incidents/INC-NNN-<slug>.md` (`../../operate/SKILL.md` `POSTMORTEM` mode).
   - Run `../../compound/SKILL.md` (`SHIFT-LEFT` / `CORRECT`) to convert the detection, prevention, and migration gaps into permanent types, custom lints, CI checks, burn-rate alerts, or regression tests (and update `docs/system-context.md` if operational reality changed).

**Reply:** Incident Report path, severity & customer impact, containment status (or proposed rollback waiting for human approval), confirmed root cause, and prioritized Shift-Left action items.
