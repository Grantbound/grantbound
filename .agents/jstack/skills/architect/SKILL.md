---
name: architect
description: >-
  Two-tier software architecture skill covering both MICRO (code-level types,
  signatures, module boundaries, single state owner before writing code) and
  SYSTEM (Stage 0–3 evolution, Type 1/Type 2 decisions, database/service/cross-cutting
  decision trees, ADRs, scalability, security-by-design, extensibility, and
  anti-patterns). Use whenever designing code boundaries across functions,
  scaffolding projects, making monolith-vs-microservices or DB choices, writing
  ADRs or design docs, or reviewing architecture before committing to a shape.
---

# Software Architect (`architect`)

Choose the right scope before writing code or locking in a shape:

1. **`MICRO` Mode (Code & Module Boundaries)** — Use before writing any code that crosses a function or module boundary.
2. **`SYSTEM` Mode (Service, Data, Infra & ADRs)** — Use when starting a new app/service, making Type 1 (hard-to-reverse) decisions, designing data models/APIs/auth, scaling, or authoring Architecture Design Docs & ADRs.

If a repo has `docs/psp/` (or `PSP.md`), `docs/system-context.md`, or `docs/code-map.md`, read them first (and run any read-only live telemetry script listed in `docs/system-context.md` when making scaling, caching, or DB choices) so architectural choices serve real product strategy, current user load, production worker/replica topology, and existing module boundaries rather than speculative scale.

---

## Mode 1: MICRO (Code & Module Boundaries)

Before writing code that crosses a function or module boundary:

1. **Trace every affected system** (callers, state owners, wire/DB formats, tests).
2. **Name the data shape and organizing structure first** (state machine over scattered booleans, typed model or discriminated union over repeated shape assumptions, table/registry over branching, pure domain core with thin boundary adapters).
3. **Sketch two distinct shapes** (types, signatures, module boundaries) and pick the one where:
   - Each piece of state has **one owner**
   - Each task has **one supported way** to do it
   - Callers need to know the **least**
4. **Redesign instead of patching** when workarounds repeat (`redesign-from-first-principles`).
5. **Escalate large or contested shapes** to `orchestrate` (`ARENA` mode) rather than sketching alone.

---

## Mode 2: SYSTEM (System Design, Stage Evolution & ADRs)

### The 10 Laws of Lasting Architecture

1. **Complexity Is the Enemy — Earn Every Abstraction.** A modular monolith beats a poorly understood distributed system. Apply the Rule of Three before abstracting.
2. **Design for Change, Not Prediction.** Clear module boundaries, inward-pointing dependencies, and small blast radii beat speculative plugin layers.
3. **Start Right-Sized, Not Over-Sized.** Architect for current scale with 10x headroom and extraction seams, not 10M-user speculation.
4. **Security Is Architecture, Not a Feature.** Enforce authn/authz, least privilege, OIDC workload identity, and input validation at boundaries from day one.
5. **Data Outlives Code.** Invest disproportionate rigor in schemas, ownership, access patterns, and reversible/dual-write migrations.
6. **Interfaces Are Forever.** Version public APIs, make additive changes, deprecate gracefully.
7. **Observe Everything, Trust Nothing.** Structured JSON logs, OpenTelemetry traces/metrics, and `/health` + `/ready` endpoints from day one ("how will I debug this at 3am?").
8. **Failure Is a Feature.** Timeouts on every network call, idempotency keys, circuit breakers, bulkheads, graceful degradation, and fail-closed error handling.
9. **Performance Is a Constraint, Not an Afterthought.** Define p50/p95/p99 latency budgets and query/payload ceilings upfront.
10. **Document Decisions, Not Just Code.** Record every Type 1 decision in an ADR (`docs/architecture/decisions/ADR-NNN.md`) at decision time.

### Architecture Decision Framework

1. **Clarify real constraints:** Scale (now / 6m / 2y), team size & skills, timeline, budget, compliance/data residency, existing ecosystem.
2. **Classify the door:**
   - **Type 1 (One-way door — hard to reverse):** Primary DB, core language/runtime, service boundaries, auth/tenancy model → spend serious rigor, consider `orchestrate` (`ARENA`), write an ADR.
   - **Type 2 (Two-way door — easy to reverse):** Cache choice, logging library, UI package → decide fast and move on.
3. **Evaluate trade-offs:** Complexity cost, operational cost, scaling ceiling, security posture, extensibility, team capability.
4. **Record the ADR:** Run `python3 scripts/generate_adr.py` or instantiate [`templates/adr-template.md`](templates/adr-template.md).

### Stage-Based Architecture Guide

| Stage | Users / Scale | Default Architecture | Key Priorities | Do NOT Do |
|---|---|---|---|---|
| **Stage 0: MVP** | 0–1K | **Modular Monolith** (strict domain modules, single PostgreSQL DB, each module owns its tables) | Boring stack, CI/CD, structured logs, `/health`+`/ready`, clean schema & auth foundation | Microservices, custom "platform", skipping auth |
| **Stage 1: PMF** | 1K–100K | **Modular Monolith + Strategic Services** | Query optimization & indexes → Valkey/Redis cache → PgBouncer → read replicas → async jobs/durable execution (Temporal/Restate) → CDN | Premature K8s or extracting services just because the monolith "feels big" |
| **Stage 2: Growth** | 100K–10M | **Service-Oriented + Event-Driven** | Extract only proven independent-scaling domains; API Gateway; Transactional Outbox/CDC; CQRS for read-heavy domains; OpenTelemetry; IaC (Terraform/OpenTofu) | Nano-services, skipping contract tests, unverified eventual consistency |
| **Stage 3: Mass Scale** | 10M+ | **Platform / Cell-Based Architecture** | Cell isolation, edge compute, polyglot persistence, L1/L2/CDN caching, load shedding, chaos testing, golden paths | Unbounded blast radius, unattributed cloud/AI spend |

### Quick-Reference Decision Trees

- **Microservices?** Team < 20 → Modular Monolith. Extract *only* domains with proven independent scaling/deploy/team needs and ops maturity.
- **Database?** Default to **PostgreSQL** (covers relational + JSONB + FTS + `pgvector` through Stage 2). Pair with **Valkey/Redis** for caching/ephemeral state. Add ClickHouse/DuckDB/Iceberg for OLAP, SQLite/Turso/D1 for edge/local-first, Qdrant/Turbopuffer only past millions of vectors.
- **Cross-Cutting Defaults:**
  - AuthN: OAuth 2.1 + OIDC + Passkeys/WebAuthn
  - AuthZ: OPA/Cedar (ABAC) or OpenFGA/SpiceDB (ReBAC)
  - Feature Flags: OpenFeature SDK (separate deploy from release)
  - AI/LLM Calls: Central AI Gateway (routing, caching, spend caps, OTel GenAI)
  - Secrets: Vault/OpenBao or cloud KMS + OIDC workload identity
  - Observability: OpenTelemetry (traces, metrics, structured logs)

### Language-Agnostic Scaffolding Rules

1. **Pure domain core:** `domain/` has zero framework dependencies and tests without spinning up servers or DBs.
2. **Dependencies point inward:** `api/` → `domain/` ← `data/` (dependency inversion).
3. **Strict table ownership:** Modules communicate through interfaces, never direct cross-module table queries.
4. **Operational readiness from day one:** `/health`, `/ready`, externalized config (`.env.example`), `docker-compose.yml` or `cloud-dev-env` IaC, and `docs/architecture/decisions/`.

---

## Bundled References, Templates & Scripts

Load on demand when working on the matching concern:

| Path | Purpose |
|------|---------|
| [`references/patterns.md`](references/patterns.md) | Modular monolith, microservices, event-driven, CQRS, durable execution, AI-native & local-first patterns |
| [`references/security.md`](references/security.md) | Security-by-design, Zero Trust, ReBAC, supply chain, agentic threat modeling |
| [`references/scaling.md`](references/scaling.md) | Database scaling ladder, caching hierarchy, Core Web Vitals, observability |
| [`references/extensibility.md`](references/extensibility.md) | Plugin/WASM/MCP extension points, API versioning, additive schema evolution |
| [`references/data-lifecycle.md`](references/data-lifecycle.md) | Schema ownership, zero-downtime expand-contract migrations, lock safety, throttled backfills, `EXPLAIN ANALYZE` forensics, PII/retention/anonymization |
| [`references/api-contracts.md`](references/api-contracts.md) | Schema-first OpenAPI/Protobuf/GraphQL/webhook contracts, breaking-change CI diffing (`oasdiff`/`buf`), `Deprecation`/`Sunset` policy, contract testing |
| [`references/anti-patterns.md`](references/anti-patterns.md) | 20 expensive architectural mistakes and fixes |
| [`references/anti-patterns-deep-dive.md`](references/anti-patterns-deep-dive.md) | Engineering anti-patterns (Big Rewrite, Premature Abstraction, Tight Coupling, YAGNI) with remediations |
| [`references/system-design-checklist.md`](references/system-design-checklist.md) | Pre-design, pre-ship, and operational readiness checklists (Strangler Fig, Dual-Write, Canary/Blue-Green) |
| [`templates/adr-template.md`](templates/adr-template.md) | Standard Architecture Decision Record template |
| [`scripts/generate_adr.py`](scripts/generate_adr.py) | CLI helper generating pre-filled ADRs (`python3 scripts/generate_adr.py --help`) |
