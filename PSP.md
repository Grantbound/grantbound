# Grantbound Core — Product Strategy Philosophy (PSP)

> **For Coding Agents, Engineers & APMs**: Read Section 0 (Quick-Ref) first.
> Use this document to filter feature requests, avoid bandaids, enforce cross-language parity, and make In/Out decisions without guessing.
>
> **Last Updated**: 2026-12-27 | **Owner**: John Shearin | **Stage**: Stage 1 (Core Kernel v0.5–v0.7 Hardening, Dual TS + Python SDKs)
> **Epistemic Tags**: `[Validated]` = proven by shipped code/tests/benchmarks | `[Conviction / Bet]` = deliberate strategic bet | `[Hypothesis]` = unproven, test before heavy build | `[Invalidated]` = disproven.

---

## 0. Agent Quick-Reference (Read First)

- **North Star**: Provide the universal, zero-dependency permission table, policy evaluator, projection engine, and tamper-evident receipt kernel (`@grantbound/core` TypeScript + `grantbound` Python) so every traditional UI, generative UI, API, CLI, and MCP surface enforces identical fail-closed authorization. `[Conviction / Bet]`
- **Top Anti-Goals (Instant `REJECT`)**:
  1. NOT an agent orchestrator, model router, or workflow scheduler (those belong in `agent-harness` and `workforce`).
  2. NOT an authentication or identity provider (hosts supply verified `Subject` records; core enforces authorization, delegation, confirmation, and receipts).
  3. NOT a dependency-heavy framework (zero third-party runtime dependencies in both Node.js 22.5+ and Python 3.11+ packages).
- **Top Even-Over Trade-Offs**:
  - **Fail-closed determinism and byte-for-byte TS/Python parity** *even over* **single-language convenience shortcuts**.
  - **Zero runtime dependencies and SQLite/PostgreSQL portability** *even over* **bundling ORM, HTTP server, or UI framework integrations**.
  - **Declarative policies and obligation-only `policy.guardrail()`** *even over* **imperative host-side bypass hooks**.
- **Stop & Escalate If**: Adding any runtime dependency to `package.json` or `python/pyproject.toml`, weakening `denyByDefault()` / `denyOverrides` / Priority-50 guardrails, breaking TS/Python hash/token/SQL parity, or changing SQL schemas without an idempotent upgrade migration in `sql/`.

---

## 1. North Star & Working Backwards

- **Our Unfair Truth**: The future of software is a permissions table because agents, not humans, will drive data reads, writes, and delegations. Bolting prompt guardrails or ad-hoc middleware around an agent loop fails across multi-surface systems; permissions must be a first-class deterministic kernel shared across UIs, APIs, CLIs, and MCP. `[Conviction / Bet]`
- **3-Year Future Narrative**: Application teams model their own database schemas and business logic while handing every resource, capability, delegation, and regulatory boundary (such as HIPAA) to Grantbound Core. Whether a human clicks a button, a generative UI renders an `AuthorizedView`, a CLI invokes a capability, or a Python/TypeScript MCP server handles an agent call, the exact same policy rules, cryptographic confirmations, and SHA-256 hash-chained receipts govern execution.
- **The Moment of Magic**: Register a typed resource or capability -> attach declarative policies and Priority-50 guardrails -> call `prepare()` / `execute()` (or `mountMCP` / `bindWebMcpContext`) -> every surface automatically projects only allowed fields, blocks prompt-injected writes without human confirmation, and writes a verifiable hash-chained receipt readable from both TS and Python. `[Validated]`
- **North Star Outcome Metric**: Percentage of downstream surfaces (Web, GenUI, CLI, MCP, Python/TS services) governed by one shared Grantbound Core policy and receipt store with zero policy bypasses. | **Counter-Metrics**: Zero runtime dependencies, 100% TS/Python cryptographic & SQL parity test pass rate, zero ReDoS or confirmation-replay regressions.

---

## 2. Anti-Goals, Anti-Personas & Temptation Traps

- **What We Are NOT**:
  - **NOT an agent runtime or LLM SDK**: Teams ask to bundle LLM loops, retry queues, or tool calling harnesses inside core. We refuse to keep the authorization kernel small, auditable, and agent-neutral; use `@grantbound/agent-harness` or `@grantbound/workforce` instead.
  - **NOT an IdP / authn library**: Hosts ask for built-in OAuth, SAML, or password login inside core. We refuse so authentication stays cleanly separated from authorization (`Subject` is injected by the host).
  - **NOT a bloated plugin ecosystem with third-party runtime deps**: Adding `zod`, `ajv`, `pg`, or `express` as mandatory runtime deps breaks air-gapped and embedded portability. Core accepts thin adapter interfaces (`PostgresPersistence` client, stdlib `node:sqlite` / `sqlite3`).
- **Anti-Personas**: Teams wanting a quick prompt-only "AI safety wrapper" without typed capabilities, schemas, or explicit `denyByDefault()` posture.
- **Temptation Traps**:
  - Adding an `allowAll()` or `skipConfirmation` flag "just for tests or demos" -> leaks into production configs.
  - Shipping a TS-only feature without Python SDK parity and cross-language fixture verification -> fractures the shared SQLite/Postgres guarantee.
  - Letting `policy.guardrail()` ever return `allow` -> breaks the monotonicity guarantee that guardrails only narrow or escalate.
- **Non-Negotiable Guardrails**: Explicit `deny` overrides `allow` at any priority (`denyOverrides` default); confirmation hashes bind `{ capability, operation, input, policyVersion, subjectId, scope, purpose, requestId }`; receipt hash chains remain valid across eviction and tombstone scrubbing.

---

## 3. Users, Jobs-to-be-Done & Pains

- **Primary User**: Platform, backend, and AI-infrastructure engineers building agent-operated apps, MCP servers, or internal tools in TypeScript or Python who need provable least-privilege authorization and auditability. `[Conviction / Bet]`
- **Current Workarounds**: Scattered `if (user.role === 'admin')` checks in HTTP handlers, prompt instructions telling the model "do not delete production records", and unverified JSONL logs with no confirmation binding or rollback semantics. `[Validated]`
- **Jobs-to-be-Done**:
  - *Functional*: Define resources, capabilities, policies, delegations, and guardrails once and enforce them consistently across UI, API, CLI, and MCP. `[Validated]`
  - *Emotional*: Eliminate fear of prompt-injected data exfiltration or unauthorized mutations; feel confident auditing any past action cryptographically. `[Conviction / Bet]`
  - *Social*: Ship agentic features that pass enterprise security and compliance reviews on the first inspection. `[Hypothesis]`
- **Switching Forces**: Push: prompt-injection incidents and multi-surface policy drift | Pull: zero-dependency library with built-in SQLite/Postgres receipts and MCP 2025 + WebMCP support | Anxiety: migration effort from existing RBAC middleware | Habit: ad-hoc route middleware.

---

## 4. Even-Over Trade-Offs & Root-Cause Discipline

| Priority A (Wins) | Even Over Priority B (Sacrificed) | Practical Behavior | Tag |
| :--- | :--- | :--- | :--- |
| **Fail-closed security & determinism** | Permissive defaults or silent fallbacks | Reject corrupt JSON, invalid dates, unsafe regexes (ReDoS), unknown fields, and spoofed system priorities instead of coercing. | `[Validated]` |
| **TS + Python byte-for-byte parity** | Shipping fast in one SDK only | Every core runtime, persistence, MCP, WebMCP, or CLI behavior change updates both `src/` and `python/src/grantbound/` with parity tests. | `[Validated]` |
| **Zero runtime dependencies** | Convenience third-party packages | Use Node 22.5+ built-ins (`node:crypto`, `node:sqlite`) and Python 3.11+ stdlib (`sqlite3`, `hmac`, `hashlib`). | `[Validated]` |
| **Additive, idempotent SQL migrations** | Destructive schema rewrites | New columns/tables ship in `sql/00N_grantbound_vXX_upgrade.sql` and pass repeated idempotent application in CI. | `[Validated]` |

- **Abstraction Laddering Mandate**: Climb `Level 0 (Ask)` -> `Level 1 (Friction)` -> `Level 2 (Core Job)` -> `Level 3 (Systemic Resolution)` before adding flags or special-case options.
- **Bandaid Hall of Shame**:
  - Per-endpoint confirmation bypasses -> solve with scoped declarative policies and `approvalToken` / `actionToken` lifecycles.
  - Best-effort in-memory sequence counters -> solve with transactional `BEGIN IMMEDIATE` SQLite / Postgres atomic sequencing.
  - Regex allowlists without static complexity checks -> solve with core's static ReDoS validator and canonical AST conditions.

---

## 5. Concrete Taste & Interaction Standards

- **"This, Not That" Pairs**:
  - **THIS**: `denyByDefault({ persistence, confirmationKey })` with explicit typed `reasonCode`s — **NOT THAT**: opaque boolean `allowed: false` or permissive default-allow builders.
  - **THIS**: Thin stdlib adapters (`openNodeSqlite()`, `open_sqlite()`, `PostgresPersistence(client)`) — **NOT THAT**: hidden global connection pools or mandatory database drivers.
  - **THIS**: Deterministic canonical JSON + SHA-256 hash chain verifiable offline via SQL — **NOT THAT**: unverified log lines or mutable audit tables.
- **References**: Emulate SQLite's zero-dependency reliability and self-contained durability; avoid sprawling policy-engine DSLs that require external daemons for single-process apps.
- **Quantified Craft Bars**: Zero runtime dependencies (`dependencies` empty in both packages); `npm pack --dry-run` keeps `@grantbound/core` lean (~150 kB, shipping only `dist/src`, `sql`, docs); full TS + Python test suites run in seconds with zero external services required for unit tests.
- **Key Moment Targets**: First 60s: `npm i @grantbound/core` or `pip install grantbound` -> working `denyByDefault()` + `prepare()` + `execute()` in <30 lines | Error Recovery: structured `reasonCode` + `reverse()` atomic rollback.
- **API & Security Smell Tests (Stop-the-Line)**:
  - [ ] Adds a third-party runtime dependency to `package.json` or `python/pyproject.toml`
  - [ ] Changes `src/` authorization, receipt, or confirmation logic without matching `python/src/grantbound/` parity + tests
  - [ ] Introduces a fallback that returns `allow` on parse, hydration, or verification error
  - [ ] Modifies SQL schema without an idempotent `sql/00N_*_upgrade.sql` verified in Postgres CI

---

## 6. Triage Verdicts & Decision Precedents

Every incoming request receives one verdict:
`REJECT (Anti-Goal)` | `REFRAME (Bandaid -> Root Cause)` | `DEFER (Aligned, Not Now + Trigger)` | `ACCEPT & SHAPE (+ Constraints & Out-of-Scope)` | `NEEDS DISCOVERY (+ Test)`

### Precedent Log (Real Past Calls)

| ID | Ask / Situation | Verdict | Governing Rule / Precedent Takeaway |
| :--- | :--- | :--- | :--- |
| `PDR-001` | Escalate prompt-injected runs without allowing untrusted rules to widen access (`v0.5.0`) | `ACCEPT & SHAPE` | Added obligation-only `policy.guardrail()` (`effect: 'escalate'`) and `maxCustomPolicyPriority` so guardrails can only narrow/escalate, never grant. |
| `PDR-002` | Python consumers need identical enforcement without shelling out to Node (`d341484`) | `ACCEPT & SHAPE` | Shipped zero-dependency Python 3.11+ SDK with byte-for-byte canonical JSON, HMAC, hash-chain, and shared SQLite/Postgres schema parity. |
| `PDR-003` | Multi-process SQLite `gb_receipts.seq` collisions (`648b2c2`) and v0.7 hardening (`12a16f4`) | `REFRAME` | Replaced optimistic sequencing with `BEGIN IMMEDIATE` + retry and tightened schema/MCP/WebMCP/persistence boundaries across both SDKs simultaneously. |

---

## 7. Assumptions Register (Epistemic Tracker)

| ID | Claim | Status | Evidence / Falsification Test |
| :--- | :--- | :--- | :--- |
| `A-01` | TypeScript and Python services can safely share one SQLite/PostgreSQL Grantbound store without drift. | `[Validated]` | Cross-language parity tests in `python.yml` and `test/security-hardening-v07.test.ts` + `python/tests/test_security_hardening_v07.py`. |
| `A-02` | Zero runtime dependencies is a decisive adoption advantage for regulated and air-gapped teams. | `[Conviction / Bet]` | Falsified if enterprise adopters consistently demand bundled OIDC/ORM integrations inside `@grantbound/core` rather than host adapters. |
| `A-03` | MCP 2025 (`resources/prepare`, `tools/prepare`) and WebMCP bridges cover the dominant agent integration surfaces. | `[Hypothesis]` | Track inbound adapter requests (A2A, AG-UI, browser extensions) over the next 2 quarters before expanding core protocol surface. |
