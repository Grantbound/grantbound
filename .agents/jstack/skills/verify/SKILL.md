---
name: verify
description: >-
  End-to-end verification, testing, and empirical proof skill with eight modes:
  CREATE-HARNESS (generate a project-local verify-<app> skill and user-POV
  feature map for any language or platform), MAINTAIN-HARNESS (anti-drift audit
  and live re-verification of an existing verify-<app> skill), TDD (pragmatic
  bug-fix TDD plus property-based, mutation, and deterministic simulation /
  shadow-traffic testing), BENCHMARK (7-question scientific vetting of any
  measured speedup, latency, or eval number), HOLDOUT-SCENARIOS (independent
  behavioral scenario evaluation against the running app or Digital Twins),
  SWARM-QA (headless adversarial bot fuzzing/griefing with deterministic
  replay), REPO-EVAL (lightweight repo-specific & personal transcript eval
  suite grading models, prompts, and skills against real historical tickets),
  and LOAD-TEST (open-loop baseline, ramp/breakpoint, spike, and soak load
  testing grounded in docs/system-context.md against isolated sandboxes and
  Digital Twins using k6 or Locust).
---

# Verify (`verify`)

Compilation, typechecks, lint, and self-reports are never proof that software works. Use the matching mode to prove real observable behavior (preferring deterministic, property-based, formal, and runtime proofs over non-executing LLM code-review chatter):

| Mode | When to Use |
|---|---|
| **`CREATE-HARNESS`** | Repo has no scripted way for agents to drive the real app and capture proof |
| **`MAINTAIN-HARNESS`** | Existing `verify-<app>` skill or feature map has drifted from the app |
| **`TDD`** | Fixing a bug or hardening invariants with behavior, property, mutation, or DST/shadow checks |
| **`BENCHMARK`** | Vetting any measured speedup, regression, throughput, latency, or eval number |
| **`HOLDOUT-SCENARIOS`** | Evaluating a built feature/slice independently against holdout user stories (`scenarios/`) |
| **`SWARM-QA`** | Unleashing headless agents/bots to fuzz, stress, and break user flows until invariants fail |
| **`REPO-EVAL`** | Grading frontier models, prompts, or skills on 5-10 real tickets & past failure transcripts from this repo |
| **`LOAD-TEST`** | Proving RPS headroom, p95/p99 latency, and leak/pool stability via open-loop baseline, ramp, spike, or soak tests (`k6` / `Locust`) |

---

## Mode 1: CREATE-HARNESS (Generate Project-Local `verify-<app>`)

Generate a self-contained project-local skill at `.agents/skills/verify-<app>/` (or the repo's configured skill path — see `docs/harness/`) that cold-start agents can run mid-task.

### 1. Interview the Repo, Not the User
Answer from the codebase first; ask the user only what cannot be observed:
- **Surface:** Web UI, CLI/TUI, API/service, desktop, mobile, or library.
- **Run:** Exact documented dev command, ports, env vars, DB migrations, seed data, auth. Fix broken startup first — never write a harness against a broken base.
- **Drive:** Prefer existing harnesses first (Playwright, Cypress, expect/PTY, `curl`, API tests). Otherwise pick a portable recipe: Playwright/CDP for web/Electron, `tmux`/PTY for CLI/TUI, HTTP client for APIs.
- **Observe:** Screenshots, terminal transcripts, HTTP payloads, DB state, logs, exit codes.
- **Isolate:** Can two instances run side by side (ports, data dirs, profiles)? If not, state the refusal rule explicitly so agents never corrupt a shared session.

### 2. Generate `verify-<app>/SKILL.md`
Include valid YAML frontmatter (`name: verify-<app>`) and six grounded sections (zero placeholders):
- **Launch:** Exact startup command from an empty data dir (including migrations & seed data), real usability readiness check (not just port open), and teardown.
- **Doctor:** One read-only health check answering *"is this instance worth driving?"* (process alive, right build/version, port owned by us, auth/seed valid).
- **Drive:** Real selectors/commands from this repo (prefer ARIA roles/labels, `data-testid`, route paths, or CLI flags over fragile coordinates).
- **Evidence:** What artifacts prove behavior and where they are saved. Exercise real user paths (never test-only internal setters), verify side effects (DB rows, files, events) alongside visible output, and verify what any `--dry-run` actually skips.
- **Cleanup:** Tear down only processes/instances you started (never `killall` by generic process name). **Proof artifacts MUST survive cleanup.**
- **Helpers:** Make bundled scripts executable and show exact invocations.

### 3. Seed the User-POV Feature Map
Create `verify-<app>/features/README.md` plus 3–5 core feature files modeled on [`references/feature-map-example/`](references/feature-map-example/). Every feature file uses four H2 headings:
`Sub-features` · `How to get to it (user POV)` · `Driving it with <harness>` · `Gotchas`.
Never weaken a journey when seed data lacks a precondition — report the failure and record it in `Gotchas`.

### 4. Prove the Generated Harness End-to-End
Run it cold once: **Launch → Doctor → Drive 1 mapped feature → Capture evidence → Cleanup → Confirm evidence survived cleanup**. Fix every failure and clean up after failed attempts. If proven in a stand-in environment (container vs. fresh VM), list every unverified setup gap explicitly.

---

## Mode 2: MAINTAIN-HARNESS (Anti-Drift Upkeep)

Keep an existing `verify-<app>` skill honest without editing product code (edit scope is strictly the `verify-<app>` directory).

1. **Locate & check index hygiene:** Confirm `features/README.md` matches actual feature files.
2. **Source check (main agent by default):** On small/medium repos (<=5 feature files), trace source entry points directly in the main agent. Only fan out read-only `ROLE: SCOUT` subagents (zero repo writes) on large multi-surface repos to flag drift and propose 1 concrete live recipe. Also sweep recent git churn for unmapped user-facing surfaces.
3. **Single live pass (coordinator-owned):** Run Launch → Doctor → drive every affected feature serially (or per-session per Launch rules) → verify proof survives cleanup with zero leaked processes/ports. Mark genuinely unreachable features `verified-unreachable` with exact missing prereqs.
4. **Triage & emit outcome:** Separate doc drift (fix in PR), harness gap (fix or report), and real product bugs (report separately; never fix product code in the upkeep PR). Report outcome: `clean` (no PR), `changed` (1 PR), or `blocked`.

---

## Mode 3: TDD (Pragmatic Bug-Fix & Invariant Testing)

Prefer **no new test over a fragile/implementation-coupled test**.

1. Understand the bug or invariant and find the narrowest existing test file.
2. Write a **behavior-focused** failing test (asserting observables users/callers see — passes the two-mutation test: breaks when behavior breaks, survives internal refactors). When touching published APIs or webhooks, also run contract compatibility and schema conformance checks (`../architect/references/api-contracts.md`).
3. Run the test and confirm it fails for the **exact intended reason**.
4. Implement the smallest root-cause fix (`fix-root-causes`).
5. Rerun and report concrete before/after output.
6. **Hardening critical logic (parsers, state machines, auth, billing, concurrency, major rewrites):** Prefer **property-based testing** (`Hypothesis` for Python, `fast-check` for JS/TS) over piling up brittle example unit tests — properties check invariants across generated inputs and survive refactors. Pair with periodic **mutation testing** (`mutmut`, `Stryker`) to confirm tests catch broken logic, and for stateful/distributed services or language rewrites, verify with **Deterministic Simulation Testing (DST)** (seeded clocks/RNG/fault injection) or **shadow traffic** comparing old vs. new outputs on real anonymized payloads.
7. If a unit test requires brittle mocking or heavy infra, skip forcing a bad test and prove the fix via a targeted repro script or `verify-<app>` live run.

---

## Mode 4: BENCHMARK (7-Question Scientific Vetting)

Use before reporting or acting on any measured speedup, regression, throughput, latency, or eval result.
- **Pre-register first:** Write the claim sentence, decision threshold, and noise floor before running. Check host load (`uptime`, `nproc`); interleave A/B runs if noisy.
- **1-run ballpark escape hatch:** Valid *only* for rough exploration (never for choosing between options) — must still check Q4 and Q7.

Vet all 7 questions:
1. **Why not double?** Profile one un-reported run (`perf`, `py-spy`, `node --cpu-prof`, `pidstat`, `strace -c`) to name the actual limiter — never guess from reading code. Check whether the load generator is the bottleneck.
2. **Was it tuned?** Confirm production builds, pools, indexes, and flags on *both* sides (never compare a tuned candidate against an untuned default).
3. **Did it break physical/Amdahl limits?** Sanity-check arithmetic against bandwidth, latency floor, and Amdahl's law.
4. **Did it error?** Verify error counts, fast rejections, and retry storms did not disguise themselves as speed.
5. **Does it reproduce?** Run ≥5 alternating A/B trials; report run count, median, and spread (range/IQR). Stop if spread exceeds the claimed effect.
6. **Does it matter?** Express the change as share of end-to-end user/system latency or cost.
7. **Did it even happen?** Rule out dead-code elimination, lazy/unawaited work, warm cache cheating, or skipped payloads.

**Verdict:** Strictly `faster`, `slower`, `no measurable difference`, or `inconclusive` (mandatory `inconclusive` if the limiter is unknown, one side was untuned, or Q4/Q7 went unchecked).

---

## Mode 5: HOLDOUT-SCENARIOS (Independent Behavioral Satisfaction Eval)

Inspired by StrongDM Software Factory scenario testing: prevent agents from gaming self-written tests ("Failure Mode #3: passes weak CI while functionally wrong").

1. **Independence rule:** Run in a fresh `ROLE: SCOUT` verifier subagent or separate session that **did not author the implementation** (zero main-repo writes). Read the holdout scenarios (`scenarios/<slice>.md` or external scenario store) plus the running app / `verify-<app>` harness / Digital Twin endpoints.
2. **Execute real end-to-end trajectories:** Drive every scenario through the real user surface (UI via Playwright/CDP, CLI via PTY, or HTTP API), testing both happy paths and failure/abuse cases. Verify persisted side effects (DB, files, queues, twin state) and PSP taste/latency bars.
3. **Compute empirical satisfaction:**
   - For deterministic scenarios: `passed / total` with exact failing trajectory evidence.
   - For agentic/non-deterministic features: run `k ≥ 3` trajectories per scenario and report **satisfaction rate** (`satisfied_trajectories / total_trajectories`, `pass^k` consistency) plus failure modes.
4. **Gate rule:** Never edit application code or weaken scenarios to force a pass. Return a clean verdict (`VERIFIED` | `FAILED` | `BLOCKED`), per-scenario trajectory receipts (screenshots, logs, command outputs), and exact defect reproductions handed back to the builder.

---

## Mode 6: SWARM-QA (Headless Adversarial Fuzzing with Deterministic Replay)

Use for complex state machines, checkout/billing flows, auth/permissions, multiplayer/concurrency, or high-blast-radius UI workflows where hand-written scenarios miss chaotic edge cases.

1. **Isolate & seed:** Boot clean isolated app instances (`verify-<app>` or `cloud-dev-env`) with deterministic PRNG seeds and state-reset hooks (`env reset`).
2. **Define hard invariants:** State what MUST never happen (no 5xx crashes, no double-charges, no orphaned locks, no cross-tenant reads, no console/hydration errors, no dead-end UI states).
3. **Unleash headless QA scouts:** Fan out parallel headless Playwright/API/fuzzing `ROLE: SCOUT` bots (`orchestrate` Scout `SWARM` — zero main-repo writes) running adversarial personas (rapid double-clicks, mid-flight reloads, malformed payloads, concurrent conflicting edits, boundary values).
4. **Minimize & replay (mandatory):** Drop noisy unrepeatable reports. Every reported defect MUST ship with a **minimal deterministic replay script** (exact seed + action sequence) proven to reproduce the failure on a clean instance, then shift left into a permanent regression or property test.

---

## Mode 7: REPO-EVAL (Repo-Specific & Personal Transcript Eval Suite)

Stop choosing frontier models, prompts, or skills from public leaderboards. Measure them on *your* repo.

1. **Build a 5–10 task eval set (`.evals/repo-suite/`):** Extract real historical bug fixes, vertical slices, and recurring failure traces from this repo: `{ id, base_commit, prompt, verification_cmd, forbidden_patterns }`.
2. **Run apples-to-apples across models or skill sets:** Checkout each `base_commit` in an isolated worktree/CDE, run each candidate configuration, and record: deterministic `verification_cmd` pass rate, wall-clock duration, token/USD cost, and diff footprint.
3. **Audit personal session transcripts:** Periodically run a cross-vendor judge over anonymized session traces to surface recurring agent stalls and ablate any `AGENTS.md` rule or skill that fails to measurably improve pass rate (`compound` `PRUNE-PROSE`).

---

## Mode 8: LOAD-TEST (Baseline, Ramp/Breakpoint, Spike & Soak Testing)

Prove capacity, tail latency, connection-pool headroom, and leak stability before shipping high-traffic changes or stage transitions. Read [`references/load-testing.md`](references/load-testing.md) for drop-in `k6` and `Locust` blueprints.

1. **Ground targets in `docs/system-context.md`:** Pull current avg/peak RPS, p50/p95/p99 latency budgets, error-rate ceilings, DB size, and worker/replica counts (plus live telemetry scripts when present). Never invent arbitrary RPS numbers.
2. **Isolate strictly (zero accidental prod DDoS):** Run against an ephemeral `cloud-dev-env` or staging stack with third-party APIs routed to **Digital Twins** and realistic seeded data volumes (skewed/Zipfian keys, not an empty 10-row DB). Refuse production targets unless explicitly authorized with an automated kill switch.
3. **Pick the matching profile & use open-loop traffic:** Run **Baseline** (1x peak, 30-90s PR smoke), **Ramp/Breakpoint** (1x -> 2x -> 5x peak), **Spike** (instant 5x-10x burst), or **Soak** (30-120m sustained load for memory/FD/pool leaks). Prefer **open-loop arrival rates** (`k6` `ramping-arrival-rate` / `constant-arrival-rate`) over closed-loop VU loops to prevent coordinated omission.
4. **Monitor both sides & vet with Mode 4 (`BENCHMARK`):** Fail on hard `thresholds` (`p(95)`, `p(99)`, `http_req_failed`, `dropped_iterations == 0`), inspect both client saturation and server CPU/memory/event-loop/DB pool metrics, and confirm errors did not disguise themselves as throughput (`BENCHMARK` Q1 & Q4). Hand bottlenecks directly to `playbooks/performance.md`.

---

## Bundled References

- [`references/feature-map-example/`](references/feature-map-example/) — Canonical user-POV feature map template (`README.md`, `create-note.md`, `search.md`).
- [`references/load-testing.md`](references/load-testing.md) — Open-loop load, spike, and soak testing guide with coordinated-omission guardrails and drop-in `k6` and `Locust` blueprints.
