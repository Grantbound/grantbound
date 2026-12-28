---
name: orchestrate
description: >-
  ADE-agnostic Execution-DAG concurrency and multi-agent orchestration skill
  with three modes: ARENA (spawn N disposable-sandbox/CDE SCOUTs to explore
  competing options, run full-flow tests with zero main-repo writes, and return
  Option Evidence Reports for the main agent to synthesize), SWARM (Read-Only
  Scout SWARM for external research/logs/verification OR Explicit User-Opt-In
  Writer SWARM spawning peer SLICE-OWNERs on disjoint DAG lanes with depth-1
  SCOUT caps and zero nested writers), and INTERROGATE (execution-proven
  adversarial review in isolated sandboxes for high-risk changes). Uses a
  3-tier portable multi-model dispatch strategy across all coding agents and ADEs.
---

# Multi-Agent Orchestration (`orchestrate`)

Treat agent concurrency like **performance engineering in Python**: default to the **single-threaded main agent** reading target code directly and writing production code with hot context intact. Spawn parallel agents **only when noisy isolation, competing option exploration, verification independence, or user-approved disjoint parallelism justifies the cold-start and join cost**. Never spin up artificial role-play swarms or delegate routine single-feature coding to cold subagents.

### Choose the Right Execution Profile First (Python Concurrency Model)

| Execution Profile | Python Analogy | Who Writes Main Repo? | Allowed Subagents | When to Use |
|---|---|---|---|---|
| **Main Agent (Serial)** *(Default — skip `orchestrate`)* | Single-threaded sync | Main Agent | Depth-1 `SCOUT` only if needed | Coupled code, shared mental model, upstream schemas/types, routine features/bugs/refactors |
| **`ARENA` — Option Exploration Scouts (3-5)** | Speculative async probes | **Nobody** (disposable CDE/sandbox spikes only; zero repo/branch writes) | None (`ROLE: SCOUT` leaf) | Open architecture, UX prototype, or methodology forks where testing competing full flows proves the best synthesis |
| **`SWARM` (Scout Lane) — Read-Only / Sandbox Fan-Out** | Async I/O fan-out | **Nobody** (zero main-repo writes) | None (`ROLE: SCOUT` leaf) | External docs, Sentry/CloudWatch trace dumps, wide `file:line` pointer sweeps, `HOLDOUT-SCENARIOS`, `SWARM-QA` fuzzing |
| **`SWARM` (Writer Lane) — Explicit User Opt-In Only** | `multiprocessing` + `join()` | Peer `SLICE-OWNER` per disjoint worktree/CDE | Depth-1 `SCOUT` only (**zero nested Writer `SWARM`s**; max 2-3 local `ARENA` scouts) | **Strictly when the human operator explicitly approves parallel lanes on the Execution DAG** (disjoint files + frozen upstream contracts + clear wall-clock speedup) |
| **`INTERROGATE` — Execution-Proven Adversarial** | Independent fault injection | **Nobody** (isolated sandbox repros only) | None (`ROLE: SCOUT` leaf) | High-risk diffs, security/migration boundaries, or join barriers before merge — **drop every unproven claim** |

---

## Portable 3-Tier Multi-Model Dispatch

Never hardcode editor-specific model slugs. Resolve worker and judge models from the user's `jstack` config (`~/.config/jstack/models.yaml` or ADE rule configured by `jstack-mode` Setup) using this 3-tier fallback:

1. **Tier 1 — Native Multi-Model Subagents (Preferred when supported by ADE):**
   - Spawn parallel subagents directly on distinct configured capability tiers / vendors (e.g., Frontier Reasoning A, Frontier Reasoning B, Fast Verification).
2. **Tier 2 — Headless CLI / Gateway Bridge (For single-vendor ADEs seeking true cross-vendor diversity):**
   - If the active ADE only runs one model family (e.g., Claude Code or Codex alone) and the user has secondary headless CLIs (`claude -p`, `codex exec`, `gemini -p`, `opencode`) or a gateway/LiteLLM/OpenRouter bridge configured, dispatch cross-vendor panel seats or judges through those headless CLIs in isolated worktrees/dirs (or via `cloud-dev-env` SSH dispatch).
3. **Tier 3 — Fresh-Context Same-Vendor Fallback (Always works, zero extra setup):**
   - Spawn fresh-context independent subagents on the active session model with clean isolation (eliminating self-confirmation bias even within one vendor) and explicitly label the judge/panel line `same-vendor fallback` in the output.

**Shared subagent rules:**
- Line 1 of every kickoff MUST be `Read <abs-path-to-jstack-mode>/worker.md before anything else.`
- Line 2 of every kickoff MUST declare `ROLE: SCOUT` (default) or `ROLE: SLICE-OWNER` (strictly for user-approved Writer `SWARM`).
- Pass file pointers and exact commit SHAs, not giant pasted payloads (`guard-the-context-window`).
- **ADE Nesting Fallback:** If a `SLICE-OWNER` hits a real local fork and the active ADE blocks nested subagents (e.g. strict depth-1 harnesses), the `SLICE-OWNER` either tests 2-3 options sequentially in a disposable sandbox itself or escalates the fork back to the main agent to run `ARENA` at depth-1.

---

## Mode 1: ARENA (Option Exploration & Disposable-Sandbox Proof)

Works for **architecture/methodology forks**, **product strategy/PRDs**, and **UI prototypes**. Scouts prove competing options end-to-end without touching the main repo; the **main agent** evaluates the evidence and writes all production code cleanly.

Track phases in your task list: `Frame -> Fan out SCOUTs -> Cross-judge (optional) -> Evaluate -> Main-Agent Implement -> Verify`.

### Phase A: Frame
1. State the exact problem, constraints, and the **N genuinely distinct options** to test (typically 3-5 from the main agent; max 2-3 if invoked inside a `SLICE-OWNER`).
2. Derive a **3-6 criterion gradeable rubric** for comparing options (correctness, full-flow test pass rate, simplicity/reader load, latency/perf, rollback safety). Keep the rubric hidden from scouts.
3. Select N scouts across distinct vendors via the 3-tier dispatch above.
4. Assign each scout an isolated **disposable sandbox or `cloud-dev-env`** (or `/tmp/arena-<slug>/option-<n>/` for standalone prototypes/docs).

### Phase B: Fan Out `ROLE: SCOUT` Explorers
Spawn all N scouts in parallel with `ROLE: SCOUT`. Each scout:
- Checks out the pinned commit into its own disposable sandbox / CDE (never touching the main repo worktree or project branches).
- Builds a minimal throwaway spike or standalone HTML prototype to **test its full flow end-to-end** (running real tests, migrations, probes, or browser checks inside the disposable sandbox).
- Tears down its disposable environment cleanly (preserving proof artifacts/logs) and returns a structured **Option Evidence Report**: option thesis, architecture/flow diagram, commands executed + observed results, failure modes discovered, trade-offs, and reusable components worth adopting.

### Phase C: Cross-Judge (Optional) & Main-Agent Evaluation
1. For high-stakes forks, optionally spawn one read-only `ROLE: SCOUT` cross-vendor judge (anonymized `option-1`, `option-2`, ... + rubric) to score each report and recommend a winner or hybrid synthesis.
2. Read every Option Evidence Report end-to-end yourself. Pick the winning option — or synthesize the strongest components across options — under one coherent mental model (`redesign-from-first-principles`).
3. Wild divergence means Phase A was under-specified; reframe and re-run instead of averaging.

### Phase D: Main-Agent Implementation & Proof
The **main agent writes the actual production code** on the repo branch using `implement` (never blindly copying throwaway scout spikes), runs full verification (`prove-it-works`), and reports: options tested, evidence comparison table, chosen option + components adopted from other options, rejected paths, and verification receipts.

---

## Mode 2: SWARM (Scout Fan-Out OR Explicit User-Opt-In Writer Fan-Out)

Track phases: `DAG Approval -> Frame -> Fan out -> Join Barrier -> Verify & Report`.

### Lane A: Scout `SWARM` (`ROLE: SCOUT` — Read-Only / Sandbox Only)
Use for parallel external research, noisy log/trace/Sentry forensics, wide `file:line` pointer sweeps (`product-drift-audit`), or parallel independent verification lanes (`HOLDOUT-SCENARIOS`, `SWARM-QA`).
- Zero main-repo writes; zero nested subagents.
- Pin exact commit SHAs for verification/audit briefs and exact measurement methods for benchmarks.
- Drop any worker report missing its required commit SHA or evidence; respawn once, then record a **gap** (never a pass).

### Lane B: Writer `SWARM` (`ROLE: SLICE-OWNER` — Explicit User Opt-In ONLY)
**Hard Gate:** NEVER invoke Writer `SWARM` automatically. Only launch after the human operator explicitly approves parallel lanes on the plan's **Execution DAG**.
1. **Resolve major `ARENA` forks upstream first** in the main agent so slice owners start from frozen contracts and schemas.
2. **Enforce strict disjoint ownership:** Every `SLICE-OWNER` receives its own isolated git worktree or `cloud-dev-env` and explicit `Owns` / `Read-only` / `Do NOT touch` globs.
3. **Peer Main-Agent Discipline:** Each `SLICE-OWNER` reads its own target code directly, writes its own slice cleanly using `implement`, runs local verification, and obeys the exact same subagent rules as the main agent: **zero nested Writer `SWARM`s** (depth-1 `SCOUT`s only, max 2-3 for an unexpected local `ARENA` fork, with ADE nesting fallback).
4. **Join Barrier (Main Agent Owned):** Once parallel lanes complete, the main agent merges/integrates branches at the DAG Join Barrier, runs `git range-diff` conflict preservation, verifies the combined head end-to-end, and continues serial downstream chunks.

---

## Mode 3: INTERROGATE (Execution-Proven Adversarial Review)

Use for **high-risk diffs, security/auth/migration boundaries, or Execution-DAG Join Barriers** before merge. **Only findings proven by an actual run survive.** Never apply fixes during interrogation.

### 1. Frame
Define the scope (named files/PR or branch diff from merge base through working tree) and restate the intent in plain words from the spec/PSP, commits, and PR description.

### 2. Fan Out `ROLE: SCOUT` Adversaries
Spawn 2-3 isolated `ROLE: SCOUT` adversaries in parallel (Tier 1/2/3 dispatch). Copy uncommitted working-tree changes into each adversary's disposable sandbox/worktree. Give every adversary the scope, stated intent, and this exact brief:

> Break this change. Prove every finding with an executed command against the real code: a failing test, a repro script, or command output showing wrong behavior (for a design/spec, run a prototype or probe against the current tree). Keep all repros strictly inside your disposable sandbox — never touch the main repo. Report each finding with: title, exact command, observed output, and required output per intent. Omit anything you did not execute — no style nits, naming opinions, or speculative future risks. "No verified findings" is a valid result.

### 3. Verify & Deduplicate
Rerun every reported command yourself in the main agent. Keep a finding **only** when the command reproduces the failure and violates intent or a real security/correctness invariant. Drop unproven claims and merge shared root causes.

### 4. Output
- **Intent:** Plain restatement
- **Verified Findings:** Title, exact command, output, how it breaks intent, and which adversaries caught it (or `"No verified findings"`)
- **Dropped:** Per adversary, count of dropped claims and why
