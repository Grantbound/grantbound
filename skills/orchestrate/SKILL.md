---
name: orchestrate
description: >-
  ADE-agnostic multi-agent orchestration skill with three modes: ARENA (spawn N
  parallel candidates on the same task, blind cross-vendor judge, pick a base,
  and graft winning ideas cleanly), SWARM (fan out N parallel workers across
  disjoint slices or declared race arms and aggregate verified results), and
  INTERROGATE (adversarial multi-model review where only findings proven by an
  executed command or repro survive). Uses a 3-tier portable multi-model
  dispatch strategy across all coding agents and ADEs.
---

# Multi-Agent Orchestration (`orchestrate`)

Use parallel isolated agents **only when task coupling, exploration ambiguity, or verification independence justifies the coordination cost**. Never spin up artificial role-play swarms (fake PM agent talking to fake QA agent) for coupled work where one high-context driver is faster and cleaner.

### Choose the Right Topology First

| Topology | When to Use | Isolation | Failure Mode to Watch |
|---|---|---|---|
| **Single High-Context Driver** *(skip `orchestrate`)* | Coupled architecture changes, unfamiliar legacy repos, initial repo hardening | Single clean branch/worktree | Context rot on long threads — compact or discard & restart cleanly on divergence |
| **`SWARM` — Parallel Worktrees (2–5 workers)** | Disjoint modules, independent features, frontend/backend split with frozen contracts, verification lanes | Separate git worktree or `cloud-dev-env` sandbox per writer | Merge conflicts if file ownership overlaps; coordinator owns decomposition |
| **`ARENA` — Best-of-N Exploration** | Ambiguous UX, tricky algorithms, high-leverage design forks | Isolated worktree or `/tmp/arena-<slug>/candidate-<n>/` | Wasted tokens if rubric is fuzzy; cross-vendor judge + human supply taste |
| **`SWARM` — Headless QA / Fuzzing** | Complex state machines, checkout/auth/concurrency edge cases (`verify` `SWARM-QA`) | Isolated sandboxes with deterministic replay seeds | Noisy reports unless every bug includes a minimal deterministic repro script |
| **`INTERROGATE` — Execution-Proven Adversarial** | High-risk diffs, security boundaries, subtle regressions | Isolated worktree per adversary with diff applied | Token waste if downgraded to non-executing LLM chat review — **drop every unproven claim** |

| Mode | Purpose | Isolation | Selection Rule |
|---|---|---|---|
| **`ARENA`** | Competing solutions to the same design, spec, PRD, or code problem | Separate git worktree or `/tmp/arena-<slug>/candidate-<n>/` per candidate | Cross-vendor judge + coordinator reads all → pick base → graft winners |
| **`SWARM`** | Parallel coverage across disjoint slices, audits, verification lanes, or races | Per-worker worktree, branch, or `cloud-dev-env` sandbox | Coverage (every required slice passes) or declared race (`first pass` / `rank all` / `best-of`) |
| **`INTERROGATE`** | Adversarial review of a diff, PR, architecture, or spec | Isolated worktree per adversary with uncommitted diff copied in | Union of **execution-proven** findings only; drop everything unproven |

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
- Every spawned worker kickoff starts with `Read <abs-path-to-jstack-mode>/worker.md before anything else.`
- Give every writer its own isolated directory, git worktree, or cloud sandbox (`separate-before-serializing-shared-state`).
- Pass file pointers and exact commit SHAs, not giant pasted payloads (`guard-the-context-window`).
- Spawn fresh workers for retries or fix rounds by default; only resume an existing worker when local state is costly to move.

---

## Mode 1: ARENA (Competing Attempts + Cross-Judge + Graft)

Works equally well for **code/architecture**, **product strategy/PRDs**, and **UI prototypes**.

Track phases in your task list: `Frame → Fan out → Cross-judge → Pick → Graft → Verify`.

### Phase A: Frame
1. State the exact artifact every candidate must produce.
2. Derive a **3–6 criterion gradeable rubric** for what success looks like on *this* task. Keep the rubric hidden from candidates (it is the picker/judge tool).
3. Select N runners (default 2–3 across distinct vendors via the 3-tier dispatch above).
4. Assign each candidate an isolated output path (git worktree for code; `/tmp/arena-<slug>/candidate-<n>/` for docs/prototypes).

### Phase B: Fan Out
Spawn all N candidates in parallel in a single turn with identical task briefs, shared grounding pointers, their isolated output path, and instructions to include a short rationale naming alternatives considered and rejected. If a candidate fails or drops out, continue with N-1 and note the dropout.

### Phase C: Cross-Judge
After candidates finish, spawn **one read-only cross-vendor judge** (strictly a different vendor from the coordinator whenever Tier 1 or Tier 2 is available; otherwise Tier 3 labeled `same-vendor fallback`). Pass only anonymized path labels (`candidate-1`, `candidate-2`, ...) and the rubric. The judge scores each candidate criterion by criterion and recommends a base.

### Phase D: Pick a Base
Read every candidate end to end yourself. Score criterion by criterion and compare against the cross-judge. Agreement confirms the pick; disagreement signals bias or an ambiguous rubric — reconcile both rationales before deciding. On ties, pick the cleaner boundary or smaller API (`minimal-footprint`).

### Phase E: Graft
Walk each losing candidate for 1–2 genuinely stronger ideas worth keeping. Fold them into the base **by hand** (`redesign-from-first-principles`) so the result stays coherent under one mental model — never paste mechanically.
- Strong convergence across candidates → ship the consensus shape without unnecessary grafting.
- Wild divergence → Phase A was under-specified; reframe and re-run instead of averaging.

### Phase F: Verify & Report
Verify the synthesized artifact against real execution (`prove-it-works`). Report: chosen base and why, cross-judge verdict (or fallback note), each graft with its source candidate, what was rejected, any dropouts, and verification proof.

---

## Mode 2: SWARM (Parallel Slices or Races)

Track phases: `Frame → Fan out → Aggregate → Report`.

### Phase A: Frame
1. Define the falsifiable done predicate and the consolidated output shape.
2. Pick the topology: **disjoint slices** (coverage across packages, verification lanes, or audit dimensions), **race** (N workers on identical briefs), or **mixed**. For races, pre-declare `first pass`, `rank all`, or `best-of`.
3. Pin exact **commit SHAs** for any verification/audit brief, and exact **measurement methods** (sample count, unit, order) for any benchmark brief.
4. Give every writing worker its own branch, worktree, or `cloud-dev-env` sandbox.

### Phase B: Fan Out
Spawn all N workers concurrently with standalone briefs: goal, exact slice/arm, verification contract, and required report status (`PASS` | `ISSUES` | `BLOCKED`) with evidence. Workers that prove a defect must list **every** defect they can prove, not stop at the first.

### Phase C: Aggregate
Inspect terminal results. Drop any result missing its required commit SHA or measurement method and respawn that worker **once**; a second miss is recorded as a **gap** (never a pass). Every required slice must pass for coverage. Never paste raw worker dumps into the main thread.

### Phase D: Report
Deliver one tight consolidated table: slice/arm, status (`PASS`/`ISSUES`/`BLOCKED`/`GAP`), one-line evidence/issue summary, and race selection rule if used.

---

## Mode 3: INTERROGATE (Execution-Proven Adversarial Review)

Adversaries try to break a diff, PR, design, or spec. **Only findings proven by an actual run survive.** Never apply fixes during interrogation.

### 1. Frame
Define the scope (named files/PR or branch diff from merge base through working tree). Restate the intent in plain words from the user's request, spec/PSP, commits, and PR description. Clarify if intent is ambiguous.

### 2. Fan Out Adversaries
Spawn 2–3 isolated adversaries in parallel (using Tier 1/2/3 multi-model dispatch). For code reviews, copy uncommitted working-tree changes into each adversary's worktree. Give every adversary the scope, stated intent, and this exact brief:

> Break this change. Prove every finding with an executed command against the real code: a failing test, a repro script, or command output showing wrong behavior (for a design/spec, run a prototype or probe against the current tree). Keep repros in your own worktree. Report each finding with: title, exact command, observed output, and required output per intent. Omit anything you did not execute — no style nits, naming opinions, or speculative future risks. "No verified findings" is a valid result.

### 3. Verify & Deduplicate
Rerun every reported command yourself. Keep a finding **only** when the command reproduces the failure and that failure violates the intent (or a real security/correctness invariant). Drop unproven or speculative claims. Merge findings sharing a root cause.

### 4. Output
- **Intent:** Plain restatement
- **Verified Findings:** Title, exact command, output, how it breaks intent, and which adversaries caught it (or `"No verified findings"`)
- **Dropped:** Per adversary, count of dropped claims and why
