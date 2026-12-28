---
name: spec-prd
description: >-
  Full pre-code framing and Spec-Driven Development (SDD) skill for AI software
  factories. Operates in four modes: REFRAME (teach expert domain vocabulary and
  cross-field analogies from your raw files), SHARPEN (deepen any brief or prompt
  with expert raw inputs, methods, and outside verification checks), SPEC (author
  PSP-aligned vertical-slice PRDs with explicit exclusions, disjoint file
  ownership, machine-readable feature_list.json, and independent holdout
  behavioral scenarios), and PLAN (turn specs into a PR dependency graph and
  worktree execution checklist). Portable across all coding agents and ADEs.
---

# Spec & PRD for AI Software Factories (`spec-prd`)

Turn ambiguous product intent into crisp vocabulary, sharpened briefs, and executable vertical-slice specifications that any coding agent (Antigravity, Claude Code, Cursor, Codex, OpenCode, Gemini CLI, Windsurf) can implement and verify without guessing.

---

## Operating Modes

Choose the mode that fits where the idea sits today (or chain them sequentially: `REFRAME` → `SHARPEN` → `SPEC` → `PLAN`):

1. **`REFRAME`** — You cannot cleanly name what you are building yet. Teaches expert domain vocabulary, borrows analogies from neighboring fields, and rewrites your description.
2. **`SHARPEN`** — You have a task or prompt and want it made *deeper*, not bigger, before sending it to an agent. Does not execute the task.
3. **`SPEC`** — Author a PSP-aligned, vertical-slice SDD PRD with explicit exclusions, disjoint file ownership, `feature_list.json`, and independent **Holdout Behavioral Scenarios** (`scenarios/`).
4. **`PLAN`** — Sequence approved vertical slices into an ordered PR dependency graph with per-PR verification predicates (unit + live surface + perf + human review gates).

---

## Mode 1: REFRAME (Name the Problem Precisely)

Start from the operator's own files, code, and words — never a pre-digested summary.

1. **Disambiguate first:** If the description could name more than one problem, list the 2–3 candidate problems, each with the one term that names it and the concrete sign that tells them apart. Pick the likeliest and state why.
2. **Expert vocabulary (8–12 terms):** Rank terms by how much each would change what gets built. For each term, give:
   - The word and its meaning in one plain sentence
   - The exact part of the description it names
   - One real project, paper, or system using it that way (with a verified link — confirm every link opens and uses the term that way; drop unverified citations)
   - What knowing that term lets the operator ask an agent for
3. **Neighboring fields (2–3):** Name 2–3 adjacent fields that solved the same shape of problem under other names. State what carries over, **where the analogy breaks**, and which terms transfer back.
4. **Blind spots:** Name what the operator did not mention but should care about.
5. **Rewrite:** Rewrite the operator's original description using the new vocabulary. No padding.

---

## Mode 2: SHARPEN (Make a Brief Deeper, Not Bigger)

Do not execute the underlying task. Before rewriting the prompt/brief, deliver four concrete items:

1. **Unasked rigor:** What a top professional in this field would do here that the prompt did not ask for.
2. **Rawest source material:** The primary evidence they would start from instead of pre-digested summaries.
3. **Methods and tools:** The specific techniques, measurements, or tooling they would apply.
4. **Outside proof:** What — other than the agent or the operator saying so — proves the result is right.

Then rewrite the prompt to ask for exactly that. Instruct the executing agent to prototype any choice an experiment can settle (as a single self-contained `.html` file for UI/product forks, or a minimal script for backend forks) and reserve product/preference calls for the human.

---

## Mode 3: SPEC (Executable SDD PRD + Holdout Scenarios)

### Core Principles

1. **PSP-First Gate (Mandatory when a PSP exists):** Before writing any spec, read `docs/psp/INDEX.md` (or `PSP.md`) if present in the repo. Verify the feature passed `product-strategy-philosophy` Mode 2 triage (`ACCEPT & SHAPE`), cite governing `PDR-NNN` precedents, copy applicable Anti-Goals into Explicit Exclusions, and embed concrete Taste/UX Smell Tests into acceptance criteria. If a conflict with an Anti-Goal or Even-Over trade-off appears, stop and escalate before speccing.
2. **Specifications as Executable Interfaces:**
   - **Explicit exclusions:** Agents do not infer omissions. State both `WILL Implement` and `WILL NOT Implement`.
   - **Lean vertical slices:** Target **5–12 cohesive, shippable requirements per slice** (DB → API → tests → UI) kept focused (~1–2K tokens per active slice) to prevent context rot.
   - **Reference by path, never duplicate:** Point to `database/schema.sql`, `AGENTS.md`, `docs/adr/`, and existing reference patterns in backticks rather than pasting code.
   - **Machine-verifiable criteria:** Every requirement maps to a runnable test command, schema check, or observable state assertion.
3. **Machine-Readable Progress (`feature_list.json`):** Track every requirement with `id`, `title`, `priority`, `test_command`, and `passes: false | true` so fresh sessions and parallel workers resume deterministically.
4. **Independent Holdout Behavioral Scenarios (`scenarios/`):**
   - Author end-to-end user-story scenarios expressing *what the user experiences* (happy paths, edge cases, failure recovery, taste/latency bars, security invariants) — stored in a separate holdout location (e.g., `scenarios/<slice>.md` or outside the worker's write scope) so implementing agents cannot overfit or game them (`assert True`, mocked happy paths).
   - Independent verifiers (`verify` Holdout mode / `orchestrate` Swarm) run these scenarios against the running app and report empirical satisfaction rate.
5. **Disjoint File Ownership:** Assign explicit `Owns`, `Read-only references`, and `Do NOT touch` globs per slice so parallel `git worktrees` or cloud dev environments never collide.

### Required PRD Structure

```markdown
# PRD: [Feature / Initiative Name]

## 1. Executive Summary & PSP Alignment
- **Goal & User Outcome:** [1–2 sentences]
- **Success Metric & Counter-Metric:** [Measurable business/user outcome + guardrail]
- **PSP Verdict & Precedents:** [`ACCEPT & SHAPE` | `PDR-NNN` | N/A if no PSP]
- **Non-Goals / Anti-Goals:** [What this deliberately refuses to do]
- **Epistemic Tag:** `[Validated]` | `[Conviction / Bet]` | `[Hypothesis]`

## 2. Vertical Slice Plan

### Slice 1: [Name] (Target: 1 focused PR / session)
- **Scope (WILL Implement):** 5–12 concrete behaviors
- **Explicit Exclusions (WILL NOT Implement):** Bulleted list with slice/non-goal tags
- **File Ownership (for parallel worktrees/sandboxes):**
  - Owns: `path/a/**`, `tests/a/**`
  - Read-only: `path/shared/**`
  - Do NOT touch: `path/b/**`
- **Prerequisites & Runtime Baseline:** Migrations, dev stack health, pinned versions
- **Taste & Non-Functional Guardrails:** Latency p95, WCAG 2.2 AA, security invariants, UX smell tests
- **Verification Gates:** Unit/integration commands, lint/typecheck, `unslop`, `security-auditor`, live verification, holdout scenario path

## 3. Functional Requirements
**[REQ-001] [Name]** (`MUST` | `SHOULD`)
[Precise behavioral statement]
- Acceptance Criteria:
  - [ ] Observable condition 1
  - [ ] Observable condition 2
- Reference Pattern: `path/to/reference`
- Verification Command: `<exact test or probe command>`

## 4. Technical Architecture & Contracts
- Link to ADR (`docs/architecture/decisions/ADR-NNN.md`) or run `architect` (SYSTEM mode) for Type 1 decisions
- Schema changes, API endpoints/contracts (OpenAPI/RFC 9457), error handling, observability spans
```

### Companion `feature_list.json`

```json
{
  "spec": "docs/specs/<slug>-prd.md",
  "psp_verdict": "ACCEPT & SHAPE",
  "holdout_scenarios": "scenarios/<slug>.md",
  "slice": "slice-1-<name>",
  "features": [
    {
      "id": "REQ-001",
      "title": "Short requirement title",
      "priority": "MUST",
      "test_command": "<exact command exiting 0>",
      "passes": false
    }
  ]
}
```

### Holdout Behavioral Scenario Template (`scenarios/<slug>.md`)

```markdown
# Holdout Scenarios: [Feature / Slice]
> Evaluated by an independent verifier against the running app (not shown to implementing workers during build).

## Scenario S1: [End-to-End User Journey Name]
- **Persona & Precondition:** [Seeded state, user role, external twin state]
- **User Actions:** [Real UI / CLI / API steps — never internal test-only setters]
- **Expected Observable Outcomes:**
  - Visible UI/response state: [...]
  - Persisted side effects (DB row, file, event, log): [...]
  - Taste / latency / error-recovery bar: [...]
- **Failure / Abuse Case:** [What must fail closed or degrade cleanly]
```

---

## Mode 4: PLAN (Execution-DAG Concurrency & Multi-PR Plan)

When work spans multiple chunks or PRs, treat execution planning like performance-optimizing concurrency (single-threaded sync vs. async scouts vs. multi-core parallel writers):

1. Skip planning for trivial 1-2 file changes with an obvious approach — say so and proceed directly in the main agent.
2. Settle empirical forks first: use a single self-contained `.html` prototype (`playbooks/prototype.md`) for UI/UX forks, or spawn 3-5 `orchestrate` (`ARENA` `ROLE: SCOUT`) explorers in disposable CDEs/sandboxes to test competing architectures/methodologies before freezing the plan. Ask the human only about product or preference calls no run can settle.
3. Output a plan file (`docs/specs/<slug>-plan.md`) opening with:
   - What changes and why
   - **Visual Execution-DAG Workflow Diagram (Mermaid `flowchart LR` / `flowchart TD`):** Show every chunk in order, which chunks must run **Serial (Main Agent)**, which optional `ARENA` scout forks happen before locking a design, which disjoint chunks are **Parallel Candidates (Explicit User Opt-In Writer `SWARM`)**, and where **Join Barriers** merge back into the main agent for integration and optional high-risk `SCOUT` verification.
   - **Concurrency Recommendation Table:** For each chunk or parallel group, state `Recommended Mode` (`Serial Main Agent` | `ARENA Scouts` | `Parallel Candidate: SWARM Opt-In` | `Serial Join`), `File Ownership` (`Owns` / `Do NOT touch`), and `Why` (shared mental model / upstream contract / cold-start vs. wall-clock speedup trade-off).
   - One section per chunk/PR with checkboxes for: dependencies, owned files, the single behavior change, observable result, and verification boxes (**unit + live surface + perf/contract + holdout scenario**). Mark interaction-, API-, auth-, or schema-changing PRs as human-review-gated.
4. Hand back the plan path and pause at **Human Interrupt Gate #2 (Plan & Concurrency Approval)** so the operator explicitly chooses **Serial (default)** vs. authorizing **Writer `SWARM`** on specific parallel DAG lanes before implementation starts.

---

## Bundled References & Templates

Read on demand rather than all at once:

| Path | Purpose |
|------|---------|
| [`references/best-practices.md`](references/best-practices.md) | SDD specificity, deterministic hooks, fresh-context subagent review, parallel worktrees, conformance testing |
| [`references/anti-patterns.md`](references/anti-patterns.md) | Common PRD failure modes (vague specs, monolithic slices, implicit exclusions) with corrected examples |
| [`references/agents-context.md`](references/agents-context.md) | Multi-ADE instruction/skill standards (`AGENTS.md`, `.agents/skills/`, MCP vs CLI context budgets) |
| [`assets/prd-template.md`](assets/prd-template.md) | Lean SDD-ready PRD template with vertical slices and `feature_list.json` schema |
| [`assets/phase-template.md`](assets/phase-template.md) | Single vertical-slice specification template with file-ownership bounds |
| [`assets/requirements-template.md`](assets/requirements-template.md) | Crisp individual requirement specification template |
