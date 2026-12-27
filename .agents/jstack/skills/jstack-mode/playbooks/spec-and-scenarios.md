# Playbook: Spec, Architecture & Holdout Scenarios

**Turn an approved product opportunity into an unambiguous, machine-verifiable vertical-slice specification, system ADR, UX contract, and independent holdout scenarios so agents can build without guessing or gaming tests.**

1. **PSP-First Gate:** Read `docs/psp/INDEX.md` (or `PSP.md`) when present. Confirm the work passed `ACCEPT & SHAPE` triage, cite governing `PDR-NNN` precedents, pull Anti-Goals directly into Explicit Exclusions, and embed concrete Taste/UX Smell Test bars.
2. **Sharpen inputs if thin:** If the starting brief is vague, run `../../spec-prd/SKILL.md` (`SHARPEN` mode) to identify raw source inputs and external proof checks first.
3. **Author Vertical-Slice SDD PRD (`docs/specs/<slug>-prd.md`) & `feature_list.json`:** Follow `../../spec-prd/SKILL.md` (`SPEC` mode):
   - 5–12 cohesive requirements per vertical slice (DB → API → tests → UI)
   - Positive **Explicit Exclusions** (`WILL NOT Implement`)
   - **Disjoint file ownership** (`Owns`, `Read-only`, `Do NOT touch`) for parallel worktrees/CDEs
   - Machine-verifiable acceptance criteria & test commands per `REQ-NNN`
4. **Lock System Architecture & UX Contracts:**
   - For Type 1 (hard-to-reverse) technical decisions, run `../../architect/SKILL.md` (`SYSTEM` mode) and write `docs/architecture/decisions/ADR-NNN.md` (use `orchestrate` `ARENA` for contested shapes).
   - For user-facing surfaces, run `../../ux-design/SKILL.md` (`DESIGN` mode) to lock visual direction, tokens, all interactive states, WCAG 2.2 AA rules, and — for uncertain interactions — a **single self-contained `.html` prototype** (`playbooks/prototype.md`).
5. **Author Independent Holdout Scenarios (`scenarios/<slug>.md`):** Write end-to-end user-story trajectories (happy paths, failure/abuse cases, persisted side effects, latency/taste bars) stored separately from implementing workers' build briefs so independent verifiers (`verify` `HOLDOUT-SCENARIOS` mode) can grade real satisfaction without test gaming.
6. **Human Interrupt Gate #1 (Spec & Architecture Approval):** Pause and present the PRD, `feature_list.json`, ADR, UX contract, and holdout scenario summary (with any open `[Hypothesis]` calls). Do not start bulk implementation until the operator approves.

**Reply:** Paths to PRD, `feature_list.json`, ADR, UX spec/HTML mockup, and holdout scenarios, plus the specific decisions waiting for human sign-off.
