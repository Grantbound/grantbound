# Playbook: Custom Workflow (Auditable Playbook Designer)

**When no narrower playbook fits (large migrations, novel cross-cutting initiatives, or unattended multi-hour work), design the rigorous, auditable workflow first before touching code.**

1. **Phase A — Frame:** Ground in the repo/PSP first and state:
   - Falsifiable definition of done (`prove-it-works`)
   - Quantified scope (rough units, effort, blockers)
   - Rigor level (biased high for one-way doors / high blast radius; lightweight for reversible steps — rigor means gates & artifacts, not "try harder")
   - Present framing for one operator checkpoint before starting a multi-hour run.
2. **Phase B — Design the Workflow:**
   - Decompose into atomic, independently landable units sequenced **riskiest-unknown-first** (`foundational-thinking`).
   - Build the verification harness and capture the pre-change baseline **before** making changes so results read as `"old vs. new"`.
   - Use `architect` (and `orchestrate` `ARENA`) for one-way-door design decisions; skip for mechanical work whose shape is settled.
   - Isolate parallel seams in separate worktrees or `cloud-dev-env` sandboxes (`separate-before-serializing-shared-state`).
   - Write the concrete phase checklist into your task list.
3. **Phase C — Run the Scientific Loop:**
   - Each unit is one experiment: state hypothesis → smallest change → verify on real artifact → keep if it advanced, revert if it did not (`sequence-verifiable-units`).
   - Pair delegated work with an independent judge/verifier. Verdicts are strictly `VERIFIED`, `NOT VERIFIED`, or `INCONCLUSIVE` (inconclusive is never a pass).
4. **Phase D — Audit Trail:** Log every checkpoint, pivot, and revert continuously in `decisions.tsv` via `communicate` (`TRAIL` mode) — commit the trail when reviewers need it to trust the PR.
5. **Phase E — Whole-System Verification & Compound:** Verify the full result on the real product (not only the harness), run `compound` (`CORRECT` / `REFLECT`) to encode recurring lessons structurally, and hand back with the cross-vendor `"Attention"` review.

**Reply:** Workflow designed, rigor level and why, decision-trail path, verified outcomes against predicate, and anything still open.
