# Playbook: Multi-Phase or Multi-PR Plan

**You own the execution graph, not the code. The deliverable is a verifiable PR-by-PR checklist with disjoint ownership that parallel workers can execute cleanly and the operator can audit.**

1. **Skip trivial work:** If the change fits cleanly in 1–2 files with an obvious shape, skip the plan, say so, and proceed directly to `playbooks/feature.md` or `playbooks/bug-fix.md`.
2. **Ground in PSP & Spec:** If `docs/psp/` or `docs/specs/<slug>-prd.md` + `feature_list.json` exist, align every PR directly to vertical slices and Explicit Exclusions (`spec-prd`).
3. **Settle empirical forks first:** Resolve technical or UX forks with a throwaway prototype (`playbooks/prototype.md` — single self-contained `.html` file for UI/product forks) before freezing the plan. Ask the operator only about product/preference calls no run can settle.
4. **Write the plan file (`docs/specs/<slug>-plan.md`):**
   - Open with: goal, PR IDs in landing order, and an explicit **dependency graph** showing which PRs branch independently from trunk vs. stack, plus **disjoint file ownership** per PR (`separate-before-serializing-shared-state`).
   - One section per PR (`sequence-verifiable-units`) with checkboxes for:
     - Prerequisites / dependencies
     - Owned files (`Owns` / `Do NOT touch`)
     - The single behavior change built
     - Observable user/system result
     - Verification boxes: **Unit/Integration**, **Live Surface** (concrete scenario + pass predicate), **Perf/Security** (metric/probe/threshold if relevant), and **Holdout Scenario** ID (if defined).
     - Explicit **Human Review Gate** tag on any PR changing user interaction, public APIs, auth/security, or data schemas.
5. **Pause at Human Interrupt Gate #2 (Plan Approval):** Hand back the plan path and stop. Implementation starts only on the operator's explicit go.

**Reply:** Plan file path, PR dependency graph with independent vs. stacked lanes, review-gated PRs, and any items remaining unproven.
