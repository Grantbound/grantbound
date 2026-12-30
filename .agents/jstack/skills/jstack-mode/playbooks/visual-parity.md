# Playbook: Visual Parity

**Achieve pixel-exact UI equivalence between a baseline implementation (or design reference) and a migrated implementation without weakening checks.**

1. **Freeze the screenshot baseline & lock design approval first (blocking prereq):** Capture deterministic reference screenshots across all target viewports, themes, and states (`default`, `hover`, `focus`, `empty`, `error`, `loading`) with fixed fonts, viewport sizes, and seed data. Lock the baseline — never edit baseline images to make diffs pass — and get explicit operator approval on the target visual spec/baseline before editing production UI code.
2. **Migrate shared primitives first:** Port typography, spacing, OKLCH/CSS tokens, and base components before leaf screens (`foundational-thinking`). Run `ux-design/scripts/design_audit.py` to confirm WCAG 2.2 AA and zero AI-slop regressions.
3. **Migrate leaf components (Serial by default; Writer `SWARM` only on explicit opt-in):** Migrate components directly in the main agent while keeping shared primitive context hot. Only partition disjoint leaf components across Writer `SWARM` (`ROLE: SLICE-OWNER`) workers if the operator explicitly approves parallel lanes on a large migration DAG.
4. **Iterate to zero diff:** For each component, render and compute pixel diff against the frozen baseline until `pixel-diff == 0` (or within an explicitly pre-registered subpixel font-rendering tolerance). Never silence mismatches with loose thresholds.
5. **Clean & ship:** Remove temporary diff scratch files (preserving proof screenshots for PR review), run `unslop`, and run `playbooks/opening-a-pr.md`.

**Reply:** Frozen baseline summary, component parity table (`pixel-diff` results), screenshots proving parity, and any intentional deviations approved by the operator.
