# Interactive Visual Explainer & Statechart Integration (`system-atlas`)

> **Show how the changed code actually moves, state by state, before asking a human to review or merge.** Every PR that updates `docs/factory-cockpit.html` or generates `.audit/pr-<slug>-review.html` pairs grounded repo facts with an **Interactive Visual Explainer** backed by `formal-verification` (`scripts/statechart`) whenever formal specs or state machines are touched.

All HTML outputs follow [`html-design-system.md`](html-design-system.md): single self-contained `.html` file, zero local server (`file://` compatible), zero em-dashes, mobile-ready (`<= 640px`), and `localStorage` persistence with a visible **Reset / Clear State** button.

---

## 1. When to Run (Automatic on PRs Updating the Cockpit)

- **Automatic:** Any PR that updates `docs/factory-cockpit.html` (`BRIEF`) or creates `.audit/pr-<slug>-review.html` (`PR-REVIEW`).
- **Standalone (`VISUAL-EXPLAINER`):** Whenever the operator asks for an interactive visual walkthrough of a PR, subsystem, protocol, or state machine (saved gitignored under `.audit/explainer-<slug>.html`, or embedded as a tab/panel in `docs/factory-cockpit.html` / `.audit/pr-<slug>-review.html`).

---

## 2. Statechart Integration (`formal-verification` `VISUALIZE`)

Always check whether the PR touches state machines, locks/leases, retries, workflows, auth/billing transitions, or formal specs:

### Path A: Formal Spec Exists (`.tla` or `.lean`)
Run the bundled `statechart` compiler from [`../../formal-verification/SKILL.md`](../../formal-verification/SKILL.md) (`VISUALIZE` mode):
```bash
# TLA+ model -> Mermaid + bug paths
skills/formal-verification/scripts/statechart SPEC.tla --view view.ts --out /tmp/sc-out

# Lean 4 proof (v4.34.1) -> lemma dependency graph + tactic tree + axiom audit
skills/formal-verification/scripts/statechart FILE.lean THEOREM --view view.ts --tactics --out /tmp/sc-out
```
- Render large or high-detail charts to clean light/dark SVGs via [`../../formal-verification/references/render.md`](../../formal-verification/references/render.md) (`pele@1.9.0`) and inline the SVG (zero external network fetches needed at view time).
- Surface every bug path, invariant violation, or unproven `sorry` path loudly in plain English, paired with its replayed code test receipt.

### Path B: Regular Application Code (No `.tla` / `.lean` Yet)
Extract the real state machine or execution flow directly from the changed code (never invent states):
1. **States & Nodes:** Real enum/discriminated-union states, workflow stages, or runtime components with exact `file:line` pointers.
2. **Transitions & Guards:** Exact trigger (event, HTTP call, cron, button click), guard condition, side effects (DB write, queue emit, external call), and failure/retry branch.
3. **PR Delta Overlay:** Tag every state, transition, or guard added, modified, or removed in this PR so reviewers can toggle **Before PR** vs **After PR** (or **PR Changes Highlighted**) with one click.
4. **Promotion Trigger:** If the extracted state machine has concurrent actors, retries, or locking invariants that unit tests cannot exhaustively cover, offer to formalize it with `formal-verification` (`CREATE` mode) and compile it through `scripts/statechart`.

---

## 3. Required Interactive Visual Explainer Anatomy

Build the explainer using progressive visual clarity (inspired by [`../../investigate/references/visual-teaching.md`](../../investigate/references/visual-teaching.md)):

1. **Progressive Step-Through Controls (`Step 1 of N`, `Prev` / `Next` / `Show Full Flow`):**
   - Never dump a 20-box spaghetti diagram with zero guidance.
   - Start at Step 1 (trigger -> first boundary), and let the reviewer step forward one transition at a time as each node/edge illuminates and explains what changed in plain English.
2. **Clickable Statechart / Flow Canvas (Inline `<svg>`):**
   - Distinct runtime/state shapes (start/terminal states, normal states, error/blocked states, external calls, amber `PR #N` changed badge).
   - Hover (desktop) or tap (mobile) any node or transition to inspect: plain-English summary, guard condition, exact `file:line`, and **Before vs. After PR** diff note.
3. **Invariant & Edge-Case Strip:**
   - Lists the load-bearing safety fact (from `investigate` `BLAST-RADIUS`), verified invariants (from `statechart` / tests), and any open `Unresolved Assumptions` linked to the exact state/edge where the assumption applies.
4. **State Persistence & Reset:**
   - Persist active step, Before/After toggle, selected state/node, and reviewed checkboxes in `localStorage` with a visible **Reset / Clear State** button.
5. **Verification Gate:**
   - Zero inline JS syntax errors (`node:vm`), zero em-dashes (`U+2014`), passes `design_audit.py --strict` and `css-audit.js`, and renders cleanly at both desktop (`1280px`) and mobile (`390px`).
