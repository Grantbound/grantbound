# Playbook: Prototype (Single Self-Contained HTML Mockup)

**A throwaway decision instrument that settles product, UX, or design forks cheaply before writing production code. Inverts Minimal Footprint (Minimum Viable Change) for exploration — build to learn and observe, never to ship directly.**

## Non-Negotiable Output Contract (Always Apply)

**Every UI, product, workflow, or interactive prototype MUST be delivered as a single self-contained `.html` file that the operator can open directly as one file in any browser (`file://`) with zero build step and zero local server.**

- Keep all application markup, CSS (`<style>`), JavaScript (`<script>`), and seed data inside that one `.html` file — **no local server, no bundler/build step, and no `fetch()` to local relative files** that fail under `file://` CORS.
- **CDNs are allowed** (e.g., Tailwind CDN, Google Fonts, Lucide/Chart.js/D3/Alpine/React via jsDelivr, unpkg, cdnjs, or esm.sh) when they make the prototype sharper or faster to iterate, as long as the `.html` file still opens directly via `file://` with no local server. (Note: prefer classic UMD/CDN `<script src="...">` tags over relative ES module imports that break under `file://` CORS.)
- **Persist state to `localStorage` or `IndexedDB` with a Reset / Clear control:** Save interactive prototype state (edits, created/deleted items, filters, form state, active variant/theme) under a prototype-namespaced key/store (e.g., `jstack-proto:<slug>:v1`) so reloading the `.html` file preserves the operator's session, with a graceful in-memory fallback if storage is blocked. ALWAYS include a visible **Reset / Clear State** button in the prototype toolbar that clears persisted storage and restores the default seed data.
- Use realistic domain data and copy (never "Lorem ipsum" or placeholder boxes).
- **At least 3 genuinely distinct variants (`exhaust-the-design-space`):** Package **all variants (3+)** inside the same single `.html` file behind a clean top/floating **variant switcher bar** (keyboard shortcuts `1`/`2`/`3`… + side-by-side or instant toggle, state toggles for empty/loading/error/populated states, and the **Reset / Clear State** control).
- Save outside production source paths (e.g., `prototypes/<slug>.html` or `/tmp/prototypes/<slug>.html` — never leave throwaway mockups in a shipping PR unless explicitly requested).

*(Only for pure non-UI backend/algorithm/data-structure empirical forks with zero visual/workflow surface may you use a standalone runnable script instead — and even then, prefer generating a single self-contained `.html` interactive comparison viewer when visualizing tradeoffs or benchmarks helps the operator decide.)*

---

## Steps

1. **Frame the exact decision:** State the specific product, UX, or behavioral fork this prototype must settle — and what observation would pick a winner. Check `docs/psp/05-taste-and-interaction.md` (if present) and `../../ux-design/SKILL.md` so variants honor aesthetic direction, WCAG 2.2 AA contrast/focus, and anti-AI-slop rules.
2. **Design at least 3 genuinely distinct variants (`exhaust-the-design-space`):** Do not produce cosmetic color swaps. Vary the actual interaction model, information hierarchy, or workflow structure (e.g., *Variant A: Subtractive/Minimal*, *Variant B: Power-User Keyboard-First*, *Variant C: Guided/AI-Assisted*).
3. **Build the single self-contained `.html` file:**
   - Single file (`<slug>-prototype.html`), opens directly via `file://` with zero build step and zero local server (CDNs allowed for fonts/CSS/icons/libraries).
   - Built-in toolbar/switcher bar to flip between variants, toggle realistic UI states (`populated`, `empty`, `loading`, `error`), and **Reset / Clear State** back to clean defaults.
   - Interactive controls actually work and **persist state to `localStorage` or `IndexedDB`** (filtering, CRUD edits, modals via native `<dialog>`, form validation, drag/click feedback, inline state transitions) so reloading preserves changes until reset.
4. **Self-verify the file:** Open/render it in a headless browser (Playwright/CDP if available) or audit with `ux-design/scripts/design_audit.py` + `unslop/scripts/css-audit.js` to confirm zero JS console errors, crisp layout across desktop/mobile widths, working variant switching, state surviving a page reload via `localStorage`/`IndexedDB`, and clean restoration via **Reset / Clear State**.
5. **Observe, recommend & pause for final prototype approval:** Summarize each variant's strengths, trade-offs, and PSP taste alignment in a tight comparison table and state your concrete recommendation. **Stop here and wait for the operator to explicitly approve the final prototype (or request another iteration)** before moving to `playbooks/spec-and-scenarios.md` or `playbooks/feature.md` — never jump straight into production code without approval.

---

## AI-Native Product Prototypes (When Prototyping AI-Enabled Products)

When the product under test uses ML, LLM tasks, workflows, or agents, make the prototype prove **AI-enables-everything and shift-left discipline** directly in the interactive experience (using realistic simulated/mock server responses in-browser — still zero local server):

- **Show the compute tier (`L0–L4`):** Tag each automated step with its tier (`L0 Deterministic`, `L1 Classical ML`, `L2 LLM Task`, `L3 Workflow`, `L4 Agent`) and make at least one variant compare a leaner lower-tier fast-path against a heavier agentic path.
- **Surface confidence & HITL curation:** Display per-step confidence scores (`0.0–1.0`), include a toggleable **Low-Confidence Review** state where a human corrects an uncertain output and promotes it into the golden eval set.
- **Expose mock telemetry & shift-left visibility:** Include a lightweight collapsible drawer/tab showing the simulated `ai_invocation_log`, `user_outcome_event`, and golden eval pass rate so stakeholders see how the system logs data to shift left over time.

**Reply:** Exact file path to the single self-contained `.html` mockup (confirming it opens directly in any browser with zero local server and persists state to `localStorage`/`IndexedDB` with a Reset/Clear option), variant comparison table, what you observed, your recommended direction, and a prompt for explicit final-prototype approval.
