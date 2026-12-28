---
name: system-atlas
description: >-
  Defeat cognitive debt for humans and give coding agents fast, grounded
  system context across four modes: BRIEF (per-repo Architecture & AI-Native
  Factory Brief at docs/factory-cockpit.html), PR-REVIEW (gitignored per-PR
  interactive review surface at .audit/pr-<slug>-review.html), CONTEXT-MAP
  (human-owned docs/system-context.md + deterministic docs/code-map.md), and
  VISUAL-EXPLAINER (interactive step-through PR/subsystem visual explainer
  using formal-verification scripts/statechart + inline/Pele SVGs included on
  every PR that generates or updates a Factory Cockpit).
---

# System Atlas, Context Maps & Visual Explainers (`system-atlas`)

> **Separate "reading every line of boilerplate" from "owning the mental model."** Never generate shallow folder-count HTML dumps or maintain hand-written file lists that drift out of date. Run [`scripts/gather_facts.py`](scripts/gather_facts.py) for grounded numbers and module maps, pair with concise production facts in `docs/system-context.md`, and author sharp single-HTML briefs and interactive statechart explainers for humans.

HTML outputs (`BRIEF`, `PR-REVIEW`, and `VISUAL-EXPLAINER`) follow [`references/html-design-system.md`](references/html-design-system.md): **single self-contained `.html` file**, opens directly via `file://` with **zero local server**, CDNs allowed (with clean offline fallback), and `localStorage` persistence with a visible **Reset / Clear State** button.

| Mode | Output Artifact | When to Run | Commit to Git? |
|---|---|---|---|
| **`BRIEF`** | `docs/factory-cockpit.html` | Repo onboarding, `playbooks/repo-hardening.md`, and **after meaningful architectural, functional, or guardrail PRs** (pairs with `VISUAL-EXPLAINER` on every cockpit-updating PR) | Yes (updated only on meaningful changes) |
| **`PR-REVIEW`** | `.audit/pr-<slug>-review.html` | Before opening/merging any non-trivial PR (`playbooks/opening-a-pr.md`, `playbooks/factory-run.md`) to review boundaries, proofs, screenshots, interactive statecharts, and unresolved assumptions | No (gitignored under `.audit/`) |
| **`CONTEXT-MAP`** | `docs/system-context.md` + `docs/code-map.md` | Repo bootstrap (`setup.md`, `repo-hardening.md`) and whenever production scale, worker/replica counts, invariants, or module boundaries change | Yes (keep `system-context.md` human-curated ~60-80 lines; auto-generate `code-map.md`) |
| **`VISUAL-EXPLAINER`** | Embedded in PR cockpit/review or `.audit/explainer-<slug>.html` | Automatically on every PR that generates/updates a Factory Cockpit, or standalone to explain complex flows, diffs, and state machines via `formal-verification` (`scripts/statechart`) | Only when embedded in `docs/factory-cockpit.html`; standalone files stay gitignored under `.audit/` |

---

## Mode 1: BRIEF (Agent-Authored Per-Repo Architecture & Factory Brief)

1. **Gather grounded facts first (never guess counts or suppressions):**
   ```bash
   python3 -B scripts/gather_facts.py --repo . --mode repo
   ```
2. **Read the real system before writing HTML:**
   - Read `docs/system-context.md` and `docs/code-map.md` (if present), plus the entry points, core modules, data/schema models, CI/linter configs, `docs/psp/` (if present), `docs/adr/`, `verify-*/`, and the last 5-10 meaningful commits/PRs.
   - Understand *how* the system works end-to-end, *why* its key boundaries exist, what actually changed recently for users, and what mechanical checks protect it today.
3. **Author or update `docs/factory-cockpit.html`** following [`references/html-design-system.md`](references/html-design-system.md) and [`references/visual-explainer.md`](references/visual-explainer.md):
   - **Plain English + Interactive `?` Tooltips (Zero Jargon, Zero Em-Dashes):** Never use cryptic internal buzzwords without plain labels (use *Automated Checks*, *Hidden E2E Checks*, *Linter Bypasses*, *Review-to-Lint Rate*, *Cloud Test Sandboxes*, *Planned Task Specs*). Attach hover + mobile-tap `?` tooltips to every metric and concept, and avoid em-dashes in UI copy.
   - **V3 PR Command Deck + Equal-Flex 5-Tab Bar:** Pin a slim 30-second health bar at the top plus a collapsible Latest-PR Command Deck above an always-visible 5-tab bar (desktop + mobile, zero hidden horizontal scrolling):
     1. **`Factory Status`:** 4 SVG trend sparklines across recent PRs, Product Strategy (`PSP.md`) alignment check, Latest PR summary, and PR-by-PR history table.
     2. **`Architecture` (`id="dep-explorer"`):** Pinned Big-Picture System Topology minimap + 100%-width pan/zoom inline `<svg>` stage showing **real infrastructure shapes and protocols** (Browser SPA chrome, Cloud Run / App Container boxes, Pub/Sub / Queue stadiums, Database / Storage cylinders, External HTTPS dashed boundaries, or honest CLI/ADE equivalents for non-server repos) with PR change highlights, interactive statechart / visual explainer step-through for touched flows (`VISUAL-EXPLAINER`), and automatic vertical mobile layout (`<= 640px`).
     3. **`Checks & Lints`:** Recently added automated checks, past bugs converted into permanent lints/tests, and an interactive triage queue for suggested next checks to automate (`localStorage` + Reset).
     4. **`Infra & Tasks`:** Cloud Test Sandbox (`infra/cde/` or repo automation) file tree, Planned Task Specs outline, and active repo skills/playbooks usage.
     5. **`Prototypes`:** Hybrid preview embedding the latest single-HTML prototype in a toggleable `<iframe srcdoc>` plus Download HTML links for recent mockups.
   - **Omit fabricated data completely:** Never invent fake Cloud Run services, synthetic readiness scores, or empty placeholder boxes. Map the repository's actual runtimes honestly.
4. **Verify the HTML:** Confirm zero inline JavaScript syntax errors (`node` `vm.Script` check), zero em-dashes in rendered UI copy, pass `design_audit.py --strict` and `css-audit.js`, and test both desktop (`1280px`) and mobile (`390px`) layouts.

---

## Mode 2: PR-REVIEW (Per-PR Interactive Review Surface)

1. **Gather grounded PR diff facts:**
   ```bash
   python3 -B scripts/gather_facts.py --repo . --mode pr --base main
   ```
2. **Author `.audit/pr-<slug>-review.html`** (gitignored) following [`references/html-design-system.md`](references/html-design-system.md) and [`references/visual-explainer.md`](references/visual-explainer.md):
   - **Blast-Radius Safety Fact:** The one load-bearing fact this change is safe because of (from `investigate` `BLAST-RADIUS`: executed proof, never assertions).
   - **Interactive Visual Explainer & Statechart Delta:** Step-through clickable SVG/Mermaid statechart showing touched boundaries, states, guard conditions, and Before/After PR differences (compiled via `formal-verification` `scripts/statechart` whenever `.tla`/`.lean` specs exist, or extracted from real code transitions), plus loud warnings if `gather_facts.py` caught any newly added code suppressions.
   - **Functional Proof & Visual Captures:** Embedded Playwright screenshots (`populated`/`empty`/`loading`/`error`) or executed verification/holdout transcripts.
   - **Interactive Assumption Triage:** Every `Unresolved Assumption` rendered with **`Accept`**, **`Shift Left`**, and **`Block`** buttons + optional notes persisted in `localStorage`, a **Reset / Clear State** button, and a **1-click Copy Review Verdict** button exporting crisp Markdown back to GitHub or the coding agent.

---

## Mode 3: CONTEXT-MAP (Agent Production Context + Auto-Generated Code Map)

Coding agents should not guess user load, production replica counts, or spend 15 grep calls locating entry points. Split agent context into two small, complementary files linked from `AGENTS.md`:

1. **Create or update `docs/system-context.md` (human-owned, ~60-80 lines)** starting from [`templates/system-context-template.md`](templates/system-context-template.md):
   - Capture only facts source code alone cannot reveal: Architecture Stage (0-3), current DAU/MAU, avg/peak RPS, primary DB size, latency and infra budgets, deployed runtime topology with **exact replica/worker counts** (critical for locking and caching safety), and state/table ownership invariants.
   - Keep it honest: if the repository is a CLI, library, or docs/skills repo with no hosted server, state that explicitly instead of inventing fake traffic.
2. **Regenerate `docs/code-map.md` deterministically (never hand-edit):**
   ```bash
   python3 -B skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md
   ```
   - Extracts module inventory, entry files, scripts, top exported symbols/HTTP routes, internal `depends_on` / `used_by` edges, external manifests, factory surfaces, and active linter bypasses with zero volatile timestamps so diffs stay clean.
3. **Optional: Add reusable read-only prod telemetry scripts (for live hosted systems):**
   - For repos with production observability (Cloud Monitoring, Prometheus, Datadog, PostHog, BigQuery, or Postgres read replicas), scaffold a reusable read-only CLI script (e.g., `scripts/fetch_prod_stats.py`) using [`../task-as-code/SKILL.md`](../task-as-code/SKILL.md) and register its commands in Section 4 of `docs/system-context.md`.
   - Enforce three guardrails: **strictly read-only & aggregate-only** (zero PII or user rows), **keyless with graceful offline fallback** (ambient OIDC/CLI/env auth; never break local dev or PR CI when offline), and **on-demand stdout by default** (only commit `--update docs/system-context.md` refreshes into the `PROD-STATS` markers on an intentional cadence, never on every feature PR).
4. **Link both from `AGENTS.md`** so every agent reads `docs/system-context.md` and `docs/code-map.md` before grepping or editing code.

---

## Mode 4: VISUAL-EXPLAINER (Interactive PR & Statechart Walkthrough)

Run automatically on every PR that generates or updates a Factory Cockpit (`BRIEF`) or PR Review Surface (`PR-REVIEW`), and standalone whenever a reviewer needs a visual walkthrough of a complex diff or state machine. Follow [`references/visual-explainer.md`](references/visual-explainer.md):

1. **Use `formal-verification` (`scripts/statechart`) when formal models exist:** Compile touched `.tla` or `.lean` files via [`../formal-verification/SKILL.md`](../formal-verification/SKILL.md) (`VISUALIZE` mode) and render clean light/dark SVGs via [`../formal-verification/references/render.md`](../formal-verification/references/render.md) (`pele@1.9.0`), surfacing any bug or unproven paths in plain English.
2. **Extract real code statecharts when no formal model exists:** Map actual states, transitions, guards, error paths, and exact `file:line` references from the diff into a clickable inline `<svg>` with **Before PR / After PR** diff highlights and **Step 1 -> N** progressive walkthrough controls.
3. **Embed or stage cleanly:** Embed directly inside `docs/factory-cockpit.html` / `.audit/pr-<slug>-review.html` (or save standalone to `.audit/explainer-<slug>.html`, gitignored) with `localStorage` persistence, **Reset / Clear State**, zero em-dashes, and desktop + mobile responsiveness.

---

## Bundled Resources

| Path | Purpose |
|---|---|
| [`scripts/gather_facts.py`](scripts/gather_facts.py) | Read-only Python 3 fact collector (`--mode repo`, `--mode pr`, and `--mode codemap --out docs/code-map.md`) |
| [`templates/system-context-template.md`](templates/system-context-template.md) | Concise ~60-line template for `docs/system-context.md` (user load, stage, worker/replica counts, invariants, live telemetry commands) |
| [`references/html-design-system.md`](references/html-design-system.md) | Editorial precision HTML/CSS craft bar, interactivity rules, and anti-boilerplate checklist |
| [`references/visual-explainer.md`](references/visual-explainer.md) | Interactive PR Visual Explainer & `formal-verification` `scripts/statechart` integration blueprint |
