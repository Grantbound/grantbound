# Editorial HTML Brief Design System (`system-atlas`)

Use this craft bar whenever authoring a **Repo Architecture & Factory Brief** (`docs/factory-cockpit.html`) or **Per-PR Interactive Review Surface** (`.audit/pr-<slug>-review.html`).

## Non-Negotiable Quality Rules

1. **Synthesize real meaning — never dump raw file counts or empty tables.**
   - Read the actual code, specs, ADRs, linters, and recent commits before writing a single tag.
   - Omit any section that has nothing real to show (never render placeholder boxes like *"No screenshots found"* or *"No formal specs yet"*).
   - Never invent synthetic readiness percentages from naive filename checks; write an honest, evidence-backed engineering assessment instead.
2. **Single self-contained `.html` file, zero local server, zero broken offline/CSP dependencies:**
   - Must open directly via `file://` and inside sandboxed HTML preview iframes with zero build step and zero local server.
   - Render all diagrams and sparklines as zero-dependency inline `<svg>` so nothing breaks offline or under strict preview CSP rules.
3. **Interactive state persisted to `localStorage` with Reset / Clear:**
   - Persist theme preference (`light`/`dark`), active tab, collapsible deck state, diagram selection, and triage queues under a namespaced key (`jstack-brief:<repo>:v2`).
   - Always include a visible **Reset / Clear State** button in the header (and mobile settings drawer).
4. **Visual, Accessibility, and Plain-English Standards:**
   - Warm-neutral canvas (`#f6f6f3` light / `#10100f` dark), crisp 1px borders, calm semantic accents (`blue`, `green`, `amber`, `red`, `purple`, `teal`), zero neon glow blobs or AI-slop gradients.
   - Always include `[hidden] { display: none !important; }` so display rules never override HTML `hidden`.
   - Mobile-first (`<= 680px` equal-flex visible tab bar with zero hidden horizontal scroll, secondary controls tucked behind a `⚙` drawer, responsive tables, and vertical Top -> Center -> Bottom SVG diagram flip at `<= 640px`).
   - **Plain-English Copy + Hover/Tap `?` Tooltips + Zero Em-Dashes:** Avoid cryptic jargon and never use em-dashes (`—`) in cockpit prose. Pair every non-obvious concept with an accessible `?` tooltip button that works on desktop hover/focus and mobile tap (bottom card with `×` close on phones).
   - Keep visual flow diagrams crisp (**<=6–8 meaningful nodes** per diagram, plain English labels, real file citations).

## Required Components to Include

### For Repo Factory Briefs (`docs/factory-cockpit.html`)
- **30-Second Health Pulse + Collapsible Latest-PR Command Deck (V3 Shell):** Slim sticky pulse bar showing grounded CI status, latest PR, strategy alignment, and real linter bypass count (`Theme` and `Reset / Clear State` in header / mobile `⚙` drawer). Below it, a collapsible Latest-PR Command Deck summarizes touched infrastructure, newly added checks, test sandbox status, and quick-jump buttons to Architecture and Prototypes above an always-visible equal-flex 5-tab bar (`Factory Status`, `Architecture`, `Checks & Lints`, `Infra & Tasks`, `Prototypes`).
- **Tab 1 (`Factory Status`):** 4 SVG trend sparklines (*Automated Checks*, *Hidden E2E Checks*, *Linter Bypasses*, *Review-to-Lint Rate*) with plain-English hints and `?` tooltips, a Product Strategy (`PSP.md`) alignment card, a Latest PR summary card, and a responsive PR History table.
- **Tab 2 (`Architecture`, `id="dep-explorer"`):** Pinned Big-Picture System Topology minimap with clickable deployment layers and service chips above a 100%-width pan/zoom inline `<svg>` stage (`Fit`, `+`, `-`) and slim bottom detail strip. Use **real infrastructure-typed SVG shapes** and explicit transport protocols inside node subtitles:
  - **Browser SPA / ADE Host:** Window chrome header with dots
  - **Cloud Run / App Container / Local CLI Service:** Container box with crisp left runtime accent stripe
  - **Pub/Sub / Queue / Event Stream:** Stadium/pill pipe shape
  - **Database / Git / File Storage:** True SVG cylinder (`<path>` + `<ellipse>`)
  - **External 3rd-Party HTTPS API / Cloud Service:** Dashed external boundary
  - **PR Change Highlighting & Diff Tooltips:** Highlight changed subsystems in layer view AND changed internal child nodes in drill-down view with an amber `PR #N` badge, attach hover/tap tooltips describing the exact difference on every highlighted SVG node, and display a concise PR change summary callout in the bottom detail strip.
  - Automatically switch the SVG layout from horizontal (Left -> Center -> Right) to vertical (Top -> Center -> Bottom) at `<= 640px`.
- **Tab 3 (`Checks & Lints`):** Recently added lints/verifications, past bugs converted into permanent checks, and an interactive *Suggested Next Checks to Automate* triage queue persisted to `localStorage`.
- **Tab 4 (`Infra & Tasks`):** Repo infrastructure / Cloud Test Sandbox tree, Planned Task Specs outline, and active repo skills/playbooks usage meters.
- **Tab 5 (`Prototypes`):** Toggleable live `<iframe srcdoc>` preview of the latest single-HTML prototype plus Download HTML buttons for recent prototypes (or an honest note when no prototypes exist yet).

### For Per-PR Interactive Review Surfaces (`.audit/pr-<slug>-review.html`)
- **Blast-Radius Safety Fact** (from `investigate` `BLAST-RADIUS` — executed proof, never vague assertions).
- **Architecture Delta** (focused flow diagram + table of *only* the boundaries/contracts touched and any new code suppressions).
- **Proof & Visual Captures** (embedded Playwright screenshots or executed command outputs).
- **Interactive Assumption Triage:** `Accept` / `Shift Left` / `Block` buttons + reviewer notes saved in `localStorage` + **1-click Copy Review Verdict** + **Reset / Clear State**.
