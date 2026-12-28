# Visual Teaching & Progressive Diagram Craft (`investigate` `TEACH`)

**Explain what a thing is, how it works, and why it is built that way in one plain account at the reader's pace. The goal is genuine understanding, not editing code or putting on a lecture.**

---

## 1. Delegate Digging to `HOW` and `WHY`

1. Orient briefly on what the work is and what it touches, then run `investigate` **`HOW`** (architecture/flow) and **`WHY`** (git/PR/ADR history) in parallel. Match scope to the question: both for a subsystem, one if enough for a small change.
2. Blend what they find into one plain explanation. Reword freely for teaching, **except preserve `WHY`'s confidence language intact** (its hedges and "record does not say" flags are findings, not style).
3. Pick the few concepts the reader needs to walk away understanding based on *why* they are asking (about to modify it, reviewing it, debugging it, onboarding) and what they already know from the conversation. Do not quiz them; skip what they clearly already know and put depth where their question sits.

---

## 2. Plain Definition First, Zero Teaching Theater

- **Lead with a plain spoken definition:** Name the thing in general terms the way a senior engineer says it out loud, then tie it directly to the case in front of you (`"In X, we use this to..."`), then build out the concrete mechanism, deeper reasons, and edge cases.
- **Walk real user/runtime execution:** Trace what happens step by step as a user or request moves through the system when that makes the idea click. Listing functions and constants is reference, not teaching.
- **Give the smallest complete answer first:** Start with a tight, complete explanation (a couple of sentences or one small mental model) and let the reader steer deeper. Never dump a wall of text.
- **Ban lecture theater & framing labels:**
  - Never print labels like `"the one idea to hold onto"`, `"the key insight"`, `"at its core"`, `"TL;DR"`, `"Pause"`, `"here is where it gets interesting"`, or `"this is the tricky part"`.
  - Never quiz the reader or ask them to repeat something back. Just explain cleanly and offer concrete follow-up threads.

---

## 3. Show, Don't Only Tell: Progressive Diagrams & Whiteboard Visuals

Draw whenever a picture lands faster than words (and open the real diff, code, or debugger when that lands fastest).

### A. Progressive Build-Up Rule (3+ Moving Parts)
- For anything with **3 or more moving parts**, do **not** dump one crowded all-at-once diagram (an all-at-once diagram saved for the end is reference, not teaching).
- Draw a short series of small diagrams where each diagram **redraws the previous one and adds a single piece** so the reader watches the system assemble:
  - Diagram 1: `A -> B`
  - Diagram 2: `A -> B -> C`
  - Diagram 3: `A -> B -> C` plus return edge or failure/retry branch.
- Keep each diagram tight (max ~6 boxes, plain labels).

### B. Match the Visual Medium to the Idea
- **Mermaid / Inline SVG:** Best for flows, state transitions, protocols, and layered structures where labels carry the meaning.
- **Marker-on-Whiteboard Generated Images (`generate_image` when available):** When the concept is **spatial** (UI layout, overlapping layers, scroll virtualization buffers, memory/ring-buffer geometry, before-and-after visual comparisons), generate a clean marker-on-whiteboard diagram with **only a few short labels** (image models garble dense text). Apply the same progressive build-up rule to generated images.
- **Interactive Single-HTML Explainer (`system-atlas` `VISUAL-EXPLAINER`):** When the reader wants to click through a state machine, inspect guards/invariants, or step through a multi-file PR flow interactively, pair with [`../../system-atlas/references/visual-explainer.md`](../../system-atlas/references/visual-explainer.md) and [`../../formal-verification/SKILL.md`](../../formal-verification/SKILL.md) (`VISUALIZE` / `scripts/statechart`).
- A single simple point needs no figure.

---

## 4. Spoken Prose Discipline (`unslop` `PROSE` Mode)

- Write tight, active spoken English, not terse fragments and not padded essays.
- Target density: *"Virtualization runs in two parts, one for rendering and one for loading from disk. When an item scrolls out past the buffer, both its DOM node and its in-memory data are evicted."*
- Normal sentence case. **No em dashes.** Prefer periods over stacked commas (one or two commas per sentence; split long chains).
- Give each concept one name and keep it. Cut mirror sentences (`"A without B, or B without A"`) and tidy closers (`"the rest follows"`, `"it all falls out"`).
- **Reply voice:** Deliver the explanation itself, never a meta-report about what you ran or looked up.
