---
name: investigate
description: >-
  Read-only codebase and context intelligence skill with five modes: HOW
  (subsystem architecture walkthrough and ownership/layering), WHY (historical
  rationale from git commits, PRs, and decision records), TEACH (plain
  progressive diagram-by-diagram explanation combining HOW + WHY), BLAST-RADIUS
  (find non-grep-able breakage outside a diff and prove the one safety fact by
  running real code), and RECALL (rebuild recent context from workspace history
  and shared git/tracker/doc records into a tight current-state brief).
---

# Investigate (`investigate`)

Read-only exploration, decision archaeology, teaching, blast-radius proofs, and context reconstruction. Never modifies product code.

Pick the mode matching the question:

| Mode | Trigger / Question | Output |
|---|---|---|
| **`HOW`** | "How does X work?", "where should this live?", subsystem walkthrough | Architectural mental model for a senior engineer |
| **`WHY`** | "Why was X built this way?", design rationale, regression history | Cited historical read separating author quotes from inferences |
| **`TEACH`** | "Teach me X", "help me really understand this subsystem/change" | Plain conversational walkthrough built diagram by diagram |
| **`BLAST-RADIUS`** | "What could this break?", reviewing a risky or small diff | 5-level proof ladder + executed proof of the one safety fact |
| **`RECALL`** | "Catch me up on topic X", resuming work across sessions & records | Strict 4-part capsule (`Capsule`, `Threads`, `Problems`, `Next move`) |

---

## Mode 1: HOW (Subsystem Walkthrough)

If the scope is ambiguous, state your interpretation and explore (the operator can redirect).

1. Delegate to a read-only exploration subagent (or explore directly if subagents are unavailable) with the question and this brief:
   > Explore the codebase read-only and write an architectural explanation that an engineer unfamiliar with this area can read to build a solid mental model: overview, key concepts, runtime flow, ownership/layering, file pointers (`file:line`), and gotchas.
2. Present the explanation cleanly with only light edits for clarity. Cite real `file:line` paths; never guess callers or symbols.

---

## Mode 2: WHY (Historical Decision Archaeology)

Answer from **the record, not just the current code**:

1. Inspect git blame/log (`git log -S`, `git log -L`, commit bodies), PR discussions (`gh pr view` / forge CLI), `docs/adr/`, `docs/psp/decisions/PDR-*`, and issue trackers when the git trail is thin.
2. Quote or cite what the authors actually wrote (commit SHA, PR #, PDR/ADR ID).
3. Explicitly label your own deductions as **inferred**.
4. Explicitly state what the record does **not** answer instead of inventing rationale.

---

## Mode 3: TEACH (Progressive Diagram-by-Diagram & Whiteboard Explanation)

Help the reader genuinely understand a change or subsystem at their pace. Read [`references/visual-teaching.md`](references/visual-teaching.md) for the full progressive teaching, spatial whiteboard image, and anti-theater prose protocol:

1. Run **`HOW`** and **`WHY`** in parallel (preserving `WHY`'s confidence labels and gaps).
2. Explain in plain spoken language: plain definition first → concrete mechanism → smallest complete mental model first → stop and let the reader steer what comes next (no quiz theater or filler framing).
3. **Progressive & spatial visuals:** For 3+ moving parts, draw a progressive series of small Mermaid diagrams (building up one piece per diagram) and use marker-on-whiteboard generated images (`generate_image` when available) for spatial ideas like layout, overlap, scroll buffers, or before/after comparisons (or pair with `system-atlas` `VISUAL-EXPLAINER` for interactive clickable statecharts).
4. Filter through `unslop` prose rules (short active sentences, no em-dashes, no AI tells).

---

## Mode 4: BLAST-RADIUS (Prove What Else Could Break)

Listing direct callers is trivial — grep does that in a second. The job is finding breakage **beyond grep** and proving the one fact the change is safe because of by **running real code**.

### The 5-Level Proof Ladder
Push each load-bearing safety fact as far down this ladder as is cheap, and state where you stopped:
1. **Asserted** — worthless on its own.
2. **Cited** — real `file:line` or pinned library source.
3. **Walked** — traced failure path showing the bad case cannot reach.
4. **Executed** — small script or test calling the real code that fails loud if wrong.
5. **Reproduced** — verified in the running application.

### Steps
1. Read the full diff, commits, and symbols added/changed/deleted (including implicit behavior changes).
2. **Find the one fact it is safe because of** (e.g., *"this path only drops expired entries and never mutates active locks"*). Spend your energy proving or disproving that single load-bearing fact rather than listing speculative maybes.
3. **Look where grep stops:** pinned library source, local patches, async/microtask/teardown ordering, JSON/wire/DB column formats, cross-language readers, feature flags, and code 3 hops downstream.
4. **Prove the one fact:** Write and run a real script/test against the actual code/library and capture its output. For wide or high-stakes changes, escalate to `orchestrate` (`ARENA` mode) so multiple models hunt blind spots.
5. **Report cleanly:**
   - **What it does** (including non-obvious behavior)
   - **The one fact it is safe because of** (proof ladder level + executed output, or marked `unproven`)
   - **Confirmed risks** (`file:line`, how it breaks, likelihood, severity, proof/repro)
   - **Cleared** (what you checked and why it is safe)
   - **Before merge** (cheapest test/repro that guards the real bug)

---

## Mode 5: RECALL (Rebuild Current-State Context)

Rebuild working context on a topic across recent local sessions and shared project records without bloating the main context window.

1. **Lock scope:** Default to the last 7 days in the active workspace only (never read unrelated project histories).
2. **Parallel read-only sweep:**
   - **Local session history** (when available via the active ADE's workspace transcript path — see `docs/harness/`): grep for the topic in recency order and extract structured per-session notes.
   - **Shared project record** (mandatory whenever the topic names a feature, file, bug, or initiative): inspect `git log`/branches, open/merged PRs (`gh pr list`), issue tracker, `docs/psp/`, `docs/specs/feature_list.json`, and `docs/adr/`.
3. **Verify claims against live state:** Confirm every referenced PR, branch, commit, and ticket against live `git`/forge state (never trust stale chat summaries).
4. **Strict 4-part output (unslopped):**
   - **Capsule** (≤5 crisp bullets of current truth)
   - **Threads** (tagged `[merged #N]`, `[open PR #N]`, `[in flight <branch>]`, `[spec <path>]`, `[blocked]`)
   - **Problems** (≤5 unresolved risks, blockers, or stale assumptions)
   - **Next move** (the single sharpest next action)

---

## Bundled References

- [`references/visual-teaching.md`](references/visual-teaching.md) — Full progressive diagram-by-diagram teaching, spatial whiteboard image generation, and spoken prose craft for `TEACH` mode.
