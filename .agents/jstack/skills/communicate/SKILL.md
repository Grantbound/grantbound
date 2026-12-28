---
name: communicate
description: >-
  Human-facing communication, async decision briefings, technical writing, and
  auditable decision trails with three modes: CATCH-UP (plain-English async
  catch-up with inline visuals and decidable action items, plus optional
  subtitled slide video mode), TRAIL (append-only formula-safe TSV decision log
  via scripts/log.sh with transcript audit and cross-vendor review), and DOCS
  (Diátaxis + Google developer style + STE + Global English standard for RFCs,
  docs, READMEs, PR descriptions, and commits).
---

# Communicate (`communicate`)

Keep humans effortlessly in the loop without drowning them in jargon, logs, or walls of prose.

| Mode | When to Use | Bundled Tooling |
|---|---|---|
| **`CATCH-UP`** | Catch the human up on what changed since their last message + every decision waiting on them (optionally as a short subtitled slide video) | Inline Mermaid / screenshots / optional local ffmpeg slide video |
| **`TRAIL`** | Maintain a reviewable append-only decision log for long, multi-phase, or autonomous factory runs | [`scripts/log.sh`](scripts/log.sh), [`references/decision-log-template.tsv`](references/decision-log-template.tsv) |
| **`DOCS`** | Write or review docs, RFCs, READMEs, PR descriptions, or commit messages | Layered Diátaxis + Google + STE + Global English + `unslop` |

---

## Mode 1: CATCH-UP (Async Human Decision Brief)

Read-only catch-up covering **only** what changed since the operator's last message (subagent outputs and notifications are not operator messages). Write in plain spoken English (no jargon, hashes, paths, commands, or build numbers unless required to act).

### 1. Gather Truth First
- Stay read-only (do not edit code, launch jobs, or post externally).
- Verify current PR, CI, and worker states against live tools; correct any stale numbers.
- Separate **action items** (only calls requiring the human: product choice, approval, irreversible action, missing access) from agent-owned work. Never invent fake action items.

### 2. Structure the Reply
Spend words on the decisions, not narration (<100 words for "what happened", ~30 words per action item; never drop items to meet a word target):
1. **Opening line:** One short sentence naming what waits on the user (or stating nothing does).
2. **Visuals first (when helpful):** Embed actual captured screenshots/videos inline, or draw small Mermaid diagrams (≤6 boxes, ≤8 words/box, plain labels — never draw status lists or tables as visuals; never invent numbers or uncaptured screenshots).
3. **What happened:** One spoken bullet per user request (what changed for the user + live status), followed by ≤3 takeaway lines and 1 line naming remaining agent-owned work.
4. **Action items (decidable from the reply alone):** Group shared calls together, riskiest first. For each item include: the exact call, **your recommendation**, what changes for users, evidence behind your pick, explicit risk (even if low), and links. For option calls, list every option's gain and cost.

### Optional Sub-Mode: Video Catch-Up (`catch-up --video` / "as a video")
When the operator asks for a video brief, follow [`references/video-catchup.md`](references/video-catchup.md) in full: render a **short silent subtitled landscape MP4 slide deck** outside the repo (e.g., `/tmp/catch-up-<slug>.mp4`), evolving one visual metaphor across ≤10 slides (zero bullet or table slides), burning a ~10-word bottom subtitle strip into every frame with hold ≥1s per 3 *added* words, and verifying rendered frames + frame-matched hold durations at chat size before embedding.

---

## Mode 2: TRAIL (Auditable Decision Log — `show-me-your-work`)

Keep one canonical append-only 6-column TSV log (`ts`, `phase`, `decision`, `why`, `evidence`, `result`) for autonomous, multi-phase, or overnight runs.

- **Location:** Local by default (`decisions.tsv` or `.audit/<task-slug>.tsv`, gitignored). Commit only when a PR reviewer needs the trail to trust the work.
- **Logging helper (formula-injection safe):**
  ```bash
  bash scripts/log.sh <logfile> <phase> <decision> <why> <evidence> <result>
  ```
  `scripts/log.sh` stamps ISO-8601 `ts`, initializes the header safely (`>>`), strips stray tabs/newlines, and prefixes spreadsheet formula characters (`=`, `+`, `-`, `@`) with `'`.
- **What to log:** Real decision points, forks chosen, completed units + proof pointers (`commit SHA`, `PR #`, `file:line`, screenshot/artifact path — never prose paragraphs), pivots/reverts, blockers, and one row per autonomous loop iteration. Keep text plain and unslopped.
- **Multi-run handoff (`start` rows):** When a fresh session/agent appends to an existing log, its first row uses `phase: start`, naming the prior unowned `ts` range in `decision` and this run's ID in `evidence`.
- **Append-only invariant:** Never edit or delete prior rows. Supersede mistakes or inaccurate rows with a new row explaining what actually happened.

### Mandatory End-of-Run Audit & Cross-Vendor Review
1. **Transcript truth audit:** Compare this run's rows against the actual workspace session transcript (see `docs/harness/` for ADE transcript path; never read unrelated projects). Confirm every row reflects a real action, every evidence pointer resolves, and no major pivot was omitted. Append superseding rows for any discrepancy.
2. **Cross-vendor "Attention" review:** Spawn a fresh read-only subagent on another vendor (via `orchestrate`'s 3-tier fallback; label `same-vendor fallback` if only one vendor is configured) to read the trail + transcript and flag weak evidence, skipped proofs, risky choices, or skim-misses. End the final reply with an **`Attention`** section starting with `reviewed by <model>` (or `"No flags"`).

---

## Mode 3: DOCS (Layered Technical Writing Standard)

Write so a tired engineer or PM understands on the first read. Cut every word that does no work. Apply `unslop` (`PROSE` mode) to every document.

1. **Pick one Diátaxis mode per doc (never mix; split and link):**
   - **Tutorial** (learning by doing; visible result every step)
   - **How-to** (steps to a goal; action-only, assumes competence)
   - **Reference** (dry, complete facts mirroring system structure)
   - **Explanation** (understanding & why; design decisions, trade-offs — *opinion allowed here only*)
2. **Google Developer Style:** Address the reader as `"you"` in present tense; active voice; imperative commands; condition before instruction; common case first; descriptive link text; sentence-case headings; no `"simply"`, `"easy"`, `"quickly"`, or `"etc."`; real symbol/file/flag names in code font.
3. **STE Clarity:** One instruction per sentence (≤20 words for instructions, ≤25 elsewhere); warning before the guarded step; one word per meaning; avoid `-ing` constructions.
4. **Global English:** Keep `"only"` and `"not"` next to what they modify; break long noun strings; ensure every `"it"`/`"they"`/`"this"` has one clear antecedent; no semicolons, em dashes, slashes, `(s)`, idioms, or Latin abbreviations.
5. **PR Descriptions & Commits:** Apply layers 2–4 + `unslop`. Keep PR bodies under 40 lines as a 1-minute briefing (`Why`, `What changed`, `Scope`, `Tradeoffs`, `Blast Radius`, `Unresolved Assumptions`, `Verification`) — link long logs/tables instead of pasting them. Make every count or directory claim true at the commit that lands it.

---

## Bundled Scripts, References & Templates

- [`scripts/log.sh`](scripts/log.sh) — Append-only, spreadsheet-formula-safe TSV logger
- [`references/decision-log-template.tsv`](references/decision-log-template.tsv) — Canonical 6-column TSV header
- [`references/video-catchup.md`](references/video-catchup.md) — Full slide-craft, subtitle strip, reading-time hold math, and frame-verification spec for `CATCH-UP --video`
