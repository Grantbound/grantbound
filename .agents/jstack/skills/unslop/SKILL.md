---
name: unslop
description: >-
  Unified pre-review and pre-commit quality gate detecting and eliminating AI
  slop across four modes: PROSE (28 stable-numbered anti-AI writing rules +
  text-scanner.js), UI (design/CSS slop rules + css-audit.js), CODE (React,
  frontend, backend, and agentic code slop including slopsquatting, hallucinated
  APIs, gamed tests, and silent fallbacks + code-review.js,
  code_review_checklist.py, tech_debt_audit.py), and NO-COMMENTS (strict comment
  auditor via comment-auditor flagging workarounds for root-cause refactoring).
---

# Unslop & Quality Gate (`unslop`)

Strip AI tells, boilerplate, code smells, and workaround comments before opening a PR or sending user-facing prose. Replaces external IDE-specific `/deslop` dependencies with portable rules and runnable scripts.

| Mode | Scope | References & Scripts |
|---|---|---|
| **`PROSE`** | Replies, PRDs, RFCs, PR descriptions, docs, marketing/UI copy | Numbered rules below + [`references/text-slop.md`](references/text-slop.md) + `node scripts/text-scanner.js` |
| **`UI`** | HTML, CSS, Tailwind, JSX/TSX, Vue, Svelte | [`references/ui-slop.md`](references/ui-slop.md) + `node scripts/css-audit.js` |
| **`CODE`** | Frontend, backend, AI-authored diffs, tests, dependencies | [`references/code-slop.md`](references/code-slop.md) + `node scripts/code-review.js`, `python3 scripts/code_review_checklist.py`, `python3 scripts/tech_debt_audit.py` |
| **`NO-COMMENTS`** | Diff or scoped files prior to PR review | [`references/comment-auditor.md`](references/comment-auditor.md) |

---

## Mode 1: PROSE (Stable-Numbered Anti-Slop Rules)

Scan and rewrite text to remove AI tells while preserving meaning and tone. Rule numbers are stable IDs cited by other skills.

- **3.** No trailing `-ing` phrases that add no fact (`"highlighting..."`, `"ensuring..."`).
- **5.** No vague attributions (`"experts believe"`). Name the source or delete.
- **7.** No AI vocabulary: `additionally`, `crucial`, `delve`, `enhance`, `foster`, `landscape`, `pivotal`, `showcase`, `testament`, `underscore`, `vibrant`.
- **8.** Say `is` or `has`, not `serves as`, `stands as`, `boasts`, `features`.
- **9.** No `"not just X, but Y"`. State the point directly.
- **10.** Do not force ideas into threes.
- **11.** One name per thing. Repeat it.
- **12.** No `"from X to Y"` unless X and Y sit on a real scale.
- **13.** No em dashes, en dashes, or hyphens used as dashes, and no parentheses in their place. Use a period or comma.
- **14.** A colon goes before a list or example, never mid-sentence as a connector.
- **15.** Do not bold every proper noun or acronym.
- **16.** No bold label and colon that restates its line (`**Performance:** Performance improved...`). A bold lead-in ending in a period that adds new detail is fine.
- **17.** Sentence-case headings.
- **18.** No decorative emojis.
- **19.** Straight quotes.
- **20.** No chatbot phrases (`"I hope this helps!"`, `"Let me know if..."`).
- **22.** No praise or agreement openers. Respond directly.
- **23.** Cut filler (`"in order to"` → `"to"`; delete `"it is important to note that"`).
- **24.** One hedge at most: `"may"`.
- **25.** No generic conclusions. State concrete plans or facts.
- **26.** No abstract metaphor nouns: `substrate`, `wedge`, `vector`, `nexus`, `primitive`, `harness`, `surface`, `scaffolding`, `paradigm`, `ratchet`, `north star`, `flywheel` (except when quoting an established proper term). Use the concrete word.
- **27.** Say what it does, not how it feels. Name the mechanism or number. Cut any sentence that could appear unchanged in another project's docs.
- **28.** One idea per sentence. Split sentences the reader must reread.
- **29.** Active voice. Name the actor unless unknown or irrelevant.
- **30.** Cut adverbs or pick a stronger verb. Give the number.
- **31.** Use the plain word: `use`, not `utilize` or `leverage`.
- **32.** No metaphor, aphorism, personified code, or figurative verb where a literal phrase exists.
- **33.** Write whole sentences with articles and verbs. Spell out arrows and abbreviations in final prose.

For bulk text scans, run `node scripts/text-scanner.js <path>` and consult [`references/text-slop.md`](references/text-slop.md).

---

## Mode 2: UI (Visual & Interaction Slop)

Read [`references/ui-slop.md`](references/ui-slop.md) and run `node scripts/css-audit.js <path>` (plus `ux-design`'s `design_audit.py --strict` when auditing full apps). Flag and remediate:
- Generic default typography (`Inter`/`Geist` untouched, timid 400–500 weights, decorative monospace eyebrows everywhere)
- Default purple/indigo gradients or dark-stone + neon/amber glow blobs; pure `#ffffff` with zero tonal layering
- Cookie-cutter 3-column icon cards, pulsing `"✨ AI-Powered"` hero pills, emoji-as-icons, fabricated vanity stats
- Missing loading, empty, error, focus-visible, or reduced-motion states; hover-only dropdowns; silent disabled buttons

---

## Mode 3: CODE (Frontend, Backend & AI-Authored Diff Audit)

Read [`references/code-slop.md`](references/code-slop.md) and run automated checks on touched files:
```bash
node scripts/code-review.js --dir <path>
python3 scripts/code_review_checklist.py --dir <path>   # or --file <file> / --diff
python3 scripts/tech_debt_audit.py --dir <path>
```

Explicitly audit every AI-authored diff for the five high-severity agentic failure modes:
1. **Slopsquatting & hallucinated dependencies:** Confirm every newly added package exists legitimately on its registry with real maintainer history.
2. **Hallucinated APIs, CLI flags, or config keys:** Verify library methods, flags, headers, and schema fields actually exist in the pinned version.
3. **Weakened or gamed tests:** Reject deleted assertions, `.skip`, overly permissive mocks, or tautologies (`assert True`, `expect(x).toBeDefined()`).
4. **Silent mock/default fallbacks:** Reject `try/catch` blocks that swallow errors and return placeholder/hardcoded data instead of failing closed or propagating typed errors.
5. **Hidden assumptions:** Require the PR body to list an explicit **`## Unresolved Assumptions`** section covering edge cases, auth, concurrency, and failure modes.

For each flagged item, output: Severity (`CRITICAL` / `MEDIUM` / `MINOR`), location, **Why it is slop**, **Before**, **After**, and **Rule/Principle**. End with Slop Density (`Low` / `Medium` / `High` / `Severe`) and Top 3 highest-impact fixes.

---

## Mode 4: NO-COMMENTS (Pre-Review Comment & Workaround Strip)

Scope defaults to the files named by the caller or the current branch diff against trunk (`main`).

1. **Audit comments directly in the main agent (default):** Apply the rubric in [`references/comment-auditor.md`](references/comment-auditor.md) directly against the scoped diff so no unnecessary subagent is spawned for routine PRs. Only spawn a read-only `ROLE: SCOUT` comment auditor on large multi-file diffs (>500 changed lines) where fresh-context independence helps.
2. **Verify every keep/rewrite call:** Verify any `"IMPORTANT"` / `"do not remove"` claim by tracing the symbol or running `investigate` (`WHY` mode). Check for missed lint/type suppressions (`@ts-ignore`, `eslint-disable`, `# noqa`).
3. **Fix root causes, not comments:**
   - Apply trivial accepted comment deletions directly.
   - For any symbol flagged `REWRITE` (workaround comment masking a design flaw in *our* code), run `architect` (`MICRO`) if structural and implement the smallest root-cause reshape so the behavior is obvious without prose.
4. **Encode constraint comments:** For surviving comments stating an invariant (`do not remove`, `must stay in sync with X`), propose the cheapest mechanical check (type, runtime assertion, test, or lint whose error names the fix). Once approved (or pre-approved in autonomous mode), encode the check and delete the comment.
5. **Report:** Touched files, deleted comment count, `REWRITE` refactors landed, structural constraints encoded, and open items.

---

## Bundled References & Executable Scripts

- [`references/text-slop.md`](references/text-slop.md) — Prose & copywriting slop catalog
- [`references/ui-slop.md`](references/ui-slop.md) — UI & design slop catalog
- [`references/code-slop.md`](references/code-slop.md) — React, frontend, backend & agentic code slop catalog
- [`references/comment-auditor.md`](references/comment-auditor.md) — Portable read-only comment & workaround auditor prompt
- [`scripts/text-scanner.js`](scripts/text-scanner.js) — Bulk prose AI-slop scanner (`--help`)
- [`scripts/css-audit.js`](scripts/css-audit.js) — CSS/HTML/JSX generic AI UI detector (`--help`)
- [`scripts/code-review.js`](scripts/code-review.js) — JS/TS/React AI code anti-pattern scanner (`--help`)
- [`scripts/code_review_checklist.py`](scripts/code_review_checklist.py) — Automated code review checklist runner
- [`scripts/tech_debt_audit.py`](scripts/tech_debt_audit.py) — Technical debt scanner
