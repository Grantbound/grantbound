# Playbook: Feature

**You own the mental model, target code reading, design, implementation, and proof in this single chat session. Write production code directly; spawn `SCOUT` subagents only for noisy research, disposable-CDE `ARENA` option bakeoffs, or high-risk verification.**

1. **PSP & Context Map Gate (Automatic when present):** Read `docs/psp/INDEX.md` (or `PSP.md`), `docs/system-context.md` (actual user load, SLOs, worker/replica counts, and invariants), and `docs/code-map.md` (module entry points and dependency edges) first. Check that the feature does not violate an Anti-Goal, Anti-Persona, Even-Over trade-off, or UX Smell Test. If it looks like a Level 0 bandaid or crosses a boundary, pause and run `playbooks/product-triage.md` before writing code.
2. **Read Target Code Directly, Architect & Declare Proof:** Jump straight to the affected files via `docs/code-map.md` and read them directly in the main agent (never delegate target-code reading to a subagent; use `ROLE: SCOUT` only for external web/library docs or noisy logs/traces). Run `../../architect/SKILL.md` (`MICRO` for module boundaries/data shape; `SYSTEM` + ADR for Type 1 decisions, plus `data-lifecycle.md` / `api-contracts.md` when touching schemas or APIs). For UI/UX changes, build a single-HTML prototype (`playbooks/prototype.md`); for non-UI features, draft a vertical-slice spec/design document (`spec-prd` or concise inline design spec) with acceptance criteria, explicit exclusions, and the exact proof artifact *before* modifying code.
3. **Execution-DAG & Concurrency Checkpoint + Pre-Implementation Approval Gate (Mandatory):**
   - **Blocking serial chunks:** Schemas, types, contracts, or migrations that must land first in the main agent.
   - **Option forks (`ARENA` scouts):** Any genuine architectural, UX, or methodology fork worth testing with 3-5 `ROLE: SCOUT` explorers in disposable CDEs/sandboxes (zero main-repo writes) before coding.
   - **Parallel candidates (explicit user opt-in only):** Disjoint file chunks where Writer `SWARM` would materially beat serial execution — show a compact Mermaid DAG and ask the operator before fanning out; otherwise run serially in this chat.
   - **Shared mutable state & join barrier:** Eliminate sharing first (`separate-before-serializing-shared-state`) and state where any parallel branches join back into the main agent.
   - **STOP — Human Interrupt Gate #1 (Final Prototype or Design/Spec Approval):** Never start implementing production code until the user explicitly approves the **final prototype** or **final design/spec document** (plus any opt-in Writer `SWARM` lanes). Bypass only if the user already approved the exact final artifact in this session or explicitly instructed to skip the spec.
4. **Build Directly (`implement`) & Restart Cleanly on Divergence (Only After Approval):**
   - **Main agent writes the production code directly** using `../../implement/SKILL.md` (`FEATURE` or `SCAFFOLD` mode): Make It Work -> Make It Right -> Make It Fast, Rule of Three, pure domain core, defensive defaults (timeouts, idempotency, fail-closed errors), observability/telemetry wiring (`operate` `INSTRUMENT`), and 2 AM readable code.
   - If Step 3 surfaced an open design fork, run `../../orchestrate/SKILL.md` (`ARENA` mode) first so scouts prove competing flows in disposable sandboxes, then synthesize and implement the winning design cleanly in the main agent.
   - **Kill & restart on divergence:** If an implementation accumulates workaround patches or fights the architecture after 2 failed correction loops, **do not sunk-cost patch it**. Discard the polluted branch, tighten the spec with what you learned, and restart cleanly from trunk.
   - For UI work, apply `../../ux-design/SKILL.md` (realistic domain data, all interactive/empty/error/loading states, WCAG 2.2 AA; run `design_audit.py --strict`).
   - Update `feature_list.json` (`passes: true`) **only** after each requirement's verification command exits `0`.
5. **Quality, Security & Live Verification:**
   - Run `../../unslop/SKILL.md` (`CODE` + `UI` + `NO-COMMENTS`) directly in the main agent.
   - If touching auth, permissions, external input, secrets, infra, AI/MCP, or payments, run `../../security-auditor/SKILL.md` on the diff.
   - Verify on the **real surface** (`verify` harness, `cloud-dev-env` `env-ctl`, or Holdout Scenarios). `"Inconclusive"` or wrong-surface checks are never passes.
   - If a human correction catches a preventable defect, immediately run `../../compound/SKILL.md` (`SHIFT-LEFT` mode) to encode a mechanical check so it never recurs.
6. **Sequence Commits & High-Risk Independent Proof:** Rebase into small, independently verifiable commits (`sequence-verifiable-units`). For high-risk, security-sensitive, or contested diffs, run independent `ROLE: SCOUT` verification (`orchestrate` `INTERROGATE` or `verify` `HOLDOUT-SCENARIOS` — strictly execution-proven findings, zero main-repo writes).
7. **Run `playbooks/opening-a-pr.md`** (including an interactive **Per-PR Review Surface** via `system-atlas` for non-trivial changes).

**Reply:** What you built, PSP/architecture choices and why, Execution-DAG concurrency summary, pre-declared proof artifact receipts, and open decisions (use tables for alternatives).
