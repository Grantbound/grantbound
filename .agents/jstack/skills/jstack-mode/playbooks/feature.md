# Playbook: Feature

**You own the design, strategy alignment, and proof. Delegate implementation where separation adds rigor. Stay in the lead.**

1. **PSP & Context Map Gate (Automatic when present):** Read `docs/psp/INDEX.md` (or `PSP.md`), `docs/system-context.md` (actual user load, worker/replica counts, and invariants), and `docs/code-map.md` (module entry points and dependency edges) first. Check that the feature does not violate an Anti-Goal, Anti-Persona, Even-Over trade-off, or UX Smell Test. If it looks like a Level 0 bandaid or crosses a boundary, pause and run `playbooks/product-triage.md` before writing code.
2. **Trace, Architect & Specify Evidence Before Edit:** Use `docs/code-map.md` (if present) to jump straight to affected entry files and trace every affected subsystem. Run `../../architect/SKILL.md` (`MICRO` for module boundaries/data shape; `SYSTEM` + ADR for Type 1 decisions). If a vertical-slice spec (`docs/specs/<slug>-prd.md` + `feature_list.json`) does not exist for non-trivial work, draft or confirm acceptance criteria and explicit exclusions first (`spec-prd`). **State the exact proof artifact you will produce *before* modifying code** (command, property test, Playwright capture, or holdout scenario) so verification is never invented after the fact.
3. **Throughput Checkpoint (4 required task items — keep `n/a: <reason>` rather than dropping):**
   - **Blocking first steps:** Gates, schemas, or migrations required before fan-out.
   - **Independent workstreams:** Disjoint files/services/layers that parallelize cleanly.
   - **Shared mutable state:** Eliminate sharing first (`separate-before-serializing-shared-state`); serialize only for true invariants.
   - **Smallest safe decomposition:** If one worker is best, state why.
4. **Build (`implement` + Delegated or Arena) & Restart Cleanly on Divergence:**
   - Apply `../../implement/SKILL.md` (`FEATURE` mode for new/changed behavior, `SCAFFOLD` mode for new services/modules): Make It Work -> Make It Right -> Make It Fast, Rule of Three, pure domain core, defensive defaults (timeouts, idempotency, fail-closed errors), structured OTel logs, and 2 AM readable code.
   - Delegate code-writing to a fresh `jstack-agent` (configured `frontier-deep` tier) with exact file paths, named domain structure (`model-the-domain`), explicit exclusions, and the pre-declared proof artifact.
   - When multiple valid shapes exist (abstraction, error model, interaction), use `../../orchestrate/SKILL.md` (`ARENA` mode) so candidates surface alternatives and a cross-vendor judge guards the pick.
   - **Kill & restart on divergence:** If an implementation trajectory gets confused, accumulates workaround patches, or fights the architecture after 2 failed correction loops, **do not sunk-cost patch it**. Discard the polluted branch/worktree, tighten the spec with what you learned, and restart cleanly from trunk.
   - For UI work, apply `../../ux-design/SKILL.md` (realistic domain data, all interactive/empty/error/loading states, WCAG 2.2 AA; run `design_audit.py --strict`).
   - Update `feature_list.json` (`passes: true`) **only** after each requirement's verification command exits `0`.
5. **Quality, Security & Live Verification:**
   - Run `../../unslop/SKILL.md` (`CODE` + `UI` + `NO-COMMENTS`).
   - If touching auth, permissions, external input, secrets, infra, AI/MCP, or payments, run `../../security-auditor/SKILL.md` on the diff.
   - Verify on the **real surface** (`verify` harness, `cloud-dev-env` `env-ctl`, or Holdout Scenarios). `"Inconclusive"` or wrong-surface checks are never passes.
   - If a human correction catches a preventable defect, immediately run `../../compound/SKILL.md` (`SHIFT-LEFT` mode) to encode a mechanical check so it never recurs.
6. **Sequence Commits & Interrogate Contested Work:** Rebase into small, independently verifiable commits (`sequence-verifiable-units`). If the design or diff is contested or high-risk, run `../../orchestrate/SKILL.md` (`INTERROGATE` mode — strictly execution-proven findings, never non-executing LLM code-review chatter).
7. **Run `playbooks/opening-a-pr.md`** (including an interactive **Per-PR Review Surface** via `system-atlas` for non-trivial changes).

**Reply:** What you built, PSP/architecture choices and why, throughput checkpoint, pre-declared proof artifact receipts, and open decisions (use tables for alternatives).
