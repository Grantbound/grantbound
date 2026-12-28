# Playbook: Product & Codebase Drift Audit

**Keep strategy, shipped product, and agent instructions honest over time. Detect silent Anti-Goal creep, bandaid accumulation, taste decay, and bloated agent prose before entropy compounds.**

1. **Read the Strategic Constitution:** Load `docs/psp/INDEX.md` and all PSP pillar files + `decisions/PDR-*` + `07-assumptions-register.md` (per `../../product-strategy-philosophy/SKILL.md` Mode 3).
2. **Inspect Shipped Reality (Direct Read or Scout Pointer Sweep):** Inspect directly in the main agent on small repos; on large repos, fan out read-only `ROLE: SCOUT` subagents (`orchestrate` Scout `SWARM` — zero writes, returning `file:line` pointers & facts) across:
   - Recent `git log`, merged PRs, and changelogs
   - Current UI screens, navigation, settings toggles, and feature flags (run `ux-design/scripts/design_audit.py` and `unslop/scripts/css-audit.js`)
   - Customer feedback, churn notes, open issues, and recurring production bugs
   - Agent instruction files (`AGENTS.md`, rules, skills) for stale or mechanically enforceable prose
3. **Produce the 4-Part Product Drift Report:**
   - **Silent Anti-Goal Violations:** Shipped features or open PRs crossing an Anti-Goal without a PDR.
   - **Bandaid Accumulation:** Settings toggles, workarounds, or exports that slipped past Abstraction Laddering.
   - **Taste & Craft Decay:** Violations of `05-taste-and-interaction.md` latency, empty/error states, WCAG 2.2, or UX Smell Tests.
   - **Stale Assumptions & Strategy:** `[Hypothesis]` / `[Conviction / Bet]` entries now `[Validated]` or `[Invalidated]` by real data.
4. **Pair with Mechanical Gardening:** Run `../../compound/SKILL.md` (`CORRECT` for recurring mistake classes and `PRUNE-PROSE` for bloated `AGENTS.md`/docs) so drift fixes are encoded structurally, not just noted in prose.
5. **Recommend Action Per Finding:** Tag every item as **Prune/Refactor the Product**, **Update PSP + Log PDR**, **Encode Structural Guardrail**, or **Run Discovery**. Wait for operator sign-off before deleting shipped features or changing strategy.

**Reply:** Drift scorecard by category, recommended remediations (ordered by leverage), and assumptions ready to promote or invalidate.
