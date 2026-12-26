# Playbook: Skill Authoring & Blinded Eval

**Write minimalist, ADE-agnostic `SKILL.md` modules (keep only prose that changes an agent's decision) and prove prompt/skill changes with blinded A/B evaluation.**

Pick the matching track (or run Track A → Track B for high-impact skill changes):

---

### Track A: Authoring or Editing a `SKILL.md`
1. **Check necessity first:** If a rule can be enforced by architecture, types, a lint, or a test (`encode-lessons-in-structure`), build the check instead of adding a skill.
2. **Follow the Open Agent Skills format:**
   - Folder `skills/<kebab-case-name>/SKILL.md` (≤64 chars, folder name matches YAML frontmatter `name:` exactly).
   - Crisp `description:` naming concrete triggers and modes so ADEs load it accurately without catalog bloat.
   - Progressive disclosure: keep `SKILL.md` tight and operational; move deep guides to `references/`, templates to `assets/`, and deterministic helpers to `scripts/`.
   - **Zero ADE lock-in:** Use neutral capability primitives, standard backtick paths (never `@file` syntax), and zero hardcoded editor-specific model slugs or `.cursor/` paths.
3. **Tighten & validate:** Run `unslop` (`PROSE` mode) on every line, run `node scripts/validate-jstack.mjs` (or repo validator), and land via `playbooks/opening-a-pr.md`.

---

### Track B: Blinded A/B Skill or Prompt Eval
Test whether a skill/prompt edit genuinely improves agent behavior instead of trusting vibes:
1. **Anti-leakage hygiene:** Never include words like `eval`, `rubric`, `candidate`, or `baseline` in worker briefs or branch names.
2. **Pre-register before running:** Define 1–2 realistic tasks, objective automated probe checks, a negative control or ablation arm, and a hard win/prune threshold before launching.
3. **Run isolated replicates (`k ≥ 2`, ideally `k = 3`):** Execute baseline vs. treatment in fresh isolated worktrees/sandboxes with identical starting commits.
4. **Verify manipulation from transcripts:** Audit raw session transcripts to confirm agents actually opened/applied the skill under test and did not leak across conditions (report intention-to-treat).
5. **Grade blinded:** Strip branch names, SHAs, and notes. Run deterministic probe tests first, then a **cross-vendor blinded judge** (`orchestrate` 3-tier fallback) with A/B order swapped across pairs to cancel position bias.

---

### Track C: Repo & Personal Transcript Eval (Grade Models & Rules on *Your* Codebase)
Stop relying on public leaderboards (`SWE-bench`) to pick frontier models or decide which skills earn their tokens:
1. **Curate 5–10 real repo tasks:** Pull past merged bug fixes, vertical slices, or recurring failure traces (exact base commit SHA + task prompt + deterministic verification probe) into `.evals/repo-suite/` (or run `verify` `REPO-EVAL` mode).
2. **Replay across candidates:** Run each frontier model / skill configuration in clean isolated worktrees on the same base SHAs. Measure deterministic pass rate, token spend, wall-clock latency, and diff minimality.
3. **Personal transcript judge:** Periodically feed anonymized summaries of your real coding sessions to a cross-vendor judge model to spot where your current model/harness stalls and which `AGENTS.md` rules or skills never lift outcomes — then **delete every rule or skill that fails to earn its tokens**.

**Reply:** Pre-registered threshold, replicate scorecard (medians, spreads, probe pass rates, cost/latency, transcript adherence), and clear `SHIP` / `DROP` / `ITERATE` call.
