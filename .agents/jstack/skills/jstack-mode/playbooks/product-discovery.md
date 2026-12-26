# Playbook: Product Discovery & Opportunity Mapping

**Start from user pains, workarounds, and unvalidated hypotheses — never a random feature wish list. Settle empirical uncertainty with cheap single-HTML prototypes before spending engineering cycles.**

1. **Ground in reality first:** Read `docs/psp/INDEX.md`, `01-north-star.md`, `03-users-and-jtbd.md`, `05-taste-and-interaction.md`, and `07-assumptions-register.md` (when present), plus raw user evidence (tickets, transcripts, telemetry, churn notes, codebase friction).
2. **Name the domain cleanly:** If the problem space is fuzzy or poorly named, run `../../spec-prd/SKILL.md` (`REFRAME` mode) to surface expert vocabulary, neighboring-field solutions, and blind spots.
3. **Map Opportunity Themes (Opportunity Solution Tree):** Identify 3–5 highest-leverage user opportunities ranked by North Star impact and frequency of pain. Tag every claim `[Validated]`, `[Conviction / Bet]`, or `[Hypothesis]`.
4. **Generate Divergent Bets for the Top 1–2 Opportunities:**
   - **Subtractive Bet:** Delete steps, automate away a manual chore, or fix a bad default.
   - **Moment-of-Magic Bet:** A leapfrog capability incumbents cannot easily copy.
   - **Craft / Multiplier Bet:** Deepen the primary daily loop.
   *(For high-stakes product direction calls, run `orchestrate` `ARENA` mode with 2–3 competing framings judged against the PSP rubric.)*
5. **Filter through the PSP & Prototype Cheaply:** Kill any idea that fails Anti-Goals, Even-Over trade-offs, or UX Smell Tests. For surviving UX/interaction bets or `[Hypothesis]` tests, immediately run `playbooks/prototype.md` to build a **single self-contained `.html` interactive mockup** with a variant switcher the operator can open directly in a browser.
6. **Human Decision Gate:** Present the ranked opportunities, single-HTML prototype path, and cheapest validation experiments for the operator to pick what advances to `playbooks/spec-and-scenarios.md`.

**Reply:** Ranked opportunities, surviving bets (with killed ideas noted), single-HTML prototype path (if created), and explicit human calls needed.
