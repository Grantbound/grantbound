# Playbook: Product & Intake Triage

**Never build a Level 0 bandaid ask at face value, and never open a competing fix for an already-owned bug. Separate product strategy calls from defect reproductions and issue one crisp verdict.**

1. **Classify the intake item:**
   - **Feature request / stakeholder ask / bug-as-feature / feedback** → follow **Track A (PSP Triage)** below.
   - **Defect / regression / performance bug report** → follow **Track B (ADE-Agnostic Bug Intake)** below.

### Track A: Product Request Triage (PSP Gate)
1. Load `docs/psp/INDEX.md` (or `PSP.md`) and follow `../../product-strategy-philosophy/SKILL.md` (`APPLY` mode). If no PSP exists, state that explicitly and still apply Abstraction Laddering (L0→L3).
2. Run the 5 sequential gates:
   - **Abstraction Laddering:** Level 0 (Literal Ask) → Level 1 (Workflow Friction) → Level 2 (Core JTBD & Persona/Anti-Persona) → Level 3 (Systemic Resolution).
   - **Boundary Check:** Anti-Personas, Anti-Goals, Temptation Traps, and governing `PDR-NNN` precedents.
   - **Even-Over & North Star Check:** Does Level 2 advance the North Star without violating a trade-off or Counter-Metric?
   - **Epistemic Evidence Check:** Single loud anecdote vs. validated pattern; `[Hypothesis]` dependencies.
   - **Alternatives & Taste Shaping:** Generate at least 3 paths (Subtractive/Default fix, Systemic solution, Smallest high-craft slice) with concrete Taste & UX Smell Test guardrails. Also evaluate **Tech Credit**: if a complex edge capability has low immediate user urgency and next quarter's frontier models or tooling will solve it in a fraction of the human effort, explicitly surface deferring it as Tech Credit rather than burning human opportunity cost today.
3. **Issue exactly one 5-way verdict:** `REJECT (Anti-Goal)`, `REFRAME (Bandaid -> Root Cause)`, `DEFER (Aligned, Not Now — include revisit trigger or mark as Tech Credit deferral)`, `ACCEPT & SHAPE`, or `NEEDS DISCOVERY`.
4. **Escalation & Precedent:** Escalate to the product owner if Even-Over principles collide, an Anti-Goal is pressured, or core conceptual/pricing boundaries change. Propose logging a new `decisions/PDR-NNN.md` for any non-obvious `REJECT`, `REFRAME`, or `DEFER (Tech Credit)`.
5. On `ACCEPT & SHAPE` + human go, hand off directly to `playbooks/spec-and-scenarios.md`.

### Track B: ADE-Agnostic Bug Intake (Replaces IDE-Only Automations)
1. **Dedupe & ownership check:** Search the forge/tracker (`gh issue list` / tracker CLI) and open PRs. If a human owns the fix, stop. If an open PR or merged commit may fix it, switch to read-only verification instead of authoring a competing patch.
2. **Trace & verify:** Run `investigate` (`HOW` + `WHY`) to find the likely owning layer and regression history.
3. **Double-reproduce (fail closed):** Drive the real surface (`verify` harness or `cloud-dev-env` `env-ctl`) to reproduce the exact symptom **twice** with clean state reset between runs, capturing screenshots/logs/state proof.
4. **Bounded fix or ticket:** If reproduction passes and autonomous fix is authorized, route to `playbooks/bug-fix.md` and open a **draft PR** with before/after proof (never auto-merge). Otherwise file or update one deduplicated issue with repro steps and evidence.

**Reply:** Crisp verdict (5-way PSP verdict or bug triage status), L0→L3 ladder or repro evidence, PDR/ticket link, and next action.
