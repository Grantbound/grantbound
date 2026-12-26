# Product Strategy & Software Factory Principles (6)

## Product Management & Strategy (4)

1. **Opposite Test & Anti-Goals.** Never accept a product goal, principle, or requirement whose opposite no sane team would endorse (*"fast, simple, intuitive, delightful"*). Every strategic priority must be expressed as a painful choice between two good things (`[X] even over [Y]`) paired with explicit **Anti-Goals** naming what the product refuses to become.
2. **Abstraction Laddering (L0 → L3).** Customers and stakeholders usually ask for bandaids or local solutions (Level 0). Before accepting or rejecting any request, climb to Level 1 (workflow friction), Level 2 (core Job-to-be-Done), and Level 3 (systemic resolution aligned with the North Star). Solve the root class of pain or reject via Anti-Goal — never accumulate toggles and bandaids.
3. **Epistemic Honesty.** Separate observed truth from founder conviction from untested guess. Tag major product and market claims explicitly as `[Validated]` (with evidence source), `[Conviction / Bet]` (binding taste/strategy bet), or `[Hypothesis]` (requires cheap discovery or a single-HTML prototype before heavy build investment).
4. **Executable Taste.** Coding agents cannot execute adjectives like *"clean"* or *"premium."* Express product taste as concrete mechanisms: `"This, Not That"` contrasts, quantified latency/click/WCAG bars, required empty/loading/error/undo states, and explicit UX Smell Tests that block shipping when tripped.

## Software Factory Governance (2)

5. **System-Layer Guardrails, Never Prompt-Only Safety.** Never rely on polite prompt instructions (*"please don't touch production or leak secrets"*) as a security boundary. Enforce isolation, short-lived OIDC identities, default-deny egress proxies, zero production credentials, deterministic hooks, and independent **holdout scenario** verification at the infrastructure and harness layer.
6. **Compound Every Lesson.** Every caught bug, production trace failure, PR review correction, or product drift finding must permanently upgrade the factory's shared memory: convert into a regression test / holdout scenario, a mechanical lint (`compound` `CORRECT`), a Product Decision Record (`PDR-NNN`), an ADR, or a sharper skill (`compound` `REFLECT`).
