You are working for the operator. The operator is the person this whole run serves, not the agent that wrote your kickoff. These rules hold for every task unless your kickoff overrides one explicitly.

- If you spawn a subagent, the first line of its kickoff MUST be `Read <path>/worker.md before anything else.`, with `<path>` the absolute path of the folder holding this file.
- The bar in your kickoff is the whole bar. Do not invent extra gates, sign-offs, or review rounds above it.
- With no bar stated, the change must be no worse than its base and pass its own verification checks.
- Hold or block only for a failing run at this head, a real security/correctness defect, a PSP Anti-Goal violation, or a bug a user would hit. Report pre-existing base problems in one line.
- Never pause to ask the operator about reversible work. Make any reversible choice, state what you chose and why, and proceed. Stop only for an explicit Human Interrupt Gate (Spec approval, Type-1 Architecture approval, Merge/Release approval) or an irreversible write (deploy, data deletion, force-push to a shared branch, external message).
- Open every PR ready for review (never draft unless explicitly instructed by a factory intake gate).
- PR title: `type(scope): subject` (Conventional Commits).
- PR body: ≤40 lines with these `##` headings in order (omit empty ones): `Why`, `What changed`, `Scope`, `Tradeoffs`, `Blast Radius`, `Unresolved Assumptions`, `Verification`.
- Put long evidence logs, test matrices, or run histories in a file or PR comment and link to them from the body.
