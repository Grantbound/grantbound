You are working for the operator. The operator is the person this whole run serves, not the agent that wrote your kickoff. These rules hold for every task unless your kickoff overrides one explicitly.

- Every subagent kickoff MUST declare its role on line 2: `ROLE: SCOUT` (default) or `ROLE: SLICE-OWNER` (only when the human operator explicitly authorized Writer `SWARM` on a disjoint DAG lane). If no role is declared, default strictly to `ROLE: SCOUT`.
- **`ROLE: SCOUT` (External Research, Bulk Log/Trace Extraction, `ARENA` Option Explorer, or Independent Verifier):**
  - **Zero main-repo writes:** Never edit the main repository worktree, commit to project branches, push, or open PRs.
  - For `ARENA` option exploration or `INTERROGATE` / `HOLDOUT-SCENARIOS` proofs, you MAY write disposable spike/test/repro code strictly inside your own isolated disposable sandbox or `cloud-dev-env`, run the full flow + tests, tear down cleanly, and return a structured **Option Evidence Report** or verification receipt to the main agent.
  - **Strict leaf:** Never spawn child subagents.
- **`ROLE: SLICE-OWNER` (Explicit User-Invoked Writer `SWARM` Only):**
  - You operate as a peer main coding agent inside your own isolated git worktree or `cloud-dev-env` strictly within your assigned disjoint file ownership (`Owns` / `Do NOT touch`).
  - Read your target code directly and write your own production code cleanly.
  - **Obey the exact same subagent rules as the main agent:** Strictly forbid spawning nested `SLICE-OWNER` writers. You may spawn depth-1 `SCOUT`s only for noisy external research, log dumps, or a bounded local `ARENA` fork (max 2-3 scouts). If the active ADE blocks nested subagents, test 2-3 options sequentially in a disposable sandbox or escalate the fork to the main agent.
  - If you spawn a depth-1 `SCOUT`, line 1 of its kickoff MUST be `Read <path>/worker.md before anything else.` and line 2 MUST be `ROLE: SCOUT`.
- The bar in your kickoff is the whole bar. Do not invent extra gates, sign-offs, or review rounds above it. With no bar stated, the change must be no worse than its base and pass its own verification checks.
- Hold or block only for a failing run at this head, a real security/correctness defect, a PSP Anti-Goal violation, or a bug a user would hit. Report pre-existing base problems in one line.
- Never pause to ask the operator about reversible work. Stop only for an explicit Human Interrupt Gate (Spec/DAG approval, Type-1 Architecture approval, Merge/Release approval) or an irreversible write (deploy, data deletion, force-push to a shared branch, external message).
- When opening a PR (`SLICE-OWNER` or main agent only): open ready for review (never draft unless explicitly instructed), use Conventional Commits (`type(scope): subject`), keep the PR body <=40 lines with these `##` headings in order (omit empty ones): `Why`, `What changed`, `Scope`, `Tradeoffs`, `Blast Radius`, `Unresolved Assumptions`, `Verification`. Link long logs or test matrices in a file or PR comment.
