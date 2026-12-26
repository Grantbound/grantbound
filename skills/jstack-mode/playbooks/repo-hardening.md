# Playbook: Legacy Repo Hardening (Trace-Driven First 2 Weeks)

**Before turning on autonomous background agents or parallel factory runs on an existing repo, make the codebase legible and mechanically self-policing. The codebase is the memory future agents inherit.**

Never start by writing a 1,500-line `AGENTS.md`. Work down the **Inverted Pyramid of Constraints** (Codebase Architecture → Static Analysis/Types/CI → Fast Hermetic Verification → Short Eval-Gated Prose Last).

---

## Steps

1. **Days 1–3 — Work Synchronously & Read Agent Traces:**
   - Run **one** strong coding agent synchronously on 3–5 real tickets in the repo (no parallel swarms yet).
   - Read the raw tool traces — not just the final diffs — and catalog the **top 5 recurring stumble classes** (broken imports, wrong abstractions, flaky tests, copied legacy patterns, slow startup).
   - Run `../../system-atlas/SKILL.md` (`CONTEXT-MAP` + `BRIEF` modes): author a ~60-line `docs/system-context.md` (current load, worker/replica counts, invariants), generate `docs/code-map.md` (`gather_facts.py --mode codemap --out docs/code-map.md`), and build `docs/factory-cockpit.html` (`gather_facts.py --mode repo`) to baseline real boundaries, active linters, exact code suppressions, and honest factory gaps upfront.

2. **Delete Dead Code & Legacy Anti-Patterns (Codebase as Memory):**
   - Agents treat any surviving pattern in the repo as permission to copy it. Delete unused exports, dead code paths, deprecated APIs, and duplicate helpers (`migrate-callers-then-delete-legacy-apis`).
   - Run an inventory of all lint and type suppressions (`eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `# type: ignore`, `noqa`, `#[allow(...)]`, `any` casts). Plan an AST codemod (`task-as-code` / `build-the-lever`) in an isolated PR to eliminate existing violations completely and **ban new suppressions in CI**.

3. **Encode the Top 5 Stumbles as Mechanical Checks (Shift Left):**
   - Run `../../compound/SKILL.md` (`CORRECT` mode) on each cataloged stumble:
     - **Architecture:** Single owner per state, hide internals behind module boundaries, add import-boundary rules.
     - **Types & Custom Lints:** Make illegal states unrepresentable; write custom lint rules whose error messages name the exact file, helper, or type to use instead.
     - **Behavioral & Property Tests:** Replace brittle mock-heavy unit tests on critical paths with integration tests and property-based invariants (`verify` `TDD` mode).
   - Prove every new check **fails loudly on a real past violation** before merging it.

4. **Build One Fast Hermetic Verification Loop (`verify-<app>`):**
   - Run `../../verify/SKILL.md` (`CREATE-HARNESS` mode) to build a cold-start tested `verify-<app>` skill + user-POV feature map.
   - Cold-start verify every script from an empty state (`env up && env doctor && env test`) to confirm it hits the exact changed behavior and never passes vacuously.
   - Target `<10s` for local static + unit checks and deterministic isolation so parallel worktrees or `cloud-dev-env` sandboxes never collide.

5. **Write Minimal Prose Rules Last, Lock Merge/Deploy Pipelines & Unlock Async Autonomy:**
   - Keep root `AGENTS.md` / `CLAUDE.md` concise (~80-120 lines): repo map, verification commands, and irreducible judgment calls only. Delete every prose rule now enforced by Step 3 (`compound` `PRUNE-PROSE`).
   - Harden merge and deploy pipelines mechanically per [`../references/merge-and-deploy-safety.md`](../references/merge-and-deploy-safety.md): enable trunk branch protection (`strict: true` / GitHub Merge Queue, no force-push), add serialized CI deploy `concurrency` (`cancel-in-progress: false`) + monotonic SHA ancestry fencing, require remote IaC state locking, and lint pipeline workflows in CI.
   - Seed a 5-ticket repo eval suite (`verify` `REPO-EVAL`) from real historical bugs so future model and skill upgrades are measured against your actual repo.
   - Only once Steps 1-4 and mechanical merge/deploy locks are green should you unlock `playbooks/factory-run.md` (parallel worktrees or ephemeral `cloud-dev-env` sandboxes).

**Reply:** Top 5 trace failure classes found, dead code & suppression cleanup PRs, mechanical checks added (with proof each fails on a violation), cold-start `verify-<app>` status, and readiness verdict for async factory runs.
