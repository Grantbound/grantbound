# Playbook: Software Factory Run (Graduated Autonomy)

**Run single or multi-PR autonomous delivery — serially in the main agent by default, or in parallel worktrees/CDEs strictly when the operator explicitly approves Writer `SWARM` on the Execution DAG — with PSP gating, independent holdout verification, max-2-CI-round escalation, and human `catch-up` checkpoints.**

Declare both delivery gate and concurrency mode upfront:
- **Delivery gate:**
  - **`factory-stack` (Default — Supervised Autonomy):** Build, independently verify, and drive PRs to merge-ready, then stop for the human's final merge gate.
  - **`factory-full` (Authorized Auto-Land):** Same pipeline, plus autonomous bottom-up merge (`playbooks/pr-delivery.md`) strictly for explicitly pre-authorized queue items.
- **Concurrency mode (from the approved Execution DAG):**
  - **`serial` (Default):** The main agent executes each slice in order inside this session, keeping full context intact and spawning `ROLE: SCOUT` subagents only for `ARENA` option forks, external/log research, or independent verification.
  - **`swarm` (Explicit User Opt-In Only):** Activated *only* when the operator explicitly authorizes parallel Writer `SWARM` lanes on disjoint DAG chunks. Each worker runs as a peer `ROLE: SLICE-OWNER` in its own worktree/CDE obeying the exact same subagent rules as the main agent (zero nested writers; depth-1 `SCOUT`s only, max 2-3 for an unexpected local `ARENA` fork).

---

## Steps

1. **Operator Gates, Approved Execution DAG & Mechanical Merge/Deploy Locks:**
   - Confirm the approved spec (`docs/specs/<slug>-prd.md` + `feature_list.json`), **Execution-DAG plan** (`docs/specs/<slug>-plan.md` showing serial vs. explicitly approved `SWARM` lanes and Join Barriers), PSP alignment (`docs/psp/INDEX.md`), holdout scenarios (`scenarios/<slug>.md`), and explicit list of authorized queue items.
   - Any item not in the authorized queue (or touching security, billing, migrations, or customer messaging) automatically stops at merge-ready.
   - Before running `factory-full` or parallel Writer `SWARM`, verify mechanical merge/deploy locks per [`../references/merge-and-deploy-safety.md`](../references/merge-and-deploy-safety.md): trunk branch protection (`strict: true` / GitHub Merge Queue), CAS `--match-head-commit` landing, trunk-only serialized CI deploys (`cancel-in-progress: false`), monotonic SHA fencing, and remote IaC state locking.
   - Initialize an append-only decision trail via `../../communicate/SKILL.md` (`TRAIL` mode: `scripts/log.sh .audit/<slug>.tsv ...`).

2. **Choose Execution Environment (Graduated Ladder):**
   - **Serial Main-Agent Branch/Worktree (Default):** Main agent works slice-by-slice directly in the repo (using `ARENA` `ROLE: SCOUT`s in disposable sandboxes/CDEs for any open design fork before coding).
   - **Local Parallel Worktrees (User-Approved `SWARM`):** One isolated git worktree per disjoint DAG chunk off trunk, each owned by a `ROLE: SLICE-OWNER` peer writer.
   - **Ephemeral Cloud Dev Environments (`cloud-dev-env`):** Provision one isolated Terraform/OpenTofu VM or container sandbox per chunk (`tofu apply -var="task_id=..."`), verify `env-ctl up && env-ctl doctor`, and dispatch any coding agent CLI (`claude`, `codex`, `opencode`, `gemini`, `cursor-agent`) over SSH via `dispatch-agent.sh`. Always wire a `trap` / `finally` teardown (`tofu destroy`) + TTL reaper.

3. **Execute Slices & Converge at Join Barriers:**
   - Execute blocking upstream chunks serially in the main agent first so schemas, types, and contracts are frozen before any approved `SWARM` fan-out.
   - Each slice builder (main agent in `serial`, or `ROLE: SLICE-OWNER` in approved `swarm`) reads its target code directly, builds via `../../implement/SKILL.md` (`FEATURE` / `TDD` / `REFACTOR` / `SCAFFOLD`), updates `feature_list.json` (`passes: true` only after test commands exit `0`), runs `unslop` (`CODE` + `UI` + `NO-COMMENTS`) + `security-auditor` (when relevant), proves behavior locally (`env-ctl test` / `verify-<app>`), pushes incrementally, logs each finished unit to the TSV trail, and opens the PR (`playbooks/opening-a-pr.md`).
   - At every **Join Barrier**, the main agent integrates converged chunks, verifies `git range-diff` conflict preservation, and runs combined integration checks before continuing downstream serial chunks.

4. **Independent Verification Scouts & Holdout Scenarios (Never Author-Graded):**
   - At each Join Barrier or merge-ready PR head, fan out independent `ROLE: SCOUT` non-author verifiers (`orchestrate` Scout `SWARM` — zero main-repo writes) at that exact commit SHA:
     - **Lane 1 — Holdout Behavioral Scenarios:** Run `verify` (`HOLDOUT-SCENARIOS` mode) against the live app + Digital Twins without exposing scenarios to the builder.
     - **Lane 2 — Adversarial Review (High-Risk/Join Barriers):** Run `orchestrate` (`INTERROGATE` mode) to surface execution-proven defects.
     - **Lane 3 — Security, Contract & Taste Audit:** Confirm `security-auditor`, API/migration checks, `ux-design/scripts/design_audit.py`, and `unslop` pass with zero critical findings.
   - Block a PR only for proven failures at this head, user-facing bugs, security/PSP violations, or wrong docs. Pre-existing trunk defects go in a one-line note.

5. **Enforce Max-2-Fix-Rounds, Restart-on-Divergence & Watchdog Hygiene:**
   - Cap automated CI/verifier fix loops at **2 rounds** per PR. If a trajectory diverges or still fails after round 2, **do not sunk-cost patch it** — halt retries, preserve `/var/artifacts/` diagnostics, and either escalate or discard the polluted branch and restart cleanly with a sharpened spec.
   - For long/overnight runs, enforce write-only OTel/structured tool tracing plus automated kill switches tuned to distinguish legitimate test retries from runaway loops or egress anomalies. Schedule periodic watchdog checks (via your ADE's loop/schedule tool, cron, or CI — see `docs/harness/`) inspecting **real side effects** (commits pushed, trail rows written, CI state) rather than trusting status text; replace stuck workers immediately.
   - **Instant Andon Stop:** On an operator `"stop"` / `"hold"` order, immediately halt all writes across every worker, preserve state/artifacts, and report exact status.

6. **Deliver Comprehension Surfaces, Compound & Tear Down:**
   - Author a gitignored **Per-PR Interactive Review Surface** (`../../system-atlas/SKILL.md` `PR-REVIEW` mode) for each non-trivial PR, and update the repo's editorial **Architecture & Factory Brief** (`docs/factory-cockpit.html` via `BRIEF` mode) on meaningful architectural, functional, or guardrail milestones.
   - In `factory-stack` mode: stop at verified + green and deliver a `communicate` (`CATCH-UP` mode) decision brief with PR links, interactive review HTML paths, holdout satisfaction scores, and the cross-vendor `"Attention"` trail review.
   - In `factory-full` mode: land verified PRs via `playbooks/pr-delivery.md` (and post-deploy `operate` `MONITOR` checks when deployed), then deliver the `CATCH-UP` summary.
   - After merge/ship, update `docs/psp/07-assumptions-register.md` / `decisions/PDR-*` with observed outcomes, run `compound` (`SHIFT-LEFT` / `CORRECT` / `REFLECT`) on any recurring friction, and **destroy all ephemeral CDEs** (`tofu destroy`) while preserving `.audit/<slug>/` proof artifacts.

**Reply:** `CATCH-UP` decision brief covering every PR's verdict, Execution-DAG mode used (`serial` vs. approved `swarm`), `docs/factory-cockpit.html` & interactive `.html` review surface paths, holdout satisfaction rate, merged vs. waiting-for-human items, trail + `"Attention"` review, and confirmed CDE teardown.
