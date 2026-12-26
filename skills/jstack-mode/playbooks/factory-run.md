# Playbook: Software Factory Run (Graduated Autonomy)

**Run single or multi-PR autonomous delivery — locally in parallel git worktrees OR remotely in ephemeral cloud dev environments (`cloud-dev-env`) — with PSP gating, independent holdout verification, max-2-CI-round escalation, and human `catch-up` checkpoints.**

Declare operating mode upfront:
- **`factory-stack` (Default — Supervised Autonomy):** Build, independently verify, and drive PRs to merge-ready, then stop for the human's final merge gate.
- **`factory-full` (Authorized Auto-Land):** Same pipeline, plus autonomous bottom-up merge (`playbooks/pr-delivery.md`) strictly for explicitly pre-authorized queue items.

---

## Steps

1. **Operator Gates, Scope Lock & Mechanical Merge/Deploy Locks:**
   - Confirm the approved spec (`docs/specs/<slug>-prd.md` + `feature_list.json`), PSP alignment (`docs/psp/INDEX.md`), holdout scenarios (`scenarios/<slug>.md`), and explicit list of authorized queue items.
   - Any item not in the authorized queue (or touching security, billing, migrations, or customer messaging) automatically stops at merge-ready.
   - Before running `factory-full` or concurrent multi-agent shipping, verify mechanical merge/deploy locks per [`../references/merge-and-deploy-safety.md`](../references/merge-and-deploy-safety.md): trunk branch protection (`strict: true` / GitHub Merge Queue), CAS `--match-head-commit` landing, trunk-only serialized CI deploys (`cancel-in-progress: false`), monotonic SHA fencing, and remote IaC state locking.
   - Initialize an append-only decision trail via `../../communicate/SKILL.md` (`TRAIL` mode: `scripts/log.sh .audit/<slug>.tsv ...`).

2. **Choose Execution Environment (Graduated Ladder):**
   - **Local Parallel Worktrees (Steps 1–2):** One isolated git worktree per independent slice/PR off trunk (disjoint file ownership from `spec-prd`).
   - **Ephemeral Cloud Dev Environments (Step 3 — `cloud-dev-env`):** Provision one isolated Terraform/OpenTofu VM or container sandbox per PR (`tofu apply -var="task_id=..."`), verify `env-ctl up && env-ctl doctor`, and dispatch any coding agent CLI (`claude`, `codex`, `opencode`, `gemini`, `cursor-agent`) over SSH via `dispatch-agent.sh`. Always wire a `trap` / `finally` teardown (`tofu destroy`) + TTL reaper.

3. **Run One Owner Per Independent PR:**
   - Prefer independent PRs branched directly off trunk over stacked PRs whenever slices are disjoint.
   - Each owner builds its vertical slice using `../../implement/SKILL.md` (`FEATURE` / `TDD` / `REFACTOR` / `SCAFFOLD`), updates `feature_list.json` (`passes: true` only after test commands exit `0`), runs `unslop` (`CODE` + `UI` + `NO-COMMENTS`) + `security-auditor` (when relevant), proves behavior locally (`env-ctl test` / `verify-<app>`), pushes incrementally (assume the VM/session can die at any moment), logs each finished unit to the TSV trail, and opens the PR early (`playbooks/opening-a-pr.md`).

4. **Independent Verification Swarm & Holdout Scenarios (Never Author-Graded):**
   - Once an owner reports its code-ready head, fan out **independent non-author verifiers** (`orchestrate` `SWARM` mode) at that exact commit SHA:
     - **Lane 1 — Holdout Behavioral Scenarios:** Run `verify` (`HOLDOUT-SCENARIOS` mode) against the live app + Digital Twins in the CDE/local stack without exposing scenarios to the builder.
     - **Lane 2 — Adversarial Review:** Run `orchestrate` (`INTERROGATE` mode) to surface execution-proven defects.
     - **Lane 3 — Security & Taste Audit:** Confirm `security-auditor` + `ux-design/scripts/design_audit.py` + `unslop` pass with zero critical findings.
   - Block a PR only for proven failures at this head, user-facing bugs, security/PSP violations, or wrong docs. Pre-existing trunk defects go in a one-line note.

5. **Enforce Max-2-Fix-Rounds, Restart-on-Divergence & Watchdog Hygiene:**
   - Cap automated CI/verifier fix loops at **2 rounds** per PR. If a worker trajectory diverges or still fails after round 2, **do not sunk-cost patch it** — halt retries, preserve `/var/artifacts/` diagnostics, and either escalate or discard the polluted branch and restart cleanly with a sharpened spec.
   - For long/overnight runs, enforce write-only OTel/structured tool tracing plus automated kill switches tuned to distinguish legitimate test retries from runaway loops or egress anomalies. Schedule periodic watchdog checks (via your ADE's loop/schedule tool, cron, or CI — see `docs/harness/`) inspecting **real side effects** (commits pushed, trail rows written, CI state) rather than trusting status text; replace stuck workers immediately.
   - **Instant Andon Stop:** On an operator `"stop"` / `"hold"` order, immediately halt all writes across every worker, preserve state/artifacts, and report exact status.

6. **Deliver Comprehension Surfaces, Compound & Tear Down:**
   - Author a gitignored **Per-PR Interactive Review Surface** (`../../system-atlas/SKILL.md` `PR-REVIEW` mode) for each non-trivial PR, and update the repo's editorial **Architecture & Factory Brief** (`docs/factory-cockpit.html` via `BRIEF` mode) on meaningful architectural, functional, or guardrail milestones.
   - In `factory-stack` mode: stop at verified + green and deliver a `communicate` (`CATCH-UP` mode) decision brief with PR links, interactive review HTML paths, holdout satisfaction scores, and the cross-vendor `"Attention"` trail review.
   - In `factory-full` mode: land verified PRs via `playbooks/pr-delivery.md`, then deliver the `CATCH-UP` summary.
   - After merge/ship, update `docs/psp/07-assumptions-register.md` / `decisions/PDR-*` with observed outcomes, run `compound` (`SHIFT-LEFT` / `CORRECT` / `REFLECT`) on any recurring friction, and **destroy all ephemeral CDEs** (`tofu destroy`) while preserving `.audit/<slug>/` proof artifacts.

**Reply:** `CATCH-UP` decision brief covering every PR's verdict, `docs/factory-cockpit.html` & interactive `.html` review surface paths, holdout satisfaction rate, merged vs. waiting-for-human items, trail + `"Attention"` review, and confirmed CDE teardown.
