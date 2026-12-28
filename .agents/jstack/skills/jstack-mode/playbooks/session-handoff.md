# Playbook: Session Handoff & Workspace Cleanup

**Resume prior work without redoing finished units, pause in-flight work cleanly, or safely reclaim disk from stale git worktrees.**

Pick the matching track:

---

### Track A: Session Pickup (Take Over In-Flight Work)
1. **Reconstruct ground truth first:** Read the prior agent's branch/commits (`git log`, `git status`), open PRs, `docs/specs/feature_list.json`, any `/tmp/<slug>-resume.md` note, `.audit/<slug>.tsv` decision trail, and local workspace transcript (bulk-parse noisy transcript logs in a `ROLE: SCOUT` subagent so raw logs stay out of main context).
2. **Treat verified trail & commits as authoritative** — do not redo completed work. Re-verify inherited claims that lack executed proof.
3. **Append a `start` row** to any existing `decisions.tsv` (`communicate` `TRAIL` mode) naming the prior unowned timestamp range and this session ID.
4. Route remaining work directly to the matching playbook (`feature`, `bug-fix`, `pr-delivery`, `factory-run`).

---

### Track B: Pause Safely (Clean Suspension)
1. Finish or cleanly revert the current atomic edit so the workspace is never left half-broken.
2. Stop/cancel any active background subagents or local dev processes you started (and destroy or note TTL of any active `cloud-dev-env` sandboxes). Take no irreversible action.
3. Commit in-flight work as a clear `wip:` commit on the feature branch (never push broken commits to shared branches).
4. Write a concise off-context resume brief (`/tmp/<slug>-resume.md`, or append a checkpoint row to `decisions.tsv`) covering: goal, current branch/SHA, what is verified, what remains, exact next command, and any running CDE teardown command.

---

### Track C: Worktree & Workspace Cleanup
1. Run the bundled ADE-agnostic audit script: `bash scripts/worktree-audit.sh`.
2. Review classification (`merged`, `clean-stale`, `wip/dirty`, `active-session`). Never delete a worktree with uncommitted changes, unmerged `wip` commits, or an active agent session without explicit operator confirmation.
3. Prune confirmed merged/abandoned worktrees (`git worktree remove` + `git worktree prune`) and report disk space reclaimed.

**Reply:** Current branch/SHA or reclaimed disk summary, resume-note/trail path, and exact next step.
