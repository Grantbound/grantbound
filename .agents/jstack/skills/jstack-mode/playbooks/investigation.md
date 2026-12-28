# Playbook: Investigation (Read-Only)

**Answer read-only questions with cited evidence from code and history. Make zero code edits and open no PR.**

1. Route to `../../investigate/SKILL.md` in the matching mode:
   - `HOW` for subsystem architecture, runtime flow, or ownership/layering.
   - `WHY` for historical rationale from git commits, PRs, ADRs, and PDRs.
   - `TEACH` for progressive diagram-by-diagram understanding.
   - `BLAST-RADIUS` for non-grep-able breakage risks proved by running real code.
   - `RECALL` for rebuilding current-state context across recent sessions and shared records.
2. Read target repo code directly in the main agent (jumping straight to entry points via `docs/code-map.md`) so code context stays intact for downstream decisions. Spawn `ROLE: SCOUT` subagents only for noisy external docs/research, bulk log/trace/git-history extraction, or wide `file:line` pointer-finding sweeps (`guard-the-context-window` — zero repo writes).
3. Label every non-direct claim explicitly (`measured`, `inferred`, or `unproven`) and cite exact `file:line`, commit SHAs, or PR/PDR IDs.
4. Filter the final answer through `unslop` (`PROSE` mode).

**Reply:** Cited explanation (`Overview`, `Key Concepts`, `How It Works`, `Where Things Live`, `Gotchas`) or a recommendation + tradeoffs table when comparing options.
