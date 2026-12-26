# Agent Harness Bootstrap, `env` Supervisor CLI & SSH/CLI Dispatch

A Cloud Dev Environment only beats a laptop when agents can boot the full stack, verify changes visually/programmatically, and run unattended without fighting tribal setup knowledge.

---

## 1. Base Workspace Image & Cloud-Init Checklist

Pre-bake slow dependencies into a golden VM image (Packer) or base container image so task boot takes `<15–30s` instead of 5 minutes:

- **OS & User:** Ubuntu 24.04 LTS, non-root user `dev` (UID 1000), passwordless scoped sudo only if required for Docker-in-VM (prefer rootless Docker or container runtime group).
- **Toolchains:** `git`, `gh`, `jq`, `rg`, `tmux`, `curl`, `sqlite3`, language runtimes pinned to the repo (`node`, `python3`/`uv`, `go`, `rust`, etc.).
- **Container Runtime (VM mode):** Docker Engine + Compose v2 with local registry mirror/cache.
- **Browser Verification Surface:** Headless Chromium + Playwright (`npx playwright install --with-deps chromium`) + `xvfb` / `ffmpeg` for screenshot and video capture into `/var/artifacts/`.
- **jstack Skills Mounted Read-Only:** Clone or mount `jstack/skills/` into `~/.agents/skills/` (and symlink `.claude/skills`, `.cursor/skills` as needed) so every coding agent CLI inside the CDE discovers the exact same `jstack` skills.

---

## 2. Installing ADE-Agnostic Coding Agent CLIs (`install-agents.sh`)

Install whichever headless/interactive agent CLIs the workspace requests, pinned to verified versions:

| Agent Flag | CLI Binary | Headless Non-Interactive Dispatch Pattern |
|---|---|---|
| `claude` | `claude` | `claude -p "$(cat "$PROMPT_FILE")" --output-format json` |
| `codex` | `codex` | `codex exec --full-auto "$(cat "$PROMPT_FILE")"` |
| `opencode` | `opencode` | `opencode run "$(cat "$PROMPT_FILE")"` |
| `gemini` | `gemini` | `gemini -p "$(cat "$PROMPT_FILE")"` |
| `cursor` | `cursor-agent` | `cursor-agent -p "$(cat "$PROMPT_FILE")"` |

> **LLM Auth Rule:** Configure all CLIs to point at your **centralized AI Gateway / LLM proxy** (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GEMINI_API_BASE_URL`) authenticated with a short-lived task-scoped token — never static personal/org master keys.

---

## 3. Single-Command `env` Supervisor CLI (`anydev` Pattern)

Install `/usr/local/bin/env-ctl` (or repo `./scripts/env`) with `--help` on every subcommand so agents never guess multi-step build/migration/watch commands:

```text
env-ctl up       # Boot DB/cache/twins, run migrations + seed data, start supervised app servers, wait until truly usable
env-ctl doctor   # Read-only health check: services, DB schema, seed rows, egress proxy, disk/RAM, git cleanliness
env-ctl test     # Run fast checks (<5s lint/type/unit) or `env-ctl test e2e` for browser/API integration
env-ctl reset    # Idempotently wipe and re-seed DB, cache, and Digital Twin state between scenario runs
env-ctl logs     # Bounded tail (`env-ctl logs api --lines 100`) to protect agent context windows
env-ctl down     # Stop supervised processes cleanly; NEVER delete `/var/artifacts/`
```

### Critical `env-ctl` Invariants
1. **Supervised processes:** Use `supervisord`, `s6`, `overmind`, or `systemd --user` to keep dev servers and background workers alive and auto-restarting — never ask an LLM agent to babysit backgrounded `&` loops.
2. **Real readiness:** `env-ctl up` must block until migrations, seed scripts, and `/ready` endpoints actually succeed (a container port answering while migrations still run causes flaky agent failures).
3. **Self-healing diagnostics:** When `env-ctl doctor` fails, emit structured remediation hints (e.g., `"postgres migration 014 missing — run: env-ctl reset"`) so the agent can self-heal.

---

## 4. Digital Twin Universe Stubs (`twins/`)

When the app integrates with third-party SaaS APIs (Stripe, Slack, Okta, GitHub webhooks, SendGrid, Google Workspace):
1. Run lightweight local behavioral twin containers on the same private CDE network (e.g., `http://twin-stripe:9001`, `http://twin-slack:9002`).
2. Inject `STRIPE_API_BASE=http://twin-stripe:9001` via the CDE's runtime config (never touch real SaaS endpoints from an autonomous sandbox).
3. Expose a `/__admin/reset` and `/__admin/events` endpoint on each twin so `env-ctl reset` resets twin state and `verify` (`HOLDOUT-SCENARIOS` mode) can assert exact outbound webhooks/emails/API calls made by the app.
4. Validate twin fidelity against the official public SDK client libraries for those services.

---

## 5. Headless SSH/CLI Dispatch & Evidence Harvesting

Standard dispatch flow (`dispatch-agent.sh`):
1. Confirm `env-ctl doctor` passes over SSH (fail fast before burning tokens on a broken environment).
2. Copy the scoped task prompt (or read-only holdout scenario file) to `/tmp/task-prompt.md` on the CDE — never leak holdout scenarios into the builder's workspace.
3. Run the selected agent CLI inside `tmux` or with a hard wall-clock `timeout` + `tee /var/artifacts/agent.log` so long runs survive transient SSH disconnects.
4. Capture git diff/branch status, test exit codes, Playwright screenshots/traces, and `decisions.tsv` back to the caller's `.audit/<task_id>/` directory via `scp`/`rsync` before teardown.
5. Enforce **max 2 CI/fix rounds** per unattended run; escalate with full diagnostics and `/var/artifacts/` if still failing.
