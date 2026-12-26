# Multi-ADE Harness Guide (`docs/harness/`)

Every skill in `jstack` is authored in **neutral capability primitives** inside a single flat [`skills/`](../../skills/) directory following the Open Agent Skills (`SKILL.md`) format. No generated duplicate skill trees are needed.

Use the matrix below to install `jstack` into your coding agent / ADE and map neutral primitives to native tools.

---

## Tier-1 ADE Capability Matrix

| ADE / Coding Agent | Skill Discovery Path | Repo Map File | Subagent Spawn | Isolation Backend | Periodic / Watchdog Loop | Session Transcripts |
|---|---|---|---|---|---|---|
| **Antigravity** | `.agents/skills/` or user skills library | `AGENTS.md` | `invoke_subagent` (`self`, `research`, `browser`) | Git worktrees / `cloud-dev-env` | `/schedule` or `/goal` | `<appDataDir>/brain/<id>/.system_generated/logs/transcript.jsonl` |
| **Claude Code** | `.claude/skills/`, `~/.claude/skills/`, `.agents/skills/`, or `.claude-plugin/` | `CLAUDE.md` (importing `AGENTS.md`) | `Agent` (`general-purpose`, `Explore`) | `isolation: "worktree"` or `cloud-dev-env` | Hooks / cron / scheduled tasks | `~/.claude/projects/<slug>/<session>.jsonl` |
| **Cursor** | `.cursor/skills/`, `~/.cursor/skills/`, `.agents/skills/`, or `.cursor-plugin/` | `AGENTS.md` + `.cursor/rules/*.mdc` | `Task` (`jstack-agent`, `generalPurpose`) | Git worktrees, Cloud Agents, or `cloud-dev-env` | `/loop` | `~/.cursor/projects/<slug>/agent-transcripts/` |
| **OpenAI Codex** | `.agents/skills/`, `~/.agents/skills/` | `AGENTS.md` | Subagents / parallel `codex exec` workers | Git worktrees, Codex Cloud, or `cloud-dev-env` | External cron / CI / `cloud-dev-env` | `~/.codex/sessions/` |
| **OpenCode** | `.agents/skills/`, `~/.config/opencode/skills/` | `AGENTS.md` | Native subagents / `opencode run` | Git worktrees or `cloud-dev-env` | External cron / shell loop | Local OpenCode session store |
| **Gemini CLI** | `.agents/skills/`, `~/.gemini/skills/` | `GEMINI.md` / `AGENTS.md` | Parallel `gemini -p` workers | Git worktrees or `cloud-dev-env` | External cron / CI | `~/.gemini/` |
| **Windsurf** | `.agents/skills/`, `.windsurf/skills/` | `AGENTS.md` + `.windsurf/rules/` | Cascade workflows / shell workers | Git worktrees or `cloud-dev-env` | External cron / CI | Workspace session history |

---

## Universal Installation Patterns (Single `skills/` Folder)

### Option 1: Per-Project Symlink or Submodule (Works in Every ADE)
```bash
# Clone jstack once anywhere (e.g. ~/src/jstack)
git clone https://github.com/jshearin01/jstack.git ~/src/jstack

# Link into any project's open .agents/skills/ directory
mkdir -p .agents
ln -s ~/src/jstack/skills .agents/skills
```

### Option 2: User-Global Install
```bash
# Universal open standard (Codex, OpenCode, Claude Code, Cursor, Gemini CLI, Windsurf)
mkdir -p ~/.agents
ln -s ~/src/jstack/skills ~/.agents/skills

# Optional ADE-specific user paths if your version does not yet scan ~/.agents/skills:
# ln -s ~/src/jstack/skills ~/.claude/skills
# ln -s ~/src/jstack/skills ~/.cursor/skills
```

### Option 3: Native Plugin Manifests (Claude Code & Cursor)
This repository ships both [`.claude-plugin/plugin.json`](../../.claude-plugin/plugin.json) and [`.cursor-plugin/plugin.json`](../../.cursor-plugin/plugin.json) pointing directly at `./skills/` and `./agents/`.

---

## Multi-Model Panels (`orchestrate`) Across ADEs

`orchestrate` (`ARENA`, `SWARM`, `INTERROGATE`) and `communicate` (`TRAIL` cross-vendor review) never hardcode vendor-specific model slugs:

1. **Tier 1 (Native Multi-Model ADEs — Antigravity, Cursor, OpenCode):** Map `frontier-deep`, `frontier-fast`, and `cross-vendor-panel` in `~/.config/jstack/models.yaml` to distinct available models.
2. **Tier 2 (Single-Vendor ADEs with CLI/Gateway Bridges):** Enable installed secondary CLIs (`claude -p`, `codex exec`, `gemini -p`, `opencode`) in `~/.config/jstack/models.yaml` so single-vendor hosts still run genuine cross-vendor judges and adversaries.
3. **Tier 3 (Zero-Setup Fallback):** Spawn fresh-context independent subagents on the session model and label the review line `same-vendor fallback`.

---

## Transcript Path Override

Scripts and skills that audit session transcripts (`investigate` `RECALL`, `communicate` `TRAIL`, `skills/jstack-mode/scripts/worktree-audit.sh`) automatically check standard ADE locations. If your ADE stores transcripts elsewhere, export:

```bash
export JSTACK_TRANSCRIPT_DIR="/path/to/your/workspace/transcripts"
```
