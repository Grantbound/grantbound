# Setup & Configuration (`jstack-mode` Setup)

Use this procedure whenever the user asks to set up `jstack`, configure model roles/budgets, or bootstrap a repository for the `jstack` Software Factory.

---

## 1. Detect Active ADE & Available Models

1. Identify the active coding agent / ADE (Antigravity, Claude Code, Cursor, Codex, OpenCode, Gemini CLI, Windsurf) and check [`../../../docs/harness/README.md`](../../../docs/harness/README.md) for its native capability mapping.
2. Enumerate the model identifiers available to subagents in this session. Never write a model ID you have not confirmed exists; `inherit` is always valid.
3. Optionally detect secondary headless CLIs on `PATH` (`claude`, `codex`, `gemini`, `opencode`, `cursor-agent`) or an AI Gateway (`LITELLM_BASE_URL` / `OPENROUTER_API_KEY`) for Tier-2 cross-vendor judges and adversaries.

---

## 2. Choose Reasoning Budget & Capability Tiers

Ask the user to pick a starting budget:
- **`large`** — Frontier deep reasoning for design/code/judgment, high-speed frontier for swarm/verify, full 3-seat cross-vendor panels.
- **`medium`** — Standard high reasoning for design/code, fast model for swarm/verify, 2-seat panels.
- **`small`** — Fast/economical defaults across roles, single independent fresh-context reviewer.

Map each abstract capability tier to the active ADE's real model IDs (or `inherit`):

```yaml
# ~/.config/jstack/models.yaml
# Portable jstack capability-tier configuration (read by jstack-mode & orchestrate)
budget: large
tiers:
  frontier-deep: inherit        # Architecture, specs, complex code, bug root-cause, judgment
  frontier-fast: inherit        # Routine edits, swarm workers, verification, exploration
  cross-vendor-panel:           # Used by orchestrate (ARENA & INTERROGATE)
    - inherit
  cross-vendor-judge: inherit   # Distinct vendor from coordinator when available
cli_bridges:                    # Optional Tier-2 headless CLIs for single-vendor ADEs
  claude: false
  codex: false
  gemini: false
  opencode: false
transcript_dir: auto            # Override only if your ADE stores session logs elsewhere
```

Write `~/.config/jstack/models.yaml` idempotently (and mirror a short summary into the active ADE's native user rules file only if the ADE supports auto-loaded user rules — see `docs/harness/`). Never pollute a project's `AGENTS.md` with personal model choices.

---

## 3. Offer Project Software-Factory Bootstrap (Optional, Ask Once Each)

Inspect the active repository and offer only what is genuinely missing (skip silently if already present):

1. **Product Strategy Philosophy (`docs/psp/` or `PSP.md`):**
   *"This repo has no Product Strategy Philosophy yet. Want to create `docs/psp/` using `product-strategy-philosophy` so features, PRDs, and PRs align automatically?"*
2. **Concise Repo Map (`AGENTS.md`) + Agent Context & Code Map (`docs/system-context.md`, `docs/code-map.md`) + Factory Cockpit (`docs/factory-cockpit.html`):**
   *"Want a concise (~80-line) `AGENTS.md` (configured to always use `jstack` by default unless you say otherwise, and enforcing a `docs/factory-cockpit.html` update on every PR) paired with `docs/system-context.md`, auto-generated `docs/code-map.md`, and `docs/factory-cockpit.html` via `system-atlas`?"*
3. **App Verification Harness (`verify-<app>`):**
   *"Want to generate a project-local verification skill and user-POV feature map using `verify` (`CREATE-HARNESS`)?"*
4. **Ephemeral Cloud Dev Environment (`infra/cde/`):**
   *"Want to scaffold a cloud-agnostic Terraform/OpenTofu CDE using `cloud-dev-env` so agents can boot and verify the full stack remotely?"*
5. **Formal Verification (only for concurrency/state-machine/protocol repos):**
   *"Want to formally verify a critical invariant using `formal-verification`?"*

---

## 4. Required Directives in Every Bootstrapped `AGENTS.md`

Whenever bootstrapping a repository's `AGENTS.md`, always include these two non-negotiable directives (and wire the matching CI check into `.github/workflows/`):

```markdown
## Default Operating Mode (`jstack`)
- **Always use `jstack` (`jstack-mode`) by default on every task in this repository unless the user explicitly says not to.**
- **Enforce `docs/factory-cockpit.html` on every PR:** Every pull request MUST update `docs/factory-cockpit.html` (`system-atlas` `BRIEF` + `VISUAL-EXPLAINER`) before opening/merging; CI fails any PR that does not modify `docs/factory-cockpit.html`.
```

Drop-in GitHub Actions PR gate (add to the repo's PR validation workflow):

```yaml
      - name: Enforce docs/factory-cockpit.html update on every PR
        if: github.event_name == 'pull_request'
        run: |
          git diff --name-only "origin/${{ github.base_ref }}...HEAD" | grep -qx "docs/factory-cockpit.html" || {
            echo "::error::Every PR must update docs/factory-cockpit.html (system-atlas BRIEF + VISUAL-EXPLAINER)."
            exit 1
          }
```
