# System Context & Runtime Profile (`jshearin01/jstack`)

> Concise runtime reality for coding agents working on `jstack`. Pair with auto-generated [`code-map.md`](code-map.md).

## 1. Current Scale, Stage & Budgets

| Metric | Current Reality | Target |
|---|---|---|
| **Repository Type & Stage** | Portable Open Agent Skills & CLI Toolkit (no hosted production server) | Zero-dependency, ADE-agnostic skill stack |
| **Active Consumers** | Local coding agents & ADE harnesses (Antigravity, Claude Code, Cursor, Codex, OpenCode, Gemini CLI, Windsurf) | All 7 ADEs via single flat `skills/` tree |
| **Traffic / Load** | N/A (cloned or symlinked locally; CI runs on PR push via GitHub Actions) | Deterministic cold-start validation under 2s |
| **Repo Footprint** | 23 skills (18 core + 5 domain), 23 playbooks, 30 principles, 3 plugin manifests | Prefer new modes in existing skills over new top-level skills |
| **Validation Latency Budget** | `< 2s` locally (`node scripts/validate-jstack.mjs`), `< 30s` on GitHub Actions | Zero external network calls or server setup required |
| **Runtime Dependencies** | Node 22+, Python 3.10+ stdlib only for core scripts, Bash; optional Bun/TS for `watch-pr` & `formal-verification` | Keep `validate-jstack.mjs` and `gather_facts.py` zero-dependency |

**Scale Rule for Agents:** Do not introduce hosted servers, build bundlers, npm install steps for core validation, or editor-specific lock-in. Every HTML surface (`docs/factory-cockpit.html`, prototypes) must open directly via `file://` with zero local server.

## 2. Execution Runtimes & Verification Surfaces

| Component | Runtime & Host | Concurrency / Instances | External Connections |
|---|---|---|---|
| **Repo Validator (`scripts/validate-jstack.mjs`)** | Local Node 22+ CLI & GitHub Actions (`ubuntu-latest`) | Single-process deterministic check | None (pure local filesystem) |
| **Fact Collector & Code Map (`skills/system-atlas/scripts/gather_facts.py`)** | Python 3.10+ stdlib CLI (`python3 -B`) | Single-process read-only walk + atomic file write | Local `git` subprocess only |
| **Cockpit & Prototypes (`docs/factory-cockpit.html`, `prototypes/*.html`)** | Desktop & mobile browsers via `file://` or preview iframe | Client-only (`localStorage` + Reset/Clear) | Zero external CDNs in `docs/factory-cockpit.html` |
| **GitHub CI & PR Automation (`.github/workflows/validate.yml`, `watch-pr`)** | GitHub Actions runner / optional local Bun CLI | 1 workflow job per PR push | GitHub API (`gh` CLI) |

## 3. Non-Negotiable Invariants

- **Single flat `skills/` source of truth:** All 23 skills live under `skills/<name>/SKILL.md` with YAML `name:` matching the folder name; `plugin.json`, `.claude-plugin/plugin.json`, and `.cursor-plugin/plugin.json` must share identical version and pointers.
- **Zero legacy/IDE leaks:** Zero `pstack`, `poteto`, or Cursor-only references inside `skills/` or `agents/` (enforced mechanically by `scripts/validate-jstack.mjs` §5).
- **Zero broken internal links & clean scripts:** Every relative markdown link resolves, all Python/JS/Bash scripts parse cleanly, and zero `__pycache__` directories are committed.
- **Cockpit & UI rules:** Zero em-dashes in `docs/factory-cockpit.html`, `design_audit.py --strict` passes, `css-audit.js` reports 0 issues, and valid inline JS compiles cleanly.
- **Human Merge Gate:** Open PRs and verify CI `validate` passes, then pause for explicit human approval before merging unless explicitly instructed otherwise.

## 4. Pointers for Coding Agents

- **Auto-generated Code Map:** [`code-map.md`](code-map.md) (regenerate via `python3 -B skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md`)
- **Product Strategy:** [`../PSP.md`](../PSP.md)
- **Visual Human Cockpit:** [`factory-cockpit.html`](factory-cockpit.html)
- **Visual System Explainer:** [`jstack-visual-explainer.html`](jstack-visual-explainer.html)
- **ADE Capability Matrix:** [`harness/README.md`](harness/README.md)
