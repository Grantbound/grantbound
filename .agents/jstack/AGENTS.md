# AGENTS.md — `jstack`

Read [`PSP.md`](PSP.md), [`docs/system-context.md`](docs/system-context.md), and [`docs/code-map.md`](docs/code-map.md) before adding skills, changing playbooks, or reshaping contracts. Keep this file concise (~80 lines); put enforceable rules in [`scripts/validate-jstack.mjs`](scripts/validate-jstack.mjs), not prose.

## Repository Map

- `docs/system-context.md` — Concise runtime profile, execution surfaces, and non-negotiable invariants for agents.
- `docs/code-map.md` — Auto-generated module, entry-point, symbol, and dependency map (never hand-edit; regenerate with `gather_facts.py --mode codemap`).
- `skills/jstack-mode/` — Front-door router (`SKILL.md`), two-role subagent contract (`worker.md`), 30 principles (`principles/`), 23 playbooks (`playbooks/`), `scripts/watch-pr/`, `scripts/worktree-audit.sh`.
- `skills/<skill>/` — 23 total ADE-agnostic Open Agent Skills (18 core factory + 5 domain specialists).
- `agents/jstack-agent.md` — Portable delegate subagent contract.
- `docs/harness/README.md` — Capability mapping across 7 ADEs.
- `docs/factory-cockpit.html` — Agent-authored editorial Architecture & Factory Brief (update only on meaningful architectural, functional, or guardrail PRs).
- `scripts/validate-jstack.mjs` — Authoritative deterministic repo validator (runs locally and in `.github/workflows/validate.yml`).
- `plugin.json`, `.claude-plugin/plugin.json`, `.cursor-plugin/plugin.json` — Synchronized plugin manifests.

## Verification Commands (Cold-Start)

```bash
# Primary repo gate (must exit 0 before every commit/PR)
node scripts/validate-jstack.mjs

# Fact collector & Code Map smoke check (regenerate with --out docs/code-map.md)
python3 -B -W error skills/system-atlas/scripts/gather_facts.py --repo . --mode repo > /dev/null
python3 -B -W error skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap > /dev/null
```

## Rule-to-Enforcer Table

| Rule | Mechanical Enforcer |
|---|---|
| Skill folder matches YAML `name:` & valid frontmatter | `scripts/validate-jstack.mjs` (§1) |
| All 3 plugin manifests share version & pointers | `scripts/validate-jstack.mjs` (§2) |
| All internal relative markdown links resolve | `scripts/validate-jstack.mjs` (§3) |
| All playbooks & principles indexed in `jstack-mode/SKILL.md` | `scripts/validate-jstack.mjs` (§4) |
| Prototype & cockpit contract (single HTML, zero local server, ≥3 variants, persistence + Reset, zero em-dashes) | `scripts/validate-jstack.mjs` (§4) |
| Zero `pstack`/`poteto`/Cursor-only leaks in `skills/` & `agents/` | `scripts/validate-jstack.mjs` (§5) |
| All Python/JS/Bash scripts parse cleanly with zero real linter bypasses & zero `__pycache__` | `scripts/validate-jstack.mjs` (§6) + `.gitignore` |
| Every PR passes repo validator, cockpit UI/CSS audits & `docs/code-map.md` freshness in CI | `.github/workflows/validate.yml` |

## Default Workflow (`jstack-mode` Dogfooding)

- Follow [`skills/jstack-mode/SKILL.md`](skills/jstack-mode/SKILL.md) by default on non-trivial changes: run a short model interview before locking open product, architectural, or UI trade-offs.
- Before editing production UI (including `docs/factory-cockpit.html`), build a throwaway single-file HTML prototype under `prototypes/` (gitignored, zero local server, ≥3 variants, `localStorage` + Reset) and pause for the operator's pick.
- **Human Merge Gate:** Open PRs and verify CI passes (`validate`), then **pause for explicit human approval before merging** unless the operator explicitly instructs auto-merge on that specific PR.

## Irreducible Judgment Calls

- Prefer adding a mode to an existing skill over creating a new top-level skill (see `PSP.md` Anti-Goals).
- Keep all prose concise, active, and free of AI fluff (`skills/unslop/SKILL.md` `PROSE` mode).
- Store per-PR interactive review surfaces and decision trails under `.audit/` (gitignored), and throwaway UI mockups under `prototypes/` (gitignored).
