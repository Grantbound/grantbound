# AGENTS.md — Grantbound Core (`@grantbound/core` + `grantbound`)

Read [`PSP.md`](PSP.md), [`docs/system-context.md`](docs/system-context.md), and [`docs/code-map.md`](docs/code-map.md) before changing authorization semantics, persistence schemas, MCP/WebMCP bridges, or CLI contracts. Keep this file concise (~80 lines); enforce invariants with tests and CI, not prose.

## Core Engineering Invariants

1. **Zero runtime dependencies in both SDKs.** `package.json` (`@grantbound/core`, Node.js >= 22.5) and `python/pyproject.toml` (`grantbound`, Python >= 3.11) must stay free of third-party runtime dependencies.
2. **Fail-closed authorization & non-widening guardrails.** `denyByDefault()` and `denyOverrides` are non-negotiable defaults; `policy.guardrail()` (`effect: 'escalate'`) may only narrow or escalate, never widen access or override explicit `deny`.
3. **Byte-for-byte TypeScript <-> Python parity.** Any change to canonical JSON, confirmation/approval HMAC tokens, SHA-256 receipt hash chains, MCP 2025, WebMCP, CLI, or SQLite/PostgreSQL persistence in `src/` MUST be mirrored in `python/src/grantbound/` with paired tests.
4. **Idempotent SQL migrations.** Any PostgreSQL/SQLite schema change must ship an idempotent upgrade script in `sql/` verified against `sql/001_grantbound_initial.sql`.

## Repository Map

- `src/` — Zero-dependency TypeScript core (`runtime.ts`, `persistence.ts`, `mcp-client.ts`, `webmcp.ts`, `cli.ts`, `protocol.ts`, `components.ts`, `adapters.ts`, `bin/grantbound.ts`).
- `python/src/grantbound/` — Zero-dependency Python 3.11+ mirror with shared SQLite/Postgres parity.
- `sql/` — PostgreSQL initial schema (`001`) and idempotent upgrade migrations (`002`–`005`).
- `test/` & `python/tests/` — Unit, adversarial hardening (`v05`/`v06`/`v07`), persistence, and cross-language parity suites.
- `examples/` — Runnable Meridian (CRM), Clearline (support), and Keel (warehouse) hosts.
- `docs/system-context.md`, `docs/code-map.md`, `docs/factory-cockpit.html` — Production profile, deterministic module map, and editorial Architecture & Factory Brief.
- `.agents/skills/` -> `.agents/jstack/skills/` — Vendored `jstack` Open Agent Skills (git subtree).

## Cold-Start Verification Commands

```bash
# TypeScript typecheck, build, test, and package hygiene
npm run check
npm test
npm pack --dry-run

# Python syntax, lint, typecheck, and parity tests
python3 -m compileall -q python/src python/tests
ruff check --select F,E9 python/src python/tests
pytest -v python/tests

# jstack subtree & deterministic code-map regeneration
node .agents/jstack/scripts/validate-jstack.mjs
python3 -B .agents/jstack/skills/system-atlas/scripts/gather_facts.py --repo . --mode codemap --out docs/code-map.md
```

## Default Workflow (`jstack-mode`)

- Start non-trivial tasks via `.agents/skills/jstack-mode/SKILL.md` (`PSP.md` gate -> playbook -> proof before edit -> verification).
- Keep `.agents/jstack/` clean for subtree syncs (`git subtree pull --prefix=.agents/jstack https://github.com/jshearin01/jstack.git main --squash`); never mix `grantbound` source edits and `.agents/jstack/` edits in the same commit.
- Store per-PR review surfaces under `.audit/` and throwaway HTML prototypes under `prototypes/` (both gitignored).
- **Human Merge Gate:** Open PRs and verify CI passes before merging unless explicitly instructed otherwise. Merge subtree PRs with **merge commits** (never squash/rebase).
