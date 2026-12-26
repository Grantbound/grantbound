---
name: formal-verification
description: >-
  High-assurance formal verification skill with three modes: CREATE (select the
  lowest-cost formal verifier such as TLA+, SMT/code-level verifier, proof
  assistant, or fuzz/PBT for races, retries, state machines, parsers, or unsafe
  code and generate a project-local formal-verify skill), MAINTAIN (detect
  model/code drift since the last sync commit, inject synthetic breaks to prove
  checks still fail, and distinguish model drift from real bugs), and VISUALIZE
  (run the bundled scripts/statechart CLI to check TLA+ models via TLC or Lean 4
  proofs and render plain-English Mermaid charts, bug paths, and axiom audits).
---

# Formal Verification (`formal-verification`)

Use when unit and integration tests cannot reach the interleaving, retry storm, state-machine edge, parser corner, or unsafe-code invariant that breaks a critical guarantee.

| Mode | When to Use |
|---|---|
| **`CREATE`** | Verify one critical property formally and generate a project-local recheck skill |
| **`MAINTAIN`** | Covered code changed since the formal skill's sync commit; update model & re-verify |
| **`VISUALIZE`** | Check a TLA+ spec (TLC) or Lean 4 proof (`v4.34.1`) and draw plain-English Mermaid charts via [`scripts/statechart`](scripts/statechart) |

---

## Mode 1: CREATE (Build a Project-Local Formal Verification Skill)

1. **Pick one high-value promise:** Identify the single highest-risk untested guarantee (concurrency race, lock/lease protocol, retry/idempotency loop, state machine, parser, authorization boundary, unsafe memory).
2. **Choose the lowest-cost tool that proves it:**
   - **TLA+ / TLC** (default): event ordering, concurrent actors, retries, crashes, leases, distributed protocols.
   - **Code-level verifier / SMT** (Kani, CBMC, Z3, Dafny, Verus): per-input arithmetic, bounds, memory, or data-structure invariants.
   - **Proof assistant** (Lean 4): unbounded mathematical or structural theorems.
   - **Fuzz / Property-Based Testing** (fast-check, Hypothesis, cargo-fuzz): fallback when no formal verifier fits.
3. **Model faithfully & prove the check can fail:** Match the code's actual atomic steps (never idealize away races). **Inject a broken variant first** and confirm the verifier catches it. If the verifier exposes a real bug in current code, report it honestly — never weaken an invariant to force green.
4. **Generate the project-local skill** (`.agents/skills/formal-verify-<target>/SKILL.md`):
   - List exact covered files/symbols and record the **sync commit SHA**.
   - Provide the exact rerun command (referencing `formal-verification` `VISUALIZE` mode for TLA+/Lean charts).
   - Prove the generated skill cold against a scratch bug in the real code before handing it off.

---

## Mode 2: MAINTAIN (Anti-Drift Verification Upkeep)

Passing on a stale model is worse than no model at all. Edit scope is strictly verification artifacts — never product code.

1. Locate existing formal-verify skills and their recorded **sync commit SHA**.
2. Run the verification as-is to record baseline status.
3. Diff every covered file since the sync commit (including moved/renamed symbols and *new* writers to guarded state). Classify each change: `no effect`, `model drift`, `intentional promise change` (must have explicit commit/PR/ADR evidence), or `bug candidate`.
4. **Update model/harness strictly from code before rerunning** (never tune a model just to make it green).
5. Rerun:
   - **If PASS:** Inject a synthetic break to prove the updated check can still fail, then revert the synthetic break.
   - **If FAIL:** Replay the counterexample step by step against the real code to separate model error from a genuine code bug (naming the introducing commit).
6. Advance the sync commit SHA, re-run the project-local skill cold, and report outcome: `in sync`, `updated`, `bug`, or `blocked` (land verification updates separately from product fixes).

---

## Mode 3: VISUALIZE (TLA+ & Lean 4 Statechart Compiler)

`scripts/statechart` runs `scripts/statechart.ts` with Node 22.18–22.x / 23.6+, Bun 1.1.5+, or Deno 2.0+. Always point `--out DIR` at a new or empty scratch directory outside your checkout.

### TLA+ Models (TLC)
```sh
<skill-dir>/scripts/statechart SPEC.tla [--config FILE] [--view FILE] [--out DIR]
```
- First run installs TLC + Java via `mise` (needs network). `--tactics` exits `2` on `.tla`.
- Write every agreed rule as an `INVARIANT` (never weaken a rule to make it pass). Write `Next` as a disjunction of named actions, and add a no-op terminal action for valid end states so `NoDeadlock` holds.
- Use `--view FILE` exporting `state(vars)` (string = flat, array = nested, object = parallel regions), `step(action, from, to)`, plus optional `group(vars)`, `colors`, and `title` to translate state/arrow labels into plain operator language. Aim for ≤20 arrows; never hide bug-path states or merge states breaking different rules.
- Chart budget: 500 states counted by TLC (above 500 states, only bug paths are drawn; reruns after first break cap at 100k states).
- **Mandatory code replay:** Replay every TLA+ bug path step by step against real code as a test or live repro. If the bug cannot happen in real code, treat the model as wrong until proven otherwise.

### Lean 4 Proofs (Pinned `v4.34.1`)
```sh
<skill-dir>/scripts/statechart FILE.lean THEOREM [--view FILE] [--tactics] [--out DIR]
```
- Requires Lean `v4.34.1` (`LEAN_SYSROOT`, `PATH`, or `mise` `http:lean`); any other version exits `2`. Copy Lake packages to a temp folder first so `lake setup-file` does not dirty your repo.
- Outputs: `lemmas.mmd` (dependency `flowchart TD`, cap 60 nodes), `proof.mmd` (tactic proof tree, cap 40 blocks), `report.md` (audit verdict, axioms, shortest unproven paths), and `facts.json` (from `scripts/lean/Extract.lean`).
- **Compiler-enforced soundness:** A `--view FILE` (`title`, `lemma`, `group`, `branch`, `caseLabel`) can **never** hide the target theorem, `sorry`, failing steps, custom axioms, native code (`native_decide`), or lemmas depending on them (exits `2`).
- **Exit codes:** `0` = closed proof (only `propext`, `Classical.choice`, `Quot.sound`); `1` = audit finding (`sorry`, open goal, failing step, custom axiom, unchecked native code); `2` = invalid args, soundness violation, or unsupported Lean pin.

### Rendering & Hand-Off
- Display `chart.mmd` (TLA+) or `lemmas.mmd` + optional `proof.mmd` (Lean 4) as Mermaid blocks. For large charts or image requests, render SVG with Pele per [`references/render.md`](references/render.md).
- Include the exact regeneration command, every bug/unproven path in plain English, and any steps or lemmas hidden by `--view`.

---

## Bundled Toolchain & References

- [`scripts/statechart`](scripts/statechart) & [`scripts/statechart.ts`](scripts/statechart.ts) — Full TLA+ (TLC) & Lean 4 (`scripts/lean/Extract.lean`) verification and Mermaid compiler with unit/fuzz tests (`scripts/test/`)
- [`references/render.md`](references/render.md) — Pinned `pele@1.9.0` SVG rendering instructions and light/dark themes
