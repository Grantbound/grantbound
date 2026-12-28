# Product Strategy Philosophy — `jstack`

> **North Star:** Enable any engineer or product builder—using any coding agent or ADE—to run an opinionated, deterministic **Product Management + Architecture + Engineering + DevOps Software Factory** without vendor lock-in, cognitive debt, or skill bloat.

---

## Target Users & Anti-Personas

- **Target Users:** Staff/principal engineers, AI-native tech leads, solo founders, and small two-pizza product teams who want agents to write most of the code while humans retain crystal-clear product intent, architecture, and verification ownership.
- **Anti-Personas:**
  - *Single-vendor IDE maximalists* looking for proprietary plugin wrappers tied to one editor or model slug.
  - *Prompt-hoarders* who measure sophistication by having 80+ micro-skills, 1,500-line `AGENTS.md` style guides, or 30-agent roleplay swarms.
  - *Zero-comprehension "dark factory" shippers* who celebrate merging subsystems no human can explain during a 2 AM incident.

---

## Anti-Goals (What `jstack` Refuses to Become)

1. **No ADE or model vendor lock-in.** Never hardcode editor-specific tool names, `.cursor/`-only paths, or fixed vendor model slugs into skills or playbooks.
2. **No skill sprawl.** Do not split cohesive workflows into dozens of tiny overlapping skills. Prefer adding a sharp mode to an existing skill over adding a new top-level skill (keep total skills lean, ~20–23).
3. **No prose where a mechanical check works.** Never add a textual rule to `AGENTS.md` or a skill when `scripts/validate-jstack.mjs`, a strict type, a lint, or a test can reject the failure automatically.
4. **No non-executing review theater.** Never add LLM-on-LLM code review loops that burn tokens without proving runtime behavior.
5. **No shallow auto-generated boilerplate dashboards.** Never ship regex file-count HTML dumps or empty placeholder tables as "architecture visibility."

---

## `Even Over` Trade-Offs

- **Deterministic & formal proof** *even over* persuasive prose or adversarial LLM review chatter.
- **23 cohesive multi-mode skills in one flat `skills/` directory** *even over* 60 granular skills or per-ADE generated duplicate trees.
- **Main-agent context continuity & explicit Execution-DAG concurrency** *even over* default sub-agent delegation or uncontrolled agent swarms.
- **Human mental-model ownership (2 AM Incident Rule)** *even over* raw PR merge velocity.
- **Zero-server single-HTML prototypes & editorial briefs (`file://`)** *even over* hosted web dashboards requiring local dev servers or build pipelines.
- **Plain, direct teammate prose** *even over* cutesy inside-joke jargon or corporate marketing fluff.

---

## Executable Taste & Quality Bars

- **Single-HTML Prototypes (`playbooks/prototype.md`):** Must open directly as one `.html` file via `file://` with zero build step and zero local server (CDNs allowed), contain **at least 3 genuinely distinct variants** behind a switcher, and persist interactive state to `localStorage` or `IndexedDB` with a visible **Reset / Clear State** button.
- **Editorial Comprehension Briefs (`system-atlas`):** Must be grounded via `gather_facts.py`, omit empty sections completely, use ≤6–8 meaningful nodes per flow diagram, and pass Node `vm.Script` inline JS syntax verification.
- **Zero-Defect Repo Gate:** `node scripts/validate-jstack.mjs` must exit `0` locally and in GitHub Actions CI before any PR merges.
- **Smell Tests (Block Merge If Tripped):**
  - Any leftover `pstack`, `poteto`, or Cursor-only tool leak in `skills/` or `agents/`.
  - Any new Python/JS/Bash helper that fails syntax check or leaves `__pycache__` artifacts in git.
  - Any PR body exceeding 40 lines or omitting concrete verification receipts.
