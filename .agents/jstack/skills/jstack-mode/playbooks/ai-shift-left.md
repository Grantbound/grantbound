# Playbook: AI-Native Product Design & Shift-Left Distillation

**Build AI-enabled features at the lowest viable compute tier, prove them against golden evals before shipping, capture every I/O, confidence score, and user outcome, and continuously shift repeated AI trajectories left toward classical ML or deterministic code.**

Read [`../../llm-agent-architect/references/shift-left-and-distillation.md`](../../llm-agent-architect/references/shift-left-and-distillation.md) for JSON schemas, TypeScript/Python wrappers, and reusable analysis job templates, and [`../../implement/references/custom-linters.md`](../../implement/references/custom-linters.md) for CI/PR enforcement linters.

---

## Compute Escalation & Shift-Left Ladder

Always start at **L0** and escalate right only when lower tiers cannot meet the eval bar. Once live, continuously mine logs to push runtime logic back left:

| Tier | Mechanism | When to Use | Cost & Determinism |
|---|---|---|---|
| **L0** | **Deterministic Code** | Rules, parsers, schemas, math, fixed API orchestration. Use AI to *write and test* hard code, not execute it at runtime. | Lowest cost; 100% deterministic |
| **L1** | **Classical ML** | Regression, KNN, gradient boosting, embeddings/clustering where structured features or labeled examples suffice. | Sub-millisecond; reproducible |
| **L2** | **Decision Model / Single LLM Task** | Unstructured text extraction, classification, normalization, or single-pass reasoning with strict structured output and **zero loops**. | Low-medium cost; bounded variance |
| **L3** | **Predefined LLM Workflow** | Fixed multi-step DAG (route → extract → verify) with explicit state handoffs and bounded retries. | Medium cost; auditable steps |
| **L4** | **Autonomous Agent** | Open-ended goal + LLM + tools in a loop when step sequence genuinely cannot be known upfront. Last resort. | Highest cost; least deterministic |

---

## Steps

1. **Justify the lowest viable tier (`L0 → L4`):**
   - State what capability AI is *enabling* (impossible with code alone or infeasible at human scale, e.g., normalizing thousands of messy rows daily).
   - Prove why each lower tier (`L0`, `L1`, `L2`, `L3`) cannot satisfy the task. If deterministic code is merely hard to write, use AI during development to design, implement, and test `L0` code rather than shipping a runtime LLM call.
   - Respect the **Pre-Implementation Approval Gate**: get explicit operator approval on the tier choice, eval contract, or prototype before implementing production code.
2. **Build the golden eval set first (Eval-First Mandate):**
   - Before writing the ML model, prompt, workflow, or agent, author a clean, versioned `(input, expected_output)` golden dataset (`evals/<feature>/golden.jsonl`) plus edge-case and adversarial inputs.
   - Set an explicit pass threshold (e.g., `>= 99.5%` for high-trust extraction/routing, or a domain-calibrated `pass^k` / F1 bar) and wire it into `verify` (`pytest` / `vitest`).
3. **Implement behind the logged AI wrapper with mandatory confidence:**
   - Never call raw provider SDKs directly in feature code; route every ML/LLM/tool call through the repo's instrumented wrapper (`shift-left-and-distillation.md`).
   - Require every AI step and tool call to return a typed **confidence envelope** (`confidence: 0.0..1.0`, `rationale`, `tier`, `model_or_version`).
   - Log structured `ai_invocation_log` records (inputs, outputs, tool trajectory, confidence, latency, token/cost, `trace_id`, PII-scrubbed), `user_outcome_event` records (accepted, edited, overridden, abandoned), and deterministic errors (`../../operate/SKILL.md` `INSTRUMENT`).
4. **Wire mechanical enforcement (Linters + PR Gate):**
   - Enforce wrapper usage, paired eval files, and `confidence` schema fields in CI using the Python `ast` / Ruff and TypeScript `ast-grep` / ESLint templates in [`../../implement/references/custom-linters.md`](../../implement/references/custom-linters.md).
   - Verify every AI-feature PR passes golden evals above threshold before merge.
5. **Run low-confidence HITL curation (Continuous Eval Growth):**
   - Schedule the **Low-Confidence Curation Job** to pull outputs below the confidence threshold into a lightweight human review queue.
   - Convert human-verified corrections into new golden `eval_case` rows and ML training examples so the eval suite and training set compound automatically.
6. **Run periodic Shift-Left Distillation & Bottleneck Mining:**
   - **Trajectory Distillation Job:** Analyze logged traces for recurring patterns (e.g., an L4 agent taking the same 5 tool steps 8/10 times, recurring regexes, or consistent classification mappings). Codify the 8/10 deterministic fast-path (`L0`) or classical ML model (`L1`), escalate to the higher tier only on failure/low confidence, and prove parity against the golden eval set before merging.
   - **Error-to-Incident & User-Bottleneck Jobs:** Run read-only log analysis (`../../operate/SKILL.md` `MONITOR`) to turn recurring deterministic exceptions into structured Incident Reports / GitHub issues, and join user-outcome logs with AI traces to propose new `L0–L4` automations for user friction.

---

**Reply:** Chosen compute tier (`L0–L4`) with lower-tier rejection rationale, golden eval dataset path and pass rate, logging/confidence wrapper verification, active linter/PR checks, and scheduled curation/distillation jobs.
