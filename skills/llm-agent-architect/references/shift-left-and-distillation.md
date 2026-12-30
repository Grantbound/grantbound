# Shift-Left AI Architecture, Eval-First Contracts & Distillation Jobs

Reference file for `llm-agent-architect`, `machine-learning-engineer`, and `playbooks/ai-shift-left.md`. Read this when designing AI-enabled product features, enforcing eval-first + confidence-scored wrappers, or automating trajectory distillation back toward classical ML and deterministic code.

---

## 1. Core Axiom & Compute Escalation Ladder (L0 → L4)

**AI should enable everything that deterministic code alone or human scale cannot — it should never replace code that can be deterministic.**

Start at **L0** and escalate right only when lower tiers fail the golden eval bar. Once in production, log every call and continuously shift repeated patterns back left (**L4 → L3 → L2 → L1 → L0**):

1. **L0 — Deterministic Code:** Pure functions, regex/parsers, typed rules, SQL, fixed API orchestration. If the code is hard to write, use AI *during development* to design, test, and verify the L0 implementation rather than shipping an LLM at runtime.
2. **L1 — Classical ML:** Logistic/linear regression, KNN, GBDT (XGBoost/LightGBM), embeddings + clustering. Sub-millisecond, cheap, reproducible.
3. **L2 — Decision Model / Single LLM Task:** One stateless call with strict structured output and **zero loops** (classification, extraction, normalization, structured synthesis).
4. **L3 — Predefined LLM Workflow:** Fixed DAG of steps (route → extract → validate) with explicit typed handoffs and bounded retries.
5. **L4 — Autonomous Agent:** Goal + LLM + tools in a loop. Most expensive and least deterministic; reserve for genuinely open-ended tasks whose step sequence cannot be known upfront.

**Hybrid Fast-Path Pattern:** If trace analysis shows an L4 agent executes the same 5 steps 8 out of 10 times, codify those 5 steps as an **L0 deterministic fast-path** and escalate to the L4 agent only on failure or low confidence — cutting token cost and latency by ~80% while preserving capability.

---

## 2. Language-Agnostic Telemetry & Eval Contracts (JSON Schema)

Every AI-enabled product must emit three structured, PII-scrubbed records so automated distillation and error-analysis jobs can run without custom glue:

### A. `ai_invocation_log` (Every ML / LLM / Tool Call)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ai_invocation_log",
  "type": "object",
  "required": [
    "event_id", "timestamp", "trace_id", "feature", "tier",
    "model_or_version", "input_hash", "input_payload", "output_payload",
    "confidence", "latency_ms", "status"
  ],
  "properties": {
    "event_id": { "type": "string" },
    "timestamp": { "type": "string", "format": "date-time" },
    "trace_id": { "type": "string" },
    "feature": { "type": "string" },
    "tier": { "type": "string", "enum": ["L0", "L1", "L2", "L3", "L4"] },
    "model_or_version": { "type": "string" },
    "prompt_or_code_sha": { "type": "string" },
    "input_hash": { "type": "string" },
    "input_payload": { "type": "object" },
    "output_payload": { "type": "object" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "rationale": { "type": "string" },
    "tool_trajectory": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["tool", "status", "latency_ms"],
        "properties": {
          "tool": { "type": "string" },
          "args_hash": { "type": "string" },
          "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
          "status": { "type": "string", "enum": ["ok", "retry", "error"] },
          "latency_ms": { "type": "number" }
        }
      }
    },
    "input_tokens": { "type": "integer", "minimum": 0 },
    "output_tokens": { "type": "integer", "minimum": 0 },
    "estimated_cost_usd": { "type": "number", "minimum": 0 },
    "latency_ms": { "type": "number", "minimum": 0 },
    "status": { "type": "string", "enum": ["ok", "low_confidence", "escalated", "error"] },
    "error_code": { "type": ["string", "null"] }
  }
}
```

### B. `user_outcome_event` (Ground-Truth User Behavior)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "user_outcome_event",
  "type": "object",
  "required": ["event_id", "timestamp", "trace_id", "feature", "outcome"],
  "properties": {
    "event_id": { "type": "string" },
    "timestamp": { "type": "string", "format": "date-time" },
    "trace_id": { "type": "string" },
    "feature": { "type": "string" },
    "outcome": { "type": "string", "enum": ["accepted", "edited", "rejected", "retried", "abandoned"] },
    "human_corrected_output": { "type": ["object", "null"] },
    "time_to_decision_ms": { "type": "number", "minimum": 0 }
  }
}
```

### C. `eval_case` (Golden Eval & Training Row)
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "eval_case",
  "type": "object",
  "required": ["case_id", "feature", "input", "expected_output", "provenance"],
  "properties": {
    "case_id": { "type": "string" },
    "feature": { "type": "string" },
    "input": { "type": "object" },
    "expected_output": { "type": "object" },
    "min_confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "provenance": { "type": "string", "enum": ["seed", "hitl_low_confidence", "prod_incident", "distillation"] },
    "verified_by": { "type": "string" }
  }
}
```

---

## 3. Eval-First & Confidence Wrapper Starter Templates

### A. TypeScript (`Zod` + `Vitest`)

```ts
// src/ai/gateway.ts — Single logged entry point for all ML/LLM calls
import { z } from "zod";

export const ConfidenceEnvelope = <T extends z.ZodTypeAny>(payloadSchema: T) =>
  z.object({
    result: payloadSchema,
    confidence: z.number().min(0).max(1),
    rationale: z.string().min(1),
  });

export type ComputeTier = "L0" | "L1" | "L2" | "L3" | "L4";

export interface InvokeOptions<T extends z.ZodTypeAny> {
  feature: string;
  tier: ComputeTier;
  modelOrVersion: string;
  traceId: string;
  minConfidence?: number;
  schema: T;
  input: Record<string, unknown>;
  run: () => Promise<unknown>;
  log: (record: Record<string, unknown>) => Promise<void>;
}

export async function invokeAI<T extends z.ZodTypeAny>(opts: InvokeOptions<T>) {
  const start = performance.now();
  const minConf = opts.minConfidence ?? 0.85;
  const wrapped = ConfidenceEnvelope(opts.schema);

  try {
    const raw = await opts.run();
    const parsed = wrapped.parse(raw);
    const status = parsed.confidence < minConf ? "low_confidence" : "ok";
    await opts.log({
      timestamp: new Date().toISOString(),
      trace_id: opts.traceId,
      feature: opts.feature,
      tier: opts.tier,
      model_or_version: opts.modelOrVersion,
      input_payload: opts.input,
      output_payload: parsed.result,
      confidence: parsed.confidence,
      rationale: parsed.rationale,
      latency_ms: Math.round(performance.now() - start),
      status,
    });
    return { ...parsed, needsReview: status === "low_confidence" };
  } catch (err) {
    await opts.log({
      timestamp: new Date().toISOString(),
      trace_id: opts.traceId,
      feature: opts.feature,
      tier: opts.tier,
      model_or_version: opts.modelOrVersion,
      input_payload: opts.input,
      output_payload: {},
      confidence: 0,
      latency_ms: Math.round(performance.now() - start),
      status: "error",
      error_code: err instanceof Error ? err.name : "UnknownError",
    });
    throw err;
  }
}
```

```ts
// evals/invoice_normalize.eval.test.ts — Eval-first gate (Vitest)
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { normalizeInvoice } from "../src/features/invoiceNormalize";

const GOLDEN = readFileSync("evals/invoice_normalize/golden.jsonl", "utf8")
  .trim()
  .split("\n")
  .map((line) => JSON.parse(line));

const PASS_CUTOFF = 0.995; // 99.5% golden pass bar

describe("invoice_normalize golden eval", () => {
  it(`meets >= ${PASS_CUTOFF * 100}% accuracy with calibrated confidence`, async () => {
    let passed = 0;
    for (const row of GOLDEN) {
      const out = await normalizeInvoice(row.input);
      expect(out.confidence).toBeGreaterThanOrEqual(0);
      expect(out.confidence).toBeLessThanOrEqual(1);
      if (JSON.stringify(out.result) === JSON.stringify(row.expected_output)) {
        passed += 1;
      }
    }
    expect(passed / GOLDEN.length).toBeGreaterThanOrEqual(PASS_CUTOFF);
  });
});
```

### B. Python (`Pydantic` + `Pytest`)

```python
# src/ai/gateway.py — Single logged entry point for all ML/LLM calls
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from time import perf_counter
from typing import Generic, Literal, TypeVar
from pydantic import BaseModel, Field

T = TypeVar("T", bound=BaseModel)
ComputeTier = Literal["L0", "L1", "L2", "L3", "L4"]

class ConfidenceEnvelope(BaseModel, Generic[T]):
    result: T
    confidence: float = Field(ge=0.0, le=1.0)
    rationale: str = Field(min_length=1)

async def invoke_ai(
    *,
    feature: str,
    tier: ComputeTier,
    model_or_version: str,
    trace_id: str,
    payload_type: type[T],
    input_payload: dict,
    run: Callable[[], Awaitable[dict]],
    emit_log: Callable[[dict], Awaitable[None]],
    min_confidence: float = 0.85,
) -> tuple[ConfidenceEnvelope[T], bool]:
    start = perf_counter()
    try:
        raw = await run()
        envelope = ConfidenceEnvelope[payload_type].model_validate(raw)
        status = "low_confidence" if envelope.confidence < min_confidence else "ok"
        await emit_log({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "trace_id": trace_id,
            "feature": feature,
            "tier": tier,
            "model_or_version": model_or_version,
            "input_payload": input_payload,
            "output_payload": envelope.result.model_dump(),
            "confidence": envelope.confidence,
            "rationale": envelope.rationale,
            "latency_ms": round((perf_counter() - start) * 1000, 2),
            "status": status,
        })
        return envelope, status == "low_confidence"
    except Exception as exc:
        await emit_log({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "trace_id": trace_id,
            "feature": feature,
            "tier": tier,
            "model_or_version": model_or_version,
            "input_payload": input_payload,
            "output_payload": {},
            "confidence": 0.0,
            "latency_ms": round((perf_counter() - start) * 1000, 2),
            "status": "error",
            "error_code": type(exc).__name__,
        })
        raise
```

```python
# tests/evals/test_invoice_normalize_eval.py — Eval-first gate (Pytest)
import json
from pathlib import Path
import pytest
from src.features.invoice_normalize import normalize_invoice

PASS_CUTOFF = 0.995

@pytest.mark.asyncio
async def test_invoice_normalize_golden_eval() -> None:
    rows = [
        json.loads(line)
        for line in Path("evals/invoice_normalize/golden.jsonl").read_text().splitlines()
        if line.strip()
    ]
    passed = 0
    for row in rows:
        envelope, _ = await normalize_invoice(row["input"])
        assert 0.0 <= envelope.confidence <= 1.0
        if envelope.result.model_dump() == row["expected_output"]:
            passed += 1
    assert (passed / len(rows)) >= PASS_CUTOFF
```

---

## 4. Reusable Analysis Job Templates (Scheduled / Batch)

Run these read-only jobs on a daily or weekly schedule (cron, Temporal, GitHub Actions, or warehouse SQL + coding agent) to keep the product compounding left:

### Job 1: Low-Confidence HITL Curation Job
- **Input:** `ai_invocation_log` rows where `status == "low_confidence"` OR `user_outcome_event.outcome in ("edited", "rejected")` over the last 24h.
- **Steps:**
  1. Deduplicate by `input_hash` and rank by frequency × business impact.
  2. Export top N uncertain items to the human review queue (Slack/Linear/review UI) with original input, AI output, `confidence`, and `rationale`.
  3. On human sign-off, append `{ case_id, feature, input, expected_output: human_corrected_output, provenance: "hitl_low_confidence" }` to `evals/<feature>/golden.jsonl` and the L1 ML training table.
- **Exit signal:** Alert if low-confidence rate rises >2× baseline week-over-week (drift indicator).

### Job 2: Trajectory & Pattern Shift-Left Distillation Job
- **Input:** 7–30 days of `ai_invocation_log` (`tier in ("L2", "L3", "L4")`, `status == "ok"`) joined with `user_outcome_event.outcome == "accepted"`.
- **Steps:**
  1. Group traces by `feature` and normalized `tool_trajectory` signature (`[tool_1 -> tool_2 -> ...]`), input regex/schema clusters, and retry patterns.
  2. Flag any **distillation candidate** where:
     - One trajectory or deterministic rule covers **≥70–80%** of accepted invocations, OR
     - ≥1,000 labeled `(input, output)` pairs exist for an L2 classification/extraction task suitable for **L1 classical ML** (logistic regression, GBDT, KNN).
  3. Emit a structured **Shift-Left Proposal** (RFC or draft PR) containing:
     - Candidate target tier (`L4 → L3`, `L3 → L2`, `L2 → L1`, or `L* → L0` fast-path + fallback).
     - Estimated token cost and p95 latency reduction (`current_cost * (1 - fast_path_coverage)`).
     - Proof command: new lower-tier implementation MUST pass the exact same `evals/<feature>/golden.jsonl` cutoff before replacing or fronting the higher tier.

### Job 3: User-Behavior Bottleneck Mining Job
- **Input:** `user_outcome_event` + product analytics events + `ai_invocation_log` over the last 7 days.
- **Steps:**
  1. Identify top user friction clusters: high `time_to_decision_ms`, repeated `retried`/`edited`/`abandoned` sequences, or manual multi-step loops users repeat daily.
  2. For each bottleneck, classify the **lowest viable automation tier (`L0 → L4`)** and draft a short opportunity brief (expected time saved, required eval dataset, data already logged vs. missing).
  3. Route top opportunities to `playbooks/product-triage.md` or `playbooks/ai-shift-left.md`.
