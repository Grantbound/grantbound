# Creating Custom Linters to Enforce Implementation Rules

Load this reference when converting recurring engineering mistakes, concurrency hazards, Python `asyncio`/FastAPI pitfalls, or architectural boundaries into permanent automated checks (`implement` + `compound` `SHIFT-LEFT` / `CORRECT`).

## 1. Enforcement Ladder (Pick the Cheapest Tool That Catches the Bug)

1. **Built-in linter & strict compiler rules first:** Enable existing rules in `ruff`, `mypy`/`pyright`, `biome`/`eslint`, `tsc --strict`, `golangci-lint`, or `clippy` before writing custom code.
2. **Declarative AST search (`ast-grep` / Semgrep) second:** Best for cross-language structural bans (blocking calls inside `async`, `fetch()` without timeout, forbidden imports, `@ts-ignore`/`noqa` bans) in 10 lines of YAML.
3. **Custom AST script or plugin third:** Use Python's standard-library `ast` module, custom ESLint rules, or Go `go/analysis` when you need scope/nesting awareness (for example, "`await` inside a `with lock:` block" or "missing `tenant_id` filter on SQL query").
4. **Always wire into CI + `AGENTS.md`:** Run the exact same script locally and in GitHub Actions CI, and add one row to the repo's `Rule-to-Enforcer` table. Delete any duplicate prose rule once the check is live.

## 2. Design Rules for Agent-Friendly Linters

Every custom lint rule you write should follow four rules so coding agents self-correct on the first retry:
- **Print `file:line:rule_id: what failed -> exact fix`.** Name the exact replacement function, class, or pattern in the error message (for example, `Use await httpx_client.get(...) from request.app.state.http instead of requests.get`).
- **Write 1 positive + 1 negative test fixture per rule.** Prove the linter rejects a real bad snippet AND allows the idiomatic good snippet before enabling it.
- **Ban casual inline bypasses (`# noqa`, `@ts-ignore`, `eslint-disable`).** If a rare exception is legitimate, require an inline reason + linked issue/expiry and track bypass count in `docs/factory-cockpit.html`.
- **Ratchet legacy codebases cleanly:** On older repos with hundreds of pre-existing hits, run the check on `git diff --name-only origin/main...HEAD` (or baseline count) so zero *new* violations merge while old ones are cleaned up.

---

## 3. Python (`ruff` + Custom `ast` Concurrency/FastAPI Linter)

### A. Built-in Ruff Rules (`pyproject.toml`)
Enable Ruff's `ASYNC` (flake8-async), `BLE` (blind except), `B` (bugbear), `S` (security), and `RUF` rules first:
```toml
[tool.ruff.lint]
select = ["E", "F", "I", "B", "ASYNC", "BLE", "S", "RUF", "T20"]
# ASYNC100-ASYNC251 catch blocking time.sleep, requests, open(), subprocess,
# and cancel-scope mistakes inside `async def` functions automatically!
```

### B. Custom Python `ast` Script (Scope-Aware Concurrency & FastAPI Checks)
Drop a zero-dependency script at `scripts/lint_async_concurrency.py` to catch subtle bugs built-in linters miss (holding a lock across `await`, acquiring `threading.Lock` inside `async def`, swallowing `CancelledError`, and unreferenced `asyncio.create_task()`):

```python
#!/usr/bin/env python3
"""Custom AST linter for Python asyncio, FastAPI, and locking safety."""
import ast
import pathlib
import sys

ERRORS: list[str] = []

class ConcurrencyVisitor(ast.NodeVisitor):
    def __init__(self, path: pathlib.Path) -> None:
        self.path = path
        self.in_async = False
        self.lock_depth = 0

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        prev = self.in_async
        self.in_async = True
        self.generic_visit(node)
        self.in_async = prev

    def visit_With(self, node: ast.With) -> None:
        is_lock = any("lock" in ast.unparse(i.context_expr).lower() for i in node.items)
        if is_lock and self.in_async:
            ERRORS.append(
                f"{self.path}:{node.lineno}:ASYNC-LOCK-001: Sync `with lock:` inside `async def` "
                "can freeze or deadlock the event loop -> use `async with asyncio.Lock()` or offload via `asyncio.to_thread()`."
            )
        if is_lock:
            self.lock_depth += 1
        self.generic_visit(node)
        if is_lock:
            self.lock_depth -= 1

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        is_lock = any("lock" in ast.unparse(i.context_expr).lower() for i in node.items)
        if is_lock:
            self.lock_depth += 1
        self.generic_visit(node)
        if is_lock:
            self.lock_depth -= 1

    def visit_Await(self, node: ast.Await) -> None:
        if self.lock_depth > 0:
            ERRORS.append(
                f"{self.path}:{node.lineno}:LOCK-IO-002: `await` inside a lock block risks "
                "head-of-line blocking or deadlock -> compute/fetch I/O outside the lock and mutate memory briefly inside it."
            )
        self.generic_visit(node)

    def visit_Expr(self, node: ast.Expr) -> None:
        # Catch unreferenced asyncio.create_task(...) that Python can GC mid-flight
        if isinstance(node.value, ast.Call):
            fn = ast.unparse(node.value.func)
            if fn.endswith("create_task"):
                ERRORS.append(
                    f"{self.path}:{node.lineno}:ASYNC-GC-003: Unreferenced `create_task()` can be "
                    "garbage-collected mid-flight -> store the task reference in a tracked set with add_done_callback(set.discard)."
                )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if self.in_async and (node.type is None or ast.unparse(node.type) == "BaseException"):
            has_raise = any(isinstance(n, ast.Raise) for n in ast.walk(node))
            if not has_raise:
                ERRORS.append(
                    f"{self.path}:{node.lineno}:ASYNC-CANCEL-004: Catching bare except/BaseException "
                    "without re-raising swallows `asyncio.CancelledError` -> catch `Exception` or re-raise `CancelledError`."
                )
        self.generic_visit(node)

def main(roots: list[str]) -> int:
    for root in roots or ["."]:
        p = pathlib.Path(root)
        files = [p] if p.is_file() else p.rglob("*.py")
        for py in files:
            if any(part in py.parts for part in (".venv", "venv", "node_modules", "__pycache__")):
                continue
            tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
            ConcurrencyVisitor(py).visit(tree)
    for err in ERRORS:
        print(err)
    return 1 if ERRORS else 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
```

---

## 4. Language-Agnostic Structural Lints (`ast-grep` YAML)

When a repo spans multiple languages (Python, TypeScript, Go, Rust), [`ast-grep`](https://ast-grep.github.io/) runs structural AST rules in milliseconds with zero custom parser code:

```yaml
# rules/no-fastapi-on-event.yml
id: no-fastapi-on-event
language: python
severity: error
message: "@app.on_event is deprecated -> register startup/shutdown pools in an @asynccontextmanager lifespan(app) function."
rule:
  pattern: @$APP.on_event($EVENT)
```

```yaml
# rules/no-fetch-without-signal.yml
id: no-fetch-without-signal
language: typescript
severity: error
message: "fetch() must include a timeout signal -> pass `{ signal: AbortSignal.timeout(5000) }` or caller signal."
rule:
  pattern: fetch($URL, $OPTS)
  not:
    has:
      pattern: "signal: $SIG"
      stopBy: end
```

Run in CI with `ast-grep scan --error`.

---

## 5. TypeScript/JS & SQL Migration Custom Lint Blueprints

- **TypeScript / ESLint (`no-restricted-syntax` or custom plugin):**
  - Ban bare `catch (e) {}` blocks (require logging or rethrow).
  - Ban `Promise.all(items.map(...))` without a concurrency limiter (`p-limit`) in services handling user-sized lists.
  - Ban `@ts-ignore` via `@typescript-eslint/ban-ts-comment` (`ts-expect-error` allowed only with a description in negative type tests).
- **SQL Migration Lint (`scripts/check-migrations.mjs` or `.py`):**
  - Reject `CREATE INDEX` without `CONCURRENTLY` on large live tables (avoids table write locks during deploy).
  - Reject `DROP COLUMN` / `ALTER COLUMN TYPE` without an explicit dual-write/expand-contract marker.
  - Require `ENABLE ROW LEVEL SECURITY` + tenant policy on every multi-tenant table created in `migrations/`.

---

## 6. AI-Native Shift-Left Guardrail Linters & PR Gate

Enforce `playbooks/ai-shift-left.md` mechanically so no AI feature ships without I/O logging, a `confidence` envelope, and a paired golden eval test.

### A. Python `ast` Linter (`scripts/lint_ai_guardrails.py`)
Rejects direct LLM SDK imports outside the repo's logged gateway (`src/ai/gateway.py`) and checks that every module under `src/ai/features/` has a paired `tests/evals/test_<name>_eval.py`:

```python
#!/usr/bin/env python3
"""Enforce logged AI gateway usage and paired golden eval tests."""
import ast
import pathlib
import sys

RAW_SDK_MODULES = {"openai", "anthropic", "google.genai", "litellm"}
ALLOWED_GATEWAY = pathlib.Path("src/ai/gateway.py")
ERRORS: list[str] = []

for py in pathlib.Path("src").rglob("*.py"):
    if py == ALLOWED_GATEWAY:
        continue
    tree = ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if any(alias.name == m or alias.name.startswith(f"{m}.") for m in RAW_SDK_MODULES):
                    ERRORS.append(
                        f"{py}:{node.lineno}:AI-GATEWAY-001: Direct LLM SDK import `{alias.name}` "
                        "bypasses I/O + confidence logging -> call `invoke_ai(...)` from `src.ai.gateway`."
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            if any(node.module == m or node.module.startswith(f"{m}.") for m in RAW_SDK_MODULES):
                ERRORS.append(
                    f"{py}:{node.lineno}:AI-GATEWAY-001: Direct LLM SDK import `{node.module}` "
                    "bypasses I/O + confidence logging -> call `invoke_ai(...)` from `src.ai.gateway`."
                )

features_dir = pathlib.Path("src/ai/features")
if features_dir.exists():
    for py in features_dir.glob("*.py"):
        if py.name == "__init__.py":
            continue
        expected_eval = pathlib.Path("tests/evals") / f"test_{py.stem}_eval.py"
        if not expected_eval.exists():
            ERRORS.append(
                f"{py}:1:AI-EVAL-002: AI feature `{py.stem}` has no paired golden eval test "
                f"-> create `{expected_eval}` with golden dataset before merging."
            )

for err in ERRORS:
    print(err)
raise SystemExit(1 if ERRORS else 0)
```

### B. TypeScript (`ast-grep` YAML + ESLint)
Ban raw LLM SDK imports outside `src/ai/gateway.ts` and require `ConfidenceEnvelope(...)` on AI output schemas:

```yaml
# .ast-grep/rules/no-raw-llm-sdk-import.yml
id: no-raw-llm-sdk-import
language: typescript
severity: error
files: ["src/**/*.ts"]
ignores: ["src/ai/gateway.ts"]
message: "Direct LLM SDK import bypasses I/O + confidence logging -> route through `invokeAI` in `src/ai/gateway.ts`."
rule:
  any:
    - pattern: import $$$ from "openai"
    - pattern: import $$$ from "@anthropic-ai/sdk"
    - pattern: import $$$ from "@google/genai"
```

```js
// eslint.config.js snippet — ban raw LLM SDK imports outside src/ai/gateway.ts
{
  files: ["src/**/*.ts"],
  ignores: ["src/ai/gateway.ts"],
  rules: {
    "no-restricted-imports": ["error", {
      paths: [
        { name: "openai", message: "Use invokeAI() from src/ai/gateway.ts for mandatory I/O + confidence logging." },
        { name: "@anthropic-ai/sdk", message: "Use invokeAI() from src/ai/gateway.ts for mandatory I/O + confidence logging." },
        { name: "@google/genai", message: "Use invokeAI() from src/ai/gateway.ts for mandatory I/O + confidence logging." },
      ],
    }],
  },
}
```

### C. AI-Native PR Verification Checklist
Every PR adding or changing an ML model, LLM task, workflow, or agent must prove:
1. **Lowest Viable Tier (`L0 → L4`):** Explains why lower tiers (deterministic code / classical ML) cannot meet the golden eval bar.
2. **Eval-First Proof:** Includes versioned golden `(input, expected_output)` cases (`evals/<feature>/golden.jsonl`) passing above cutoff in CI.
3. **Mandatory Telemetry & Confidence:** Uses the logged gateway emitting `ai_invocation_log` + `confidence: 0..1` + `user_outcome_event` with PII scrubbing.

---

## 7. Wiring a New Linter Into a Repo

1. Place the script under `scripts/` (or `.ast-grep/rules/`).
2. Add a small test script verifying 1 failing fixture (exits non-zero) and 1 passing fixture (exits `0`).
3. Call it from the repo's primary verification command (`Makefile`, `package.json`, or `scripts/validate-*.mjs`) and `.github/workflows/*.yml`.
4. Record the rule in `AGENTS.md` under **Rule-to-Enforcer** and log it on the **Checks & Lints** tab of `docs/factory-cockpit.html`.
