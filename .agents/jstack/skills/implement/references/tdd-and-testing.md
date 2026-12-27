# TDD & Behavior-First Testing Craft

Load this reference when running `implement` (`TDD` mode) or writing tests alongside a feature or refactor.

## 1. Failing-Test-First Workflow (Bug Fixes & Invariants)

When fixing a bug with a clear, cheap local test path, make the broken behavior executable *before* changing production code. The goal is a focused regression test that fails before the fix and passes after it.

1. **Understand and reproduce the bug.** Identify the intended behavior, current broken behavior, affected code path, and smallest observable reproduction. State `Root cause: <X> because <Y>`.
2. **Choose the narrowest executable check.** Pick the closest unit, component, integration, or regression test already used by that module. Do not invent a heavy framework from scratch just to satisfy TDD.
3. **Write the failing test first.** Add the smallest focused test that encodes intended behavior from the caller's perspective, not internal implementation details.
4. **Run the new test before editing production code.** Confirm it fails for the exact intended reason. If it passes unexpectedly or fails due to setup noise, fix the test before touching production code.
5. **Implement the smallest root-cause fix.** Fix the underlying cause across all affected instances of the pattern while preserving nearby contracts.
6. **Rerun the regression test and nearby checks.** Confirm the new test passes and adjacent tests remain green.

## 2. When a Unit Test Is Impractical

Do not force a bad unit test when testing requires broad harness setup, brittle mocks, slow end-to-end infrastructure, production-only state, or massive fixture churn.

Instead, use the closest real executable regression check:
- Targeted reproduction script against the real CLI or service
- Focused integration test against a local DB or test sandbox (`cloud-dev-env`)
- Browser automation / DOM verification check or snapshot comparison
- Explicit structured-log or metric assertion on the live flow

**Prefer no new unit test over a bad test.** A bad test mostly tests mocks, mirrors private helper calls, breaks on variable renames, depends on timing or global order, or gets deleted immediately after proving a fix.

## 3. Behavior-First Testing Pyramid & Modern Tools

- **Test behavior, not implementation:** Assert observable outputs, state transitions, HTTP status codes, DB rows, and emitted events. Tests that break during a behavior-preserving refactor are testing the wrong thing.
- **What always demands tests:** Multi-branch business logic, money/billing/accounting math, auth/permissions/tenant isolation, concurrency/locking, anything that broke once before, and any non-obvious edge case.
- **Property-based testing:** Use `Hypothesis` (Python) or `fast-check` (JS/TS) on parsers, serializers, state machines, rate limiters, and billing invariants to uncover edge cases hand-written examples miss.
- **Mutation testing:** Periodically run `mutmut` (Python) or `Stryker` (JS/TS) on critical domain modules to verify your tests actually fail when logic is perturbed, rather than chasing vanity line-coverage numbers.

## 4. Anti-Gamed-Test Guardrails

Never merge changes that:
- Weaken or delete existing assertions just to turn CI green (unless the intended contract genuinely changed and the PR explains why).
- Add `.skip`, `@pytest.mark.skip`, or tautological assertions (`assert True`, `expect(result).toBeDefined()` without checking the value).
- Add inline compiler/linter bypasses (`@ts-ignore`, `# noqa`, `# type: ignore`, `eslint-disable`) to silence a defect instead of fixing it.
- Mock out the exact unit or boundary being verified.

## 5. Evidence to Report

Always report executed proof, not just "tests pass":
- Exact failing-before test or reproduction command and the failure it produced
- Exact passing-after test command and nearby validation run
- If a failing-before unit test was impractical, state why and name the executable regression check used instead
