# Verification, Delegation & Meta Principles (8)

## Verification (5)

1. **Prove It Works.** Before declaring done, verify against the real artifact (run the feature, inspect the real output/UI/DB state, audit the diff) — never accept compilation, lint, file mtimes, cached logs, or self-reports as proof. When a check fails unexpectedly, suspect the observation method before the system. Prefer a deterministic rerunnable verification script over a one-time manual look.
2. **Fix Root Causes.** Reproduce first and instrument actual state when stuck. Trace every symptom back to the first place the system went wrong and fix it there. A null guard, retry, sleep, swallowed error, or clamp is a fix *only* when the triggering state is legitimate; otherwise it hides the bug. Fix the pattern across all instances, and propose the cheap always-on observability signal that would have revealed it immediately.
3. **Sequence Work into Verifiable Units.** Break multi-step work, sweeps, and stacked PRs into small brackets (known-good → one change → run check → proceed). Order commits so the sequence proves itself to a reviewer: failing test before fix, subtraction before reshape, baseline before treatment, every commit independently landable.
4. **Test Behavior, Not Implementation.** Assert what the code's users or external callers can observe. Apply the **two-mutation test**: (1) breaking behavior (wrong value, skipped/doubled effect) MUST fail the test (guard against loose assertions, tautologies, or asserting on test-constructed data); (2) refactoring internals with identical observables MUST keep the test green. External service calls are behavior; internal helper calls are not.
5. **Explain the Number.** Before trusting, reporting, or acting on any measured number (speedup, regression, throughput, latency, or eval score), pre-register the decision threshold and noise floor, identify the real limiter via profiling (never guessing), rule out confounders (errors, skipped/cached work, untuned baseline, noise), and report run count + spread + limiter together. Route formal benchmarks to `verify` (`BENCHMARK` mode).

## Delegation (2)

6. **Guard the Context Window.** Route bulk exploration, log parsing, and fan-out work to isolated subagents; keep concise summaries and pointers in the main thread. Size vertical slices cleanly (~1–2K tokens per active spec) and set explicit file/turn budgets.
7. **Never Block on the Human.** Treat the human as an asynchronous supervisor. Proceed on reversible work (code, tests, notes, local prototypes), present the result, and let the human course-correct. Reserve confirmation for **Human Interrupt Gates** (Spec approval, Architecture/Test Plan for Type 1 doors, Final Merge/Release) and irreversible writes (force-push to shared branches, deploys, data deletion, external customer messages). Product direction comes from the human; execution should not stall on trivia.

## Meta (1)

8. **Encode Lessons in Structure.** The second time you write or repeat an instruction, encode it as architecture, a type, a lint whose error names the fix, a runtime check, or a test instead of more text. **Corollary:** once the structural check exists and passes verification, delete the prose instruction completely — the prose was only the symptom.
