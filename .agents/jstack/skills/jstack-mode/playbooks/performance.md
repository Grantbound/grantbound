# Playbook: Performance, Hillclimb & Forensics

**Measure before optimizing, profile to prove the real limiter, and vet every number with `verify` (`BENCHMARK` mode). Covers one-off perf fixes, iterative hillclimbing, live runtime forensics, and offline trace forensics.**

If `docs/system-context.md` exists, read its latency budgets and worker/replica counts first, and run any registered read-only live telemetry script (Section 4) to pull current p50/p95/p99, RPS, and table sizes before profiling or tuning.

Pick the matching track (or chain Forensics → Perf Fix / Hillclimb):

---

### Track A: Runtime or Offline Trace Forensics (Read-Only Diagnosis)
Use for live symptoms (CPU spin, memory leak, idle drift, UI hitch) or captured artifacts (`.cpuprofile`, `.heapsnapshot`, `.json.gz` trace, spindump, `perf.data`):
1. **Capture or ingest:** Capture a clean live profile/snapshot/trace (or load the captured artifact). Route bulk parsing to a subagent (load large JSON traces into queryable `sqlite3` rather than pasting raw dumps into context).
2. **Walk the mechanism:** Trace hot stacks, GC retainer chains, blocked threads, or frame drops back to exact `file:line` symbols. Diff paired before/after captures when available.
3. **Prove live (runtime forensics):** Confirm the mechanism via a live probe/instrumentation before proposing a fix. Hand off to Track B or `playbooks/bug-fix.md`.

---

### Track B: One-Off Performance Issue
1. **Baseline & vet:** Measure a realistic workload and vet it with `../../verify/SKILL.md` (`BENCHMARK` mode — pre-register threshold, rule out untuned baseline/errors/DCE).
2. **Trace & try the 7 ordered performance mantras (cheapest first):**
   1. Don't do it (eliminate unnecessary work)
   2. Don't repeat it (memoize/cache/dedupe)
   3. Do less (narrow payload, index, trim allocations)
   4. Do later (lazy/defer off critical path)
   5. Do unseen (precompute/async/background)
   6. Do concurrently (parallelize independent work)
   7. Do cheaper (better algorithm, data layout, or lower-level primitive)
3. **Implement & re-measure:** Run `architect` (`MICRO`) if structural, apply `../../implement/references/concurrency-and-performance.md` (and `python-async-fastapi.md` for Python async services) to implement the smallest clean fix, capture post-fix trace & ≥5 alternating A/B runs, and vet again with `verify` (`BENCHMARK`).
4. **Ship:** Run `unslop` + `playbooks/opening-a-pr.md` with baseline vs. treatment table (median, spread, run count, limiter).

---

### Track C: Hillclimb (Sustained Iterative Metric Optimization)
Use when optimizing one metric systematically toward a target with a minimum iteration floor:
1. **Freeze the harness:** Ground a realistic workload, vet with `verify` (`BENCHMARK`), and freeze the benchmark harness + regression suite before iterating.
2. **Maintain gitignored `decisions.tsv`:** Log every iteration via `communicate` (`TRAIL` mode: `scripts/log.sh`).
3. **Loop one architecture-grounded hypothesis per iteration:** Follow the 7 mantras in order → implement minimal change → run regression gate + benchmark → **commit only wins past the noise floor with green regressions; revert everything else**. Push past the first local plateau before stopping.
4. **Ship:** Run `unslop`, verify final cumulative gain end-to-end against frozen baseline, and run `playbooks/opening-a-pr.md`.

**Reply:** Measured baseline vs. result (run count, median, spread, confirmed limiter), hypotheses kept vs. reverted, and PR/trail link.
