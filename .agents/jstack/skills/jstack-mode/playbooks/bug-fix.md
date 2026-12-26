# Playbook: Bug Fix

**Reproduce on the real surface first. Prove the root cause with evidence. Never paper over symptoms with defensive guards, retries, or weakened tests.**

1. **Reproduce first:** Drive the real failing surface (`verify` harness, `cloud-dev-env` `env-ctl`, or minimal repro script) until you observe the exact defect reliably. Never start editing from a theory alone.
2. **Root-cause scientifically:** Check `docs/system-context.md` (worker/replica counts, runtime topology, invariants) and `docs/code-map.md` (entry files, dependency edges) when present, then binary-search hypotheses using runtime instrumentation, logs, and `investigate` (`HOW` + `WHY`). Record a one-line root cause before coding: **`Root cause: <X> because <Y>`**, where `<Y>` is an observed mechanism, not a restated symptom.
   - If two fixes sharing one premise fail the same gate, stop and apply **`attack-the-premise`**.
   - Never hide an illegitimate state behind `?.`, swallowing `try/catch`, sleeps/retries, `.skip`, or relaxed assertions (`fix-root-causes`).
3. **Design & Fix:** Run `architect` (`MICRO`) if the fix crosses a function or module boundary. Apply `../../implement/SKILL.md` (`TDD` mode) alongside `verify`: when a cheap behavior-focused test exists, write the failing test first, confirm it fails for the exact intended reason, then implement the smallest root-cause fix across all affected instances of the pattern.
4. **Prove before & after on the same surface:** Rerun the exact Step 1 reproduction + blast-radius check (`investigate` `BLAST-RADIUS` if non-local) + `unslop` (`CODE` + `NO-COMMENTS`).
5. **Stage reviewer-proof commits:** Place the failing repro/test commit (or clearly verifiable bracket) ahead of the fix commit (`sequence-verifiable-units`). Propose the cheap always-on observability signal or lint (`compound` `CORRECT`) that would catch this class immediately next time.
6. **Run `playbooks/opening-a-pr.md`.**

**Reply:** `Root cause: <X> because <Y>`, exact before/after reproduction evidence, test/verification output, and any follow-up guardrail recommended.
