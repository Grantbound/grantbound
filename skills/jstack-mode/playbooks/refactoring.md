# Playbook: Refactoring

**Preserve observable behavior strictly while measurably reducing reader load and structural complexity.**

1. **Pin current behavior first:** Before touching structure, establish a characterization test or behavioral equivalence harness covering real observable outputs (lint and typecheck alone are never sufficient).
2. **Name the target domain shape & pause for approval:** Run `../../architect/SKILL.md` (`MICRO` or `SYSTEM`) to define the cleaner domain model, single state owner, and module boundaries (`model-the-domain`, `boundary-discipline`). Present the refactoring design/spec (before/after shape, deletions, equivalence proof) and **pause for explicit user approval before editing production code**.
3. **Execute with `implement` (`REFACTOR` mode):** Follow `../../implement/SKILL.md` (`REFACTOR`): delete dead code, unused flags, redundant validators, and one-caller wrappers first (`subtract-before-you-add`), use Strangler Fig or Dual-Write for legacy/live-data migrations, and migrate every internal caller plus delete the legacy API in one wave (`migrate-callers-then-delete-legacy-apis`).
4. **Prove behavioral equivalence & lower reader load:** Run the Step 1 harness and live surface verification (`prove-it-works`). Confirm indirection layers and hidden mutable state genuinely dropped (`minimize-reader-load`) — if the refactor made code harder to trace, revert it.
5. **Clean & ship:** Run `unslop` (`CODE` + `NO-COMMENTS`), sequence into small commits (subtraction before reshape), and run `playbooks/opening-a-pr.md`.

**Reply:** Structural change made, what was deleted, reader-load improvement, and behavioral equivalence proof.
