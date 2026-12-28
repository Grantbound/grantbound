# Merge & Deploy Safety: Locking, Idempotency & Fencing

> Treat merges and production deploys with the same rigor as concurrent database writes: **serialize mutations with mechanical locks, guard every write with a Compare-And-Swap (CAS) or monotonic fencing token, make operations idempotent, and lint the pipeline itself.**

Prompting agents to "be careful when merging or deploying" fails as soon as two agents or CI jobs run concurrently. Put the lock in GitHub, CI/CD, and IaC state backends first, then enforce verification gates in `pr-delivery.md` and `factory-run.md`.

---

## 1. Git Merge Locking & Conflict Preservation

### A. Mechanical Merge Serialization (Repository Settings)
Before running parallel agents or `factory-full` auto-landing, enforce on the trunk branch (`main`):
- **Require branches to be up to date before merging (`strict: true`)** or enable **GitHub Merge Queue** (automatically tests the true combined commit of queued PRs in serial order before updating `main`).
- **Disallow force-pushes and branch deletion** on `main` and release branches.
- **Verify live protection via CLI:**
  ```bash
  gh api repos/{owner}/{repo}/branches/main/protection --jq '{strict: .required_status_checks.strict, allow_force_pushes: .allow_force_pushes.enabled}'
  ```

### B. Compare-And-Swap (CAS) Merge (Never Merge an Unverified Head)
Never merge a PR blindly by number when another commit or restack could have raced onto the branch. Pin the exact verified commit SHA:
```bash
# Fails closed if the PR head moved since verification passed
gh pr merge <PR_NUM> --squash --match-head-commit "<VERIFIED_SHA>"
```

### C. Conflict Preservation Gate (Zero Silent Reversions)
When rebasing or merging `origin/main` into a feature branch after another PR landed:
1. **Ban blind conflict resolution:** Never run `git checkout --ours`, `git checkout --theirs`, or overwrite a whole file from stale agent memory. Read both sides and preserve the intent of recently merged trunk commits.
2. **Audit the resolved diff before pushing:**
   ```bash
   # Compare pre-rebase patch vs post-rebase patch to spot dropped or mutated hunks
   git range-diff origin/main...<OLD_HEAD_SHA> origin/main...HEAD

   # Verify your branch diff against updated main contains ONLY your intended changes
   git diff origin/main...HEAD --stat
   ```
   If any file or hunk from a recent `main` commit disappears or reverts in `git diff origin/main...HEAD`, fix it before pushing.
3. **Verify the combined head:** Run the full trunk regression / holdout test suite on the post-conflict head (not just unit tests for the PR's own files).

---

## 2. Deploy Locking, Monotonic Fencing & Idempotency

### A. Trunk-Only Immutable Deploys (Zero Local / Feature-Branch Clobbering)
- **Production deploys run strictly from CI/CD on `main` (or signed release tags).** Never run `gcloud run deploy`, `wrangler deploy`, `kubectl apply`, or `tofu apply` to production from a feature branch or dirty local worktree.
- Build and tag an immutable artifact (container digest `image@sha256:...` or versioned bundle) once, then promote that exact digest across staging and production.

### B. Serialized CI Deploy Lock (`concurrency`)
Prevent two merged PRs from deploying concurrently and racing each other:
```yaml
# .github/workflows/deploy-prod.yml
on:
  push:
    branches: [main]

concurrency:
  group: deploy-production
  cancel-in-progress: false # Serialize deploys; NEVER cancel mid-deploy or mid-migration
```
*Why `cancel-in-progress: false`?* Canceling an in-flight deploy can leave half-applied infra or aborted migrations. With `cancel-in-progress: false`, GitHub Actions runs at most one active deploy plus one pending queued run at the newest `main` SHA, naturally coalescing intermediate commits.

### C. Monotonic SHA Fencing Token (Prevent Slow-Build Overwrites)
Even with CI workflows, a manually re-triggered older workflow run or out-of-order build can finish after a newer deploy and silently roll production backward. Guard every deploy step with a **monotonic ancestry check** against the currently live deployed commit SHA (`LIVE_SHA`, stored in service metadata/labels or the GitHub Deployments API):

```bash
#!/usr/bin/env bash
set -euo pipefail

# Read LIVE_SHA from your platform (e.g. Cloud Run label, k8s annotation, or GitHub Deployments API)
LIVE_SHA="${LIVE_SHA:-}"
TARGET_SHA="${GITHUB_SHA:?GITHUB_SHA required}"
ALLOW_ROLLBACK="${ALLOW_ROLLBACK:-false}"

if [[ -n "$LIVE_SHA" ]]; then
  if [[ "$LIVE_SHA" == "$TARGET_SHA" ]]; then
    echo "Idempotent no-op: $TARGET_SHA is already live."
    exit 0
  fi
  if ! git merge-base --is-ancestor "$LIVE_SHA" "$TARGET_SHA"; then
    if [[ "$ALLOW_ROLLBACK" != "true" ]]; then
      echo "BLOCKED: live commit $LIVE_SHA is not an ancestor of $TARGET_SHA (refusing out-of-order overwrite)." >&2
      exit 1
    fi
    echo "Explicit rollback authorized: $LIVE_SHA -> $TARGET_SHA"
  fi
fi
```

### D. IaC Remote State Locking & Additive Config Updates
- **Mandatory remote state lock (Terraform / OpenTofu):** Configure a locking backend (S3 with `use_lockfile = true`, GCS bucket generation lock, Azure Blob lease, or managed backend). **Ban `-lock=false` and local `terraform.tfstate` in CI.**
- **Additive / declarative config only:** Keep env vars, secrets, IAM, and routing declared in versioned config (or update with additive CLI flags like `--update-env-vars`). Never run replace-all flags (`--set-env-vars`, `--clear-env-vars`, full-object `PUT` overwrites) that erase keys added by a previous PR.

### E. Expand-Contract Schema & Post-Deploy Smoke + Fast Rollback
- **N-1 compatibility:** Every DB migration deployed alongside app code must be backwards-compatible with the previous revision (expand -> migrate -> switch -> contract; `CREATE INDEX CONCURRENTLY`) so rolling updates and instant rollbacks never crash.
- **Post-deploy verification:** Immediately check `/ready`, 5xx error rate, and p95 latency after shifting traffic (using your repo's read-only telemetry script from `docs/system-context.md` when configured).
- **Fast deterministic rollback:** Roll back by shifting traffic to the previous immutable revision/digest (or re-running deploy with `ALLOW_ROLLBACK=true` targeting the known-good SHA), never by editing files live on a server.

---

## 3. Shift-Left Pipeline Linter Checklist

Encode these rules mechanically in your repo validator or CI linter (`skills/implement/references/custom-linters.md` + `compound`) so bad pipeline changes fail in PR CI:
1. Every deploy workflow (`.github/workflows/*deploy*.yml`) must declare `concurrency:` with `cancel-in-progress: false` and trigger only on `main`, release tags, or gated `workflow_dispatch`.
2. Zero occurrences of `-lock=false` (Terraform/OpenTofu), `--set-env-vars` (when replacing shared service vars), or `git push --force` (without `--force-with-lease`) in repo scripts and workflows.
3. Every deploy step records the deployed `GITHUB_SHA` in platform metadata/labels and checks `git merge-base --is-ancestor` before mutating production.

---

## 4. Progressive Delivery, Supply-Chain Integrity & Post-Deploy Watch

1. **Staged rollout & automatic rollback:** For customer-facing services, shift traffic incrementally (`5%` canary -> `25%` -> `100%`) and roll back automatically to the previous immutable digest if 5xx exceeds `2x` baseline, `p95`/`p99` breaches SLO, or a new unhandled exception fingerprint spikes (see `../../operate/references/slos-and-progressive-delivery.md`).
2. **Supply-chain provenance (CI-only releases):** Publish packages/containers strictly from CI using OIDC Trusted Publishing, attach a CycloneDX/SPDX SBOM, and sign artifacts with SLSA build provenance / Sigstore (`playbooks/release.md`).
3. **Post-deploy telemetry watch:** Immediately after promoting a release, run `../../operate/SKILL.md` (`MONITOR` mode) against active error and latency providers (Sentry, CloudWatch, GCP Cloud Logging, Datadog) tagged by `release=$GITHUB_SHA`. If an anomaly persists, route directly to `playbooks/incident-response.md`.
