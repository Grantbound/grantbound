# Playbook: Release Management, Packaging & Supply Chain

**Cut versioned, reproducible, signed releases from green trunk with verified contracts, SBOM/SLSA provenance, CVE triage, progressive rollout, and post-deploy telemetry checks.**

Follow [`../references/merge-and-deploy-safety.md`](../references/merge-and-deploy-safety.md) and `../../operate/references/slos-and-progressive-delivery.md` throughout.

1. **Verify Clean Trunk & Contract/Security Readiness:**
   - Confirm `origin/main` is green in CI with zero pending schema contractions or broken API contracts (`oasdiff` / `buf breaking` per `../../architect/references/api-contracts.md`).
   - Run dependency & vulnerability triage (`npm audit` / `pip-audit` / `govulncheck` / `trivy` / `osv-scanner` per `../../security-auditor/SKILL.md`): block release on unmitigated Critical/High exploitable CVEs (CISA KEV or reachable EPSS highs), or record explicit time-boxed waivers with human sign-off.
   - Verify all synchronized version manifests (e.g. `package.json`, `pyproject.toml`, `plugin.json` files) match cleanly.
2. **Determine SemVer Bump & Draft Release Notes:**
   - Inspect commits since the last tag (`git log <last-tag>..HEAD --oneline`):
     - **MAJOR (`X.0.0`):** Breaking API/CLI/schema contract change (must include migration guide and deprecation window proof).
     - **MINOR (`0.X.0`):** Backward-compatible features (`feat:`).
     - **PATCH (`0.0.X`):** Backward-compatible bug/security fixes (`fix:`, `perf:`).
   - Generate concise, user-facing release notes grouped by `Breaking Changes`, `Features`, `Fixes`, and `Security / Dependencies` (filter through `unslop` `PROSE` mode — lead with what changes for users, never raw commit hash dumps).
3. **Build Immutable Artifacts, SBOM & Supply-Chain Attestations (CI-Only):**
   - Build packages, binaries, or container images strictly in CI from the pinned trunk SHA (never from dirty local laptops) using pinned GitHub Actions commit SHAs and OIDC Trusted Publishing (zero long-lived publish tokens).
   - Generate a machine-readable **SBOM** (CycloneDX or SPDX via `syft` / native toolchain) attached to the release.
   - Attach **SLSA provenance / Sigstore Cosign signatures** (`actions/attest-build-provenance` or `cosign sign`) to container digests and downloadable archives so consumers can verify origin.
4. **Human Release Gate (Irreversible Action):**
   - Present the proposed SemVer tag, changelog, CVE/contract/SBOM receipts, and rollout plan (canary vs. full) and **pause for explicit human approval** before tagging, publishing packages, or promoting to production.
5. **Tag, Publish, Progressive Rollout & Post-Deploy Watch:**
   - Create an annotated/signed git tag (`git tag -s vX.Y.Z` or CI release workflow), publish artifacts, and execute serialized trunk deploy with monotonic SHA fencing (`pr-delivery.md` Phase 3).
   - For hosted services, progress through canary -> ramp -> 100% (`operate` `references/slos-and-progressive-delivery.md`) and run `../../operate/SKILL.md` (`MONITOR` mode) against Sentry/CloudWatch/GCP/Datadog to confirm zero new error fingerprints or p95/p99 regressions. On breach, roll back immediately and open an Incident Report (`playbooks/incident-response.md`).

**Reply:** Version tag (`vX.Y.Z`), release notes, CVE/contract/SBOM/provenance receipts, rollout status, and post-deploy telemetry verification.
