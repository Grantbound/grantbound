# Security, Identity, Egress Controls & TTL Lifecycle for CDEs

**Hard Rule:** Prompt instructions (*"please don't touch production or print secrets"*) are **not** a security boundary. Enforce every invariant in Terraform/OpenTofu, IAM, and network policy.

---

## 1. Zero Secrets in Terraform State, Images, or Agent Shells

- **Never put secrets in `*.tfvars`, `cloud-init.yaml` plaintext, or Docker `ARG`/`ENV`.** Terraform state (`.tfstate`) stores variable values and cloud-init user-data in plaintext.
- **OIDC Workload Identity only:** Attach a dedicated, short-lived task identity (AWS IAM Role, GCP Service Account via WIF, Azure Managed Identity, K8s ServiceAccount projected JWT) scoped strictly to:
  - Pulling container images / private packages (read-only)
  - Fetching non-prod dev/test config from secret manager (read-only)
  - Pushing exclusively to feature branches matching `cde/<task_id>/*` via a scoped GitHub App token or git proxy (never `main`, never force-push to shared branches)
- **Proxy-side secret injection & output redaction:**
  - Keep LLM API keys and git installation tokens inside the **egress proxy / AI Gateway** outside the agent's shell whenever possible, issuing the workspace only a short-lived, task-scoped session token with a hard dollar/token ceiling.
  - Redact known secret regex patterns (`AKIA...`, `ghp_...`, `sk-ant-...`, `sk-proj-...`, private keys) from tool outputs and harvested logs before saving to `.audit/`.

---

## 2. Network Isolation & Default-Deny Egress

1. **Zero production reachability:** Ephemeral CDE VPCs/VNets/Namespaces must have **no VPC peering, Transit Gateway route, VPN route, or shared DB security group** connecting to staging or production networks.
2. **Block cloud metadata abuse:**
   - AWS: enforce IMDSv2 (`http_tokens = "required"`, `http_put_response_hop_limit = 1`) so containers inside a VM cannot query `169.254.169.254`.
   - K8s: block `169.254.169.254/32` and `metadata.google.internal` in `NetworkPolicy` egress rules.
3. **Default-deny egress with explicit domain allowlist:**
   - Route outbound HTTP/HTTPS through an allowlisting proxy (`HTTP_PROXY`/`HTTPS_PROXY` + firewall rule blocking direct port 80/443 egress from the workspace subnet).
   - Permit only: your AI Gateway/LLM proxy, scoped git remote, pinned package registries, and required docs/test hosts. Log every blocked domain to `/var/artifacts/egress-denied.log` so `env-ctl doctor` surfaces missing allowlist entries cleanly.
4. **Private ingress only:**
   - **Never** open `0.0.0.0/0` on SSH (22), RDP (3389), DB ports (5432, 3306, 6379), or dev web ports.
   - Connect via Tailscale ACL-tagged nodes (`tag:cde`), AWS SSM Session Manager, GCP IAP Tunnel, or private WireGuard bastion.

---

## 3. Hard Resource Caps & TTL Auto-Destroy

Unattended software factories spin up many ephemeral environments; leaked sandboxes become silent cloud-bill and security risks.

- **Mandatory resource tags/labels:** `cde_managed=true`, `cde_task_id=<id>`, `cde_owner=<user-or-pipeline>`, `cde_expires_epoch=<unix-ts>`.
- **Compute & cost guardrails:** Cap CPU/RAM/disk via `size_profile` + per-task AI Gateway spend cap + wall-clock timeout on every dispatched agent run.
- **Automated TTL reaper:** Deploy a lightweight scheduled job (hourly EventBridge/Lambda, Cloud Scheduler/Cloud Run Job, or K8s CronJob) that scans `cde_managed=true` resources where `now > cde_expires_epoch` and destroys them automatically (sending a notice to your ops log).
- **Idempotent destroy:** Always run `tofu destroy -auto-approve` in a `trap` / `finally` block at the end of a factory run so successful AND failed runs clean up deterministically.

---

## 4. Audit Checklist (Run Before Applying)

- [ ] `tofu validate` passes with zero hardcoded secrets in `*.tf` / `*.tfvars`
- [ ] Remote encrypted state backend with state locking configured (S3+lockfile / GCS / Terraform Cloud)
- [ ] Zero `0.0.0.0/0` ingress rules on SSH, DBs, or app ports
- [ ] IMDSv2 hop limit = 1 (AWS) / metadata blocked in `NetworkPolicy` (K8s)
- [ ] Zero network routes or IAM bindings touching production accounts, VPCs, or databases
- [ ] Egress allowlist proxy active and logging denied requests
- [ ] TTL expiration tags + automated reaper configured
- [ ] Non-root workspace user + `--cap-drop=ALL` (container mode)
