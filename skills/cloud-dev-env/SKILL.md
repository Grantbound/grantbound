---
name: cloud-dev-env
description: >-
  Generate cloud-platform-agnostic Terraform/OpenTofu Infrastructure-as-Code
  for ephemeral cloud development environments (CDEs) that run a full
  application stack (services, databases, queues, Digital Twin stubs, browser
  verification) alongside pre-installed, coding-agent-agnostic harnesses
  (Claude Code, Codex, OpenCode, Gemini CLI, Cursor CLI) dispatched over
  SSH/CLI. Supports both VM/microVM + one-time VPC isolation and container/pod
  isolation across AWS, GCP, Azure, Kubernetes, Docker, and Coder templates,
  with OIDC workload identity, default-deny egress controls, zero secrets in
  Terraform state, an env supervisor CLI, and TTL auto-teardown.
---

# Cloud Development Environments for Coding Agents (`cloud-dev-env`)

> **"The development environment is the product."** An autonomous coding agent that can write code but cannot boot the real stack, run migrations, query services, drive the UI, and verify behavior end-to-end cannot close the loop.

This skill guides you to design, scaffold, harden, and operate **ephemeral, cloud-agnostic Cloud Development Environments (CDEs)** defined in **Terraform / OpenTofu** where the full application stack and any coding agent CLI run together cleanly — similar to Cursor Cloud Agents or Coder Workspaces, without cloud or IDE vendor lock-in.

---

## Operating Modes

1. **`DESIGN`** — Choose compute isolation (VM/microVM + one-time VPC vs. container/pod), cloud provider adapter, Digital Twin stubs, egress policy, and agent dispatch model.
2. **`SCAFFOLD`** — Generate a cloud-agnostic Terraform/OpenTofu CDE workspace module + bootstrap scripts + `env` supervisor CLI + SSH/CLI agent dispatch script using [`scripts/scaffold_cde.py`](scripts/scaffold_cde.py).
3. **`HARDEN & AUDIT`** — Verify zero secrets in Terraform state, OIDC short-lived identity, default-deny egress allowlists, zero production network reachability, and TTL auto-destroy (pair with `security-auditor`).
4. **`DISPATCH & LIFECYCLE`** — Provision an ephemeral environment per task/PR, dispatch any coding agent over SSH/CLI, collect verification evidence (logs, screenshots, Playwright/CDP artifacts, or isolated `verify` `LOAD-TEST` runs against Digital Twins), and tear down cleanly.

---

## Core Architecture: The 5 Swappable Layers

Keep every CDE modular so changing clouds, compute backends, or coding agents requires swapping **one adapter**, never rewriting your workflow:

```text
┌───────────────────────────────────────────────────────────────────────┐
│ 1. Provisioning Contract (Terraform / OpenTofu)                       │
│    Standard inputs (task_id, repo_url, git_ref, stack_profile, ttl)   │
│    Standard outputs (ssh_cmd, app_endpoints, agent_dispatch_cmd, ttl) │
├───────────────────────────────────────────────────────────────────────┤
│ 2. Isolation & Networking (One-Time VPC / Namespace + Egress Proxy)   │
│    Zero prod network/DB access · Default-deny egress allowlist · TTL  │
├───────────────────────────────────────────────────────────────────────┤
│ 3. Compute Runtime (VM / microVM + DinD  OR  Container / K8s Pod)     │
│    Reproducible base image · Fast cold start · Pre-warmed deps cache  │
├───────────────────────────────────────────────────────────────────────┤
│ 4. Application Stack + Digital Twins + `env` Supervisor CLI           │
│    `env up | doctor | test | reset | logs | down` + Playwright/CDP    │
├───────────────────────────────────────────────────────────────────────┤
│ 5. Coding Agent Harness (ADE-Agnostic SSH/CLI Dispatch)               │
│    Claude Code / Codex / OpenCode / Gemini CLI / Cursor CLI + jstack  │
└───────────────────────────────────────────────────────────────────────┘
```

---

## Step 1: Choose Compute Model & Provider Adapter

Read [`references/terraform-module-contract.md`](references/terraform-module-contract.md) for full provider templates.

### Compute Isolation Choice

| Model | Best For | Isolation Boundary | Trade-offs |
|---|---|---|---|
| **VM / microVM + One-Time VPC** *(Docker-in-VM / Firecracker / GCE / EC2)* | Full multi-service stacks (`docker compose`, DBs, queues, Playwright/browser, systemd, Digital Twins), untrusted build scripts, Cursor-Cloud-Agent parity | Hardware virtualization + dedicated ephemeral VPC/subnet + security group | Strongest isolation; runs full Docker Compose cleanly; slightly slower cold start (20–60s unless using pre-baked Packer/golden images) |
| **Container / K8s Pod** *(EKS/GKE/AKS + gVisor/Kata, ECS, Docker)* | Single-service/monorepo apps, lightweight APIs, high-parallelism swarms (10–50 workers) | Ephemeral K8s Namespace + `NetworkPolicy` + gVisor/Kata runtime class (or rootless Docker `--cap-drop=ALL`) | Fastest cold start (<10s) and cheapest; needs sidecar services or rootless buildkit instead of privileged DinD |

### Cloud-Agnostic Module Contract (Mandatory)

Every provider module (`providers/aws`, `providers/gcp`, `providers/azure`, `providers/k8s`, `providers/docker`, or optional Coder template) MUST implement the **exact same interface**:

- **Required Inputs:**
  - `task_id` (string, DNS-safe unique slug per task/PR — drives naming, VPC CIDR/namespace, and TTL tags)
  - `repo_url` (string) and `git_ref` (string, branch/commit SHA)
  - `compute_mode` (`"vm"` | `"container"`)
  - `size_profile` (`"small"` | `"medium"` | `"large"` — maps to provider vCPU/RAM/disk)
  - `agent_runtimes` (list of strings: `["claude", "codex", "opencode", "gemini", "cursor"]`)
  - `egress_allowlist` (list of allowed domains/CIDRs for outbound proxy)
  - `ttl_hours` (number, default `4`, hard max enforced by reaper)
  - `ssh_access_mode` (`"tailscale"` | `"ssm"` | `"iap"` | `"bastion"` | `"direct-restricted"` — **never `0.0.0.0/0` on port 22**)
- **Required Outputs:**
  - `environment_id` — unique resource/workspace ID
  - `ssh_cmd` — exact non-interactive SSH/tunnel command to reach the workspace
  - `app_endpoints` — map of service URLs (tunneled/private — never public unauthenticated internet by default)
  - `agent_dispatch_cmd` — single command template to execute an agent run on the workspace
  - `teardown_cmd` — exact idempotent `tofu destroy` / `terraform destroy` command
  - `ttl_expires_at` — ISO-8601 expiration timestamp

---

## Step 2: Scaffold the CDE Repository Structure

Run the bundled scaffolder to generate a working starting skeleton:

```bash
python3 scripts/scaffold_cde.py <project-slug> [output-dir] \
  --provider aws,gcp,docker \
  --compute both \
  --agents claude,codex,opencode,gemini \
  --ttl 4
```

Generated layout:
```text
infra/cde/
├── main.tf                        # Provider-agnostic root dispatcher (routes by var.provider)
├── variables.tf                   # Canonical CDE input contract
├── outputs.tf                     # Canonical CDE output contract
├── providers/
│   ├── aws/                       # Ephemeral VPC + EC2 (VM) or ECS/Fargate (container) + SSM + OIDC
│   ├── gcp/                       # Ephemeral VPC + GCE (VM) or Cloud Run/GKE (container) + IAP + WIF
│   ├── k8s/                       # Ephemeral Namespace + NetworkPolicy + Pod + sidecars
│   └── docker/                    # Local/remote rootless Docker sandbox for fast offline parity
├── bootstrap/
│   ├── cloud-init.yaml            # Declarative VM setup (non-root user, Docker, runtime, Playwright)
│   ├── install-agents.sh          # Installs chosen ADE-agnostic agent CLIs + mounts jstack skills
│   ├── env-cli.sh                 # Single-command `env` supervisor (`up|doctor|test|reset|logs|down`)
│   └── dispatch-agent.sh          # SSH/CLI headless runner + artifact/evidence harvester
└── twins/
    └── README.md                  # Digital Twin stubs for 3rd-party SaaS APIs (zero rate limits/prod risk)
```

---

## Step 3: Make the Environment Agent-Legible (`env` CLI + Twins)

Read [`references/agent-harness-bootstrap.md`](references/agent-harness-bootstrap.md) for complete scripts and agent-dispatch recipes.

1. **Single-Command `env` Supervisor CLI (The `anydev` Lesson):**
   Never force agents to memorize 12 bespoke build/migration/watch commands. Expose one self-documenting CLI (`env --help`) inside every CDE:
   - `env up` — Boots DB, cache, queues, Digital Twins, runs migrations + deterministic seed data, starts app services under a process supervisor (auto-restarts crashed dev servers), and blocks until **truly usable** (not just port open).
   - `env doctor` — Fast read-only health check: services running, migrations current, seed data intact, egress proxy healthy, auth valid, disk/RAM ok. Runs before any agent edits or verification.
   - `env test [scope]` — Runs fast `<5s` lint/typecheck/unit checks or full integration/E2E suite.
   - `env reset` — Idempotently resets DB/cache/twin state to clean baseline between scenario runs.
   - `env logs [service]` — Bounded structured logs (tail/filter without dumping megabytes into context).
   - `env down` — Stops supervised services cleanly while **preserving verification artifacts** under `/var/artifacts/`.
2. **Digital Twin Universe Stubs (`twins/`):**
   When the app calls external SaaS APIs (Stripe, Slack, Okta, GitHub, email, webhooks), run lightweight local behavioral clones inside the CDE network pointing `*_BASE_URL` env vars at the twins so agents can run hundreds of failure-mode and holdout scenarios with zero API costs, rate limits, or external side effects.
3. **Live Browser & Evidence Surface:**
   Pre-install headless Chromium + Playwright (and optional virtual display/CDP) inside the CDE image so coding agents and independent verifiers can drive the real UI, capture screenshots/videos/HAR traces, and prove behavior before opening a PR.

---

## Step 4: Enforce Security at the Infrastructure Layer (Non-Negotiable)

Read [`references/security-and-egress.md`](references/security-and-egress.md) before applying any Terraform plan. Never rely on prompt rules to protect secrets or production:

1. **Zero Secrets in Terraform State or Image Layers:**
   - Never pass API keys, LLM tokens, or DB passwords as plain `terraform.tfvars` strings or Docker `ARG`/`ENV`.
   - Deliver ephemeral session tokens at runtime via **OIDC Workload Identity Federation** (AWS IAM Role / GCP WIF / Azure Managed Identity) or runtime secret brokers (Vault/OpenBao, AWS SSM Parameter Store, GCP Secret Manager) mounted only to the proxy/runner — never readable as long-lived credentials inside the agent shell.
2. **Default-Deny Outbound Egress Proxy:**
   - Place the CDE inside a private ephemeral VPC/subnet (or K8s `NetworkPolicy`) with **zero route to production VPCs/DBs**.
   - Route all outbound HTTP(S) through an allowlisting egress proxy permitting only: package registries (`registry.npmjs.org`, `pypi.org`, etc.), scoped git forge proxy (branch-scoped push only; no force-push to `main`), and your centralized LLM proxy/AI Gateway.
   - Redact secret values at the proxy/tool-output boundary so leaked env strings cannot echo back into agent logs.
3. **Private Ingress Only:**
   - Never open `0.0.0.0/0` on SSH (22), DB ports, or dev UI ports. Access exclusively via Tailscale, AWS SSM Session Manager, GCP IAP tunnel, or private bastion/WireGuard.
4. **Hard TTL Auto-Destroy:**
   - Tag every resource with `cde_task_id`, `cde_owner`, and `cde_expires_at`, and pair with a cloud-native scheduled reaper (EventBridge/Cloud Scheduler/CronJob) that destroys expired workspaces automatically so abandoned sandboxes never leak spend.
5. **Delegated Agent Identity, Write-Only OTel Tracing & Kill Switches:**
   - Issue each agent run its own **scoped, delegated agent identity** (short-lived branch-scoped forge token / per-run workload identity) — never share personal developer credentials or broad On-Behalf-Of (OBO) tokens.
   - Stream all tool invocations, shell commands, and egress requests to a **write-only OpenTelemetry collector** outside the sandbox (so a compromised agent cannot tamper with its own audit log).
   - Wire automated **kill switches** with cost/turn/egress ceilings tuned to distinguish legitimate bounded test retries from runaway loops or data-exfiltration anomalies.

---

## Step 5: Dispatch Coding Agents via SSH/CLI & Harvest Proof

From your orchestrator, CI runner, or local terminal:

```bash
# 1. Provision isolated ephemeral CDE (OpenTofu or Terraform)
tofu -chdir=infra/cde apply -auto-approve \
  -var="provider=gcp" -var="compute_mode=vm" \
  -var="task_id=pr-412-billing" -var="git_ref=feat/billing-slice-1" -var="ttl_hours=4"

# 2. Verify environment health (`env doctor`)
$(tofu -chdir=infra/cde output -raw ssh_cmd) -- "env up && env doctor"

# 3. Dispatch ANY coding agent non-interactively via SSH/CLI
./infra/cde/bootstrap/dispatch-agent.sh \
  --ssh-cmd "$(tofu -chdir=infra/cde output -raw ssh_cmd)" \
  --agent claude \
  --prompt-file docs/specs/billing-slice-1.md \
  --artifacts-out ./.audit/pr-412-billing/

# 4. Run independent Holdout Scenarios verifier (fresh agent, separate prompt)
./infra/cde/bootstrap/dispatch-agent.sh \
  --ssh-cmd "$(tofu -chdir=infra/cde output -raw ssh_cmd)" \
  --agent codex \
  --readonly \
  --prompt-file scenarios/billing-slice-1.md \
  --artifacts-out ./.audit/pr-412-billing/holdout/

# 5. Tear down cleanly (idempotent)
tofu -chdir=infra/cde destroy -auto-approve -var="task_id=pr-412-billing"
```

---

## Output Checklist (Before Shipping a CDE Module)

- [ ] Root `variables.tf` and `outputs.tf` conform to the cloud-agnostic module contract
- [ ] `tofu validate` / `terraform validate` and `tofu plan` pass cleanly (no hardcoded secrets, no `0.0.0.0/0` ingress)
- [ ] Both VM (`docker compose` + one-time VPC) and container/pod isolation paths documented or implemented as needed
- [ ] `env up && env doctor && env reset && env down` proven end-to-end on a fresh instance (artifacts survive `env down`)
- [ ] At least one headless coding agent CLI (`claude`, `codex`, `opencode`, `gemini`, or `cursor-agent`) executes a smoke task over SSH/CLI and writes proof artifacts
- [ ] TTL auto-teardown tags and reaper mechanism are wired so idle environments cannot run indefinitely

---

## Bundled References & Scripts

| Path | Purpose |
|------|---------|
| [`references/terraform-module-contract.md`](references/terraform-module-contract.md) | Canonical Terraform/OpenTofu interface + AWS, GCP, Azure, K8s, Docker & Coder adapter blueprints |
| [`references/agent-harness-bootstrap.md`](references/agent-harness-bootstrap.md) | Cloud-init/container setup, `env` supervisor CLI, Digital Twins, Playwright/CDP, and SSH/CLI agent dispatch |
| [`references/security-and-egress.md`](references/security-and-egress.md) | OIDC identity, zero-secret state, default-deny egress proxy, secret redaction, and TTL reaper |
| [`scripts/scaffold_cde.py`](scripts/scaffold_cde.py) | Executable Python scaffolder generating a cloud-agnostic Terraform/OpenTofu CDE workspace |
