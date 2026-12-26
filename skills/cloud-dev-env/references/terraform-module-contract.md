# Cloud-Agnostic Terraform / OpenTofu Module Contract

Every cloud dev environment (CDE) provider adapter MUST expose the exact same root interface so switching clouds, compute modes, or local Docker parity never changes your agent dispatch or CI workflows.

---

## 1. Canonical Root Interface

### `variables.tf` (Required Inputs)

```hcl
variable "provider_name" {
  type        = string
  description = "Target backend: aws | gcp | azure | k8s | docker"
  validation {
    condition     = contains(["aws", "gcp", "azure", "k8s", "docker"], var.provider_name)
    error_message = "provider_name must be one of: aws, gcp, azure, k8s, docker."
  }
}

variable "compute_mode" {
  type        = string
  default     = "vm"
  description = "Isolation backend: vm (Docker-in-VM / microVM + ephemeral VPC) or container (K8s Pod / ECS / Docker)"
  validation {
    condition     = contains(["vm", "container"], var.compute_mode)
    error_message = "compute_mode must be vm or container."
  }
}

variable "task_id" {
  type        = string
  description = "Unique DNS-safe identifier for this ephemeral dev environment (e.g. pr-412-billing)"
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,40}[a-z0-9]$", var.task_id))
    error_message = "task_id must be 3-42 lowercase alphanumeric characters or hyphens."
  }
}

variable "repo_url" {
  type        = string
  description = "Git repository URL to check out inside the CDE"
}

variable "git_ref" {
  type        = string
  default     = "main"
  description = "Branch, tag, or commit SHA to check out"
}

variable "size_profile" {
  type        = string
  default     = "medium"
  description = "Compute sizing: small (2vCPU/4GB), medium (4vCPU/16GB), large (8vCPU/32GB)"
}

variable "agent_runtimes" {
  type        = list(string)
  default     = ["claude", "codex", "opencode", "gemini"]
  description = "Coding agent CLIs to install in the environment"
}

variable "egress_allowlist" {
  type = list(string)
  default = [
    "github.com",
    "api.github.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org"
  ]
  description = "Domains permitted through the CDE egress proxy (add your LLM proxy/gateway host here)"
}

variable "ttl_hours" {
  type        = number
  default     = 4
  description = "Hard auto-destroy TTL in hours (enforced by tags + cloud reaper)"
  validation {
    condition     = var.ttl_hours >= 1 && var.ttl_hours <= 24
    error_message = "ttl_hours must be between 1 and 24."
  }
}

variable "ssh_access_mode" {
  type        = string
  default     = "tailscale"
  description = "Private access transport: tailscale | ssm | iap | bastion | local-docker (NEVER 0.0.0.0/0 port 22)"
}
```

### `outputs.tf` (Required Outputs)

```hcl
output "environment_id"     { value = local.active.environment_id }
output "ssh_cmd"            { value = local.active.ssh_cmd }
output "app_endpoints"      { value = local.active.app_endpoints }
output "agent_dispatch_cmd" { value = local.active.agent_dispatch_cmd }
output "teardown_cmd"       { value = "tofu destroy -auto-approve -var='task_id=${var.task_id}'" }
output "ttl_expires_at"     { value = timeadd(timestamp(), "${var.ttl_hours}h") }
```

> **State hygiene rule:** Never mark API keys or git tokens as Terraform variables that land in `.tfstate`. Use OIDC Workload Identity + runtime secret fetch inside the VM/pod's egress proxy or sidecar.

---

## 2. Provider Adapter Blueprints

### A. AWS Adapter (`providers/aws/`)
- **One-Time VPC (VM or Container):** Dedicated isolated VPC (`10.200.0.0/24`) with private subnet, NAT/egress proxy instance (or AWS Network Firewall), **zero peering to prod VPCs**, IMDSv2 enforced (`http_tokens = "required"`, `http_put_response_hop_limit = 1`).
- **VM Mode:** EC2 instance (`t3.xlarge`/`c7i.xlarge` for `medium`, encrypted EBS gp3 volume, pre-baked golden AMI or Ubuntu 24.04 + `cloud-init.yaml`). Private access via **AWS SSM Session Manager** (`aws ssm start-session` / SSH-over-SSM) or Tailscale — zero public IP required.
- **Container Mode:** ECS Fargate task in the private subnet with `enable_execute_command = true` (`aws ecs execute-command`) + optional EFS/ephemeral storage and sidecar DB/Valkey containers.
- **Identity & TTL:** Scoped IAM Instance Profile / Task Role via OIDC; resource tags `cde_task_id`, `cde_expires_at`; EventBridge rule running a tiny Lambda reaper hourly to destroy expired stacks.

### B. GCP Adapter (`providers/gcp/`)
- **One-Time VPC:** Custom-mode ephemeral VPC (`auto_create_subnetworks = false`) + private subnet + Cloud NAT/egress proxy VM + VPC firewall default-deny egress except proxy/Google APIs.
- **VM Mode:** Compute Engine VM (`e2-standard-4` / `n2-standard-4`, Shielded VM enabled, OS Login, no external IP). Private access via **IAP Tunnel** (`gcloud compute ssh --tunnel-through-iap`) or Tailscale.
- **Container Mode:** GKE Autopilot ephemeral namespace with `gVisor` (`runtimeClassName: gvisor`) + strict `NetworkPolicy` + Workload Identity, or Cloud Run Worker Pool for short-lived tasks.
- **Identity & TTL:** Short-lived GCP Service Account with zero prod IAM bindings; labels `cde-task-id`, `cde-expires-epoch`; Cloud Scheduler reaper destroying expired workspaces.

### C. Azure Adapter (`providers/azure/`)
- **One-Time VNet:** Isolated Resource Group (`rg-cde-<task_id>`) + VNet + NSG denying public SSH and prod peers. (Deleting the Resource Group guarantees 100% clean zero-orphan teardown!)
- **VM Mode:** Azure VM with Managed Identity + Azure Bastion or Tailscale.
- **Container Mode:** AKS namespace with Kata/Pod sandboxing or Azure Container Instances in the isolated VNet.

### D. Kubernetes Adapter (`providers/k8s/`) — Multi-Cloud Portable
- **Isolation:** One ephemeral `Namespace` (`cde-<task_id>`) per task with:
  - Strict default-deny `NetworkPolicy` (allow DNS + egress proxy + intra-namespace app/DB/twin pods only; zero access to other namespaces or cloud metadata `169.254.169.254`).
  - `ResourceQuota` and `LimitRange` capping CPU, RAM, and ephemeral storage.
  - `runtimeClassName: gvisor` or `kata` when cluster supports microVM/user-space kernel isolation.
- **Compute:** Main workspace Pod (non-root UID 1000, repo checkout + coding agent CLIs + Playwright) + sidecar or same-namespace Deployments for PostgreSQL/Valkey/Digital Twins. Access via `kubectl exec` or Tailscale/SSH sidecar.

### E. Docker Adapter (`providers/docker/`) — Fast Local / Self-Hosted Parity
- Uses the `kreuzwerker/docker` Terraform provider (or Compose wrapper) to create an isolated Docker bridge network (`cde-<task_id>`), non-root workspace container (`--cap-drop=ALL`, `--pids-limit=512`, memory/CPU caps, egress proxy sidecar), and app/DB/twin containers. Ideal for testing Terraform contracts offline before running in AWS/GCP.

### F. Optional Coder Compatibility
If your organization runs **Coder**, expose the exact same Terraform modules as Coder templates by adding `coder_agent`, `coder_metadata`, and `coder_parameter` resources on top of the provider module — keeping compute, networking, `env` CLI, and agent CLIs 100% shared.
