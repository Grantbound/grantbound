#!/usr/bin/env python3
"""
scaffold_cde.py — Scaffold a cloud-agnostic Terraform/OpenTofu Cloud Dev Environment (CDE)
with full app-stack supervision and ADE-agnostic SSH/CLI coding agent dispatch.

Usage:
  python3 scaffold_cde.py <project-slug> [output-dir] \
    --provider aws,gcp,k8s,docker \
    --compute both \
    --agents claude,codex,opencode,gemini \
    --ttl 4
"""

import argparse
import os
import stat
import sys
from pathlib import Path

VALID_PROVIDERS = ("aws", "gcp", "azure", "k8s", "docker")
VALID_COMPUTE = ("vm", "container", "both")
VALID_AGENTS = ("claude", "codex", "opencode", "gemini", "cursor")


def write_file(path: Path, content: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content.lstrip("\n"), encoding="utf-8")
    if executable:
        mode = path.stat().st_mode
        path.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def render_root_variables(default_provider: str, default_compute: str, agents: list[str], ttl: int) -> str:
    agents_hcl = ", ".join(f'"{a}"' for a in agents)
    return f'''
variable "provider_name" {{
  type        = string
  default     = "{default_provider}"
  description = "Cloud/runtime backend: aws | gcp | azure | k8s | docker"
  validation {{
    condition     = contains(["aws", "gcp", "azure", "k8s", "docker"], var.provider_name)
    error_message = "provider_name must be one of: aws, gcp, azure, k8s, docker."
  }}
}}

variable "compute_mode" {{
  type        = string
  default     = "{default_compute}"
  description = "Isolation backend: vm (Docker-in-VM + ephemeral VPC) or container (Pod/Container)"
  validation {{
    condition     = contains(["vm", "container"], var.compute_mode)
    error_message = "compute_mode must be vm or container."
  }}
}}

variable "task_id" {{
  type        = string
  description = "Unique DNS-safe slug per task/PR (e.g. pr-412-billing)"
  validation {{
    condition     = can(regex("^[a-z0-9][a-z0-9-]{{1,40}}[a-z0-9]$", var.task_id))
    error_message = "task_id must be 3-42 lowercase alphanumeric characters or hyphens."
  }}
}}

variable "repo_url" {{
  type        = string
  description = "Git repository URL to check out inside the CDE"
}}

variable "git_ref" {{
  type        = string
  default     = "main"
  description = "Branch, tag, or commit SHA to check out"
}}

variable "size_profile" {{
  type        = string
  default     = "medium"
  description = "Compute sizing: small | medium | large"
  validation {{
    condition     = contains(["small", "medium", "large"], var.size_profile)
    error_message = "size_profile must be small, medium, or large."
  }}
}}

variable "agent_runtimes" {{
  type        = list(string)
  default     = [{agents_hcl}]
  description = "Coding agent CLIs installed in the workspace"
}}

variable "egress_allowlist" {{
  type = list(string)
  default = [
    "github.com",
    "api.github.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org"
  ]
  description = "Allowed outbound domains via the CDE egress proxy (add your AI Gateway host)"
}}

variable "ttl_hours" {{
  type        = number
  default     = {ttl}
  description = "Auto-destroy TTL in hours (1-24)"
  validation {{
    condition     = var.ttl_hours >= 1 && var.ttl_hours <= 24
    error_message = "ttl_hours must be between 1 and 24."
  }}
}}

variable "ssh_access_mode" {{
  type        = string
  default     = "tailscale"
  description = "Private access transport: tailscale | ssm | iap | bastion | local-docker"
}}
'''


def render_root_main(project: str, providers: list[str]) -> str:
    blocks = []
    coalesce_entries = []
    for p in providers:
        blocks.append(f'''
module "provider_{p}" {{
  source = "./providers/{p}"
  count  = var.provider_name == "{p}" ? 1 : 0

  project_slug     = "{project}"
  task_id          = var.task_id
  compute_mode     = var.compute_mode
  repo_url         = var.repo_url
  git_ref          = var.git_ref
  size_profile     = var.size_profile
  agent_runtimes   = var.agent_runtimes
  egress_allowlist = var.egress_allowlist
  ttl_hours        = var.ttl_hours
  ssh_access_mode  = var.ssh_access_mode
}}
''')
        coalesce_entries.append(f'    "{p}" = try(module.provider_{p}[0], null)')

    provider_map = "\n".join(coalesce_entries)
    return f'''
terraform {{
  required_version = ">= 1.6.0"
}}

{"".join(blocks)}
locals {{
  provider_outputs = {{
{provider_map}
  }}
  active = local.provider_outputs[var.provider_name]
}}
'''


def render_root_outputs() -> str:
    return '''
output "environment_id" {
  value       = local.active.environment_id
  description = "Unique ephemeral workspace identifier"
}

output "ssh_cmd" {
  value       = local.active.ssh_cmd
  description = "Private SSH / exec command to reach the running CDE"
}

output "app_endpoints" {
  value       = local.active.app_endpoints
  description = "Private/tunneled application and Digital Twin endpoints"
}

output "agent_dispatch_cmd" {
  value       = local.active.agent_dispatch_cmd
  description = "Template command for dispatching a headless coding agent via SSH/CLI"
}

output "teardown_cmd" {
  value       = "tofu destroy -auto-approve -var='provider_name=${var.provider_name}' -var='task_id=${var.task_id}' -var='repo_url=${var.repo_url}'"
  description = "Idempotent teardown command"
}

output "ttl_expires_at" {
  value       = timeadd(timestamp(), "${var.ttl_hours}h")
  description = "Expiration timestamp enforced by TTL tags and cloud reaper"
}
'''


def render_provider_stub(provider: str, compute: str) -> str:
    ssh_hints = {
        "aws": 'aws ssm start-session --target ${local.env_id}',
        "gcp": 'gcloud compute ssh dev@${local.env_id} --tunnel-through-iap',
        "azure": 'az ssh vm --name ${local.env_id} --resource-group rg-cde-${var.task_id}',
        "k8s": 'kubectl -n cde-${var.task_id} exec -it deploy/workspace -- bash',
        "docker": 'docker exec -i cde-${var.task_id}-workspace bash',
    }
    notes = {
        "aws": "Implement isolated ephemeral VPC (10.200.0.0/24), IMDSv2 hop_limit=1, EC2 (compute_mode=vm) or ECS Fargate (compute_mode=container), SSM access, OIDC IAM role, and cde_expires_at tags.",
        "gcp": "Implement custom ephemeral VPC (no external IP), Shielded GCE VM (compute_mode=vm) or GKE gVisor Pod (compute_mode=container), IAP tunnel, Workload Identity SA, and cde-expires-epoch labels.",
        "azure": "Implement isolated Resource Group rg-cde-${var.task_id}, VNet + NSG, Azure VM (vm) or AKS/ACI (container), Managed Identity, and Bastion/Tailscale.",
        "k8s": "Implement ephemeral Namespace cde-${var.task_id}, default-deny NetworkPolicy (blocking 169.254.169.254), ResourceQuota, non-root Pod (gVisor/Kata runtimeClassName), and DB/twin sidecars.",
        "docker": "Implement isolated Docker bridge network cde-${var.task_id}, non-root workspace container (--cap-drop=ALL, --pids-limit=512, egress proxy sidecar), and app/DB/twin compose stack.",
    }
    return f'''
# Provider adapter: {provider} (compute target: {compute})
# Implementation guide: {notes[provider]}
# See cloud-dev-env/references/terraform-module-contract.md and security-and-egress.md.

variable "project_slug"     {{ type = string }}
variable "task_id"          {{ type = string }}
variable "compute_mode"     {{ type = string }}
variable "repo_url"         {{ type = string }}
variable "git_ref"          {{ type = string }}
variable "size_profile"     {{ type = string }}
variable "agent_runtimes"   {{ type = list(string) }}
variable "egress_allowlist" {{ type = list(string) }}
variable "ttl_hours"        {{ type = number }}
variable "ssh_access_mode"  {{ type = string }}

locals {{
  env_id = "${{var.project_slug}}-cde-${{var.task_id}}"
  common_tags = {{
    cde_managed = "true"
    cde_project = var.project_slug
    cde_task_id = var.task_id
    cde_compute = var.compute_mode
    cde_ttl_hrs = tostring(var.ttl_hours)
  }}
}}

# TODO: Replace placeholder null_resource with real {provider} provider resources
# (ephemeral VPC/namespace, compute, egress proxy, OIDC identity, TTL tags).
resource "terraform_data" "cde_workspace" {{
  input = {{
    env_id           = local.env_id
    compute_mode     = var.compute_mode
    size_profile     = var.size_profile
    repo_url         = var.repo_url
    git_ref          = var.git_ref
    agent_runtimes   = var.agent_runtimes
    egress_allowlist = var.egress_allowlist
    tags             = local.common_tags
  }}
}}

output "environment_id" {{ value = local.env_id }}
output "ssh_cmd"        {{ value = "{ssh_hints[provider]}" }}
output "app_endpoints" {{
  value = {{
    app   = "http://127.0.0.1:3000"
    api   = "http://127.0.0.1:8000"
    twins = "http://127.0.0.1:9000"
  }}
}}
output "agent_dispatch_cmd" {{
  value = "./bootstrap/dispatch-agent.sh --ssh-cmd \\"{ssh_hints[provider]}\\" --agent claude --prompt-file <spec.md>"
}}
'''


def render_env_cli() -> str:
    return '''
#!/usr/bin/env bash
set -euo pipefail

# Single-command CDE application supervisor (`anydev` pattern).
# Customize the compose/migration/seed/test commands below for your stack.

ARTIFACTS_DIR="${CDE_ARTIFACTS_DIR:-/var/artifacts}"
COMPOSE_FILE="${CDE_COMPOSE_FILE:-docker-compose.yml}"

usage() {
  cat <<'EOF'
Usage: env-ctl <command> [args]

Commands:
  up              Boot stack + Digital Twins, run migrations & seeds, wait until ready
  doctor          Read-only health check (services, migrations, egress proxy, disk)
  test [scope]    Run fast checks (default) or `e2e` browser/API verification
  reset           Idempotently wipe & re-seed DB, cache, and Digital Twins
  logs [svc] [N]  Show last N lines (default 100) for a service without flooding context
  down            Stop services cleanly (ALWAYS preserves /var/artifacts)
EOF
}

cmd_up() {
  mkdir -p "$ARTIFACTS_DIR"
  echo "[env-ctl] Starting application stack and Digital Twins..."
  if [[ -f "$COMPOSE_FILE" ]]; then
    docker compose -f "$COMPOSE_FILE" up -d --wait
  else
    echo "[env-ctl] No $COMPOSE_FILE found — wire your app start/supervisor command here." >&2
    exit 1
  fi
  echo "[env-ctl] Running migrations and deterministic seed data..."
  # TODO: Replace with repo migration & seed commands
  cmd_doctor
}

cmd_doctor() {
  echo "[env-ctl] Checking workspace health..."
  df -h / | tail -n 1
  if [[ -f "$COMPOSE_FILE" ]]; then
    docker compose -f "$COMPOSE_FILE" ps
  fi
  echo "[env-ctl] Doctor check complete."
}

cmd_test() {
  local scope="${1:-fast}"
  echo "[env-ctl] Running tests (scope=$scope)..."
  # TODO: Wire `<5s` lint/type/unit tests for `fast` and Playwright/API suite for `e2e`
}

cmd_reset() {
  echo "[env-ctl] Resetting DB, cache, and Digital Twin state..."
  # TODO: Wire idempotent DB truncate/migrate/seed and POST http://twin:9000/__admin/reset
}

cmd_logs() {
  local svc="${1:-}"
  local lines="${2:-100}"
  if [[ -n "$svc" ]]; then
    docker compose -f "$COMPOSE_FILE" logs --tail "$lines" "$svc"
  else
    docker compose -f "$COMPOSE_FILE" logs --tail "$lines"
  fi
}

cmd_down() {
  echo "[env-ctl] Stopping services (preserving $ARTIFACTS_DIR)..."
  if [[ -f "$COMPOSE_FILE" ]]; then
    docker compose -f "$COMPOSE_FILE" down --remove-orphans
  fi
}

case "${1:-}" in
  up)     shift; cmd_up "$@" ;;
  doctor) shift; cmd_doctor "$@" ;;
  test)   shift; cmd_test "$@" ;;
  reset)  shift; cmd_reset "$@" ;;
  logs)   shift; cmd_logs "$@" ;;
  down)   shift; cmd_down "$@" ;;
  -h|--help|"") usage; exit 0 ;;
  *) echo "Unknown command: $1" >&2; usage; exit 2 ;;
esac
'''


def render_install_agents(agents: list[str]) -> str:
    agent_list = " ".join(agents)
    return f'''
#!/usr/bin/env bash
set -euo pipefail

# Installs requested ADE-agnostic coding agent CLIs and mounts jstack skills.
AGENTS=("${{@:-{agent_list}}}")

echo "[bootstrap] Installing coding agents: ${{AGENTS[*]}}"
for agent in ${{AGENTS[@]}}; do
  case "$agent" in
    claude)
      echo "[bootstrap] Installing Claude Code CLI..."
      npm install -g @anthropic-ai/claude-code
      ;;
    codex)
      echo "[bootstrap] Installing OpenAI Codex CLI..."
      npm install -g @openai/codex
      ;;
    opencode)
      echo "[bootstrap] Installing OpenCode CLI..."
      npm install -g opencode-ai
      ;;
    gemini)
      echo "[bootstrap] Installing Gemini CLI..."
      npm install -g @google/gemini-cli
      ;;
    cursor)
      echo "[bootstrap] Installing Cursor Agent CLI..."
      curl -fsSL https://cursor.com/install | sh
      ;;
    *)
      echo "[bootstrap] Unknown agent runtime: $agent" >&2
      exit 2
      ;;
  esac
done

echo "[bootstrap] Verifying jstack skills directory..."
mkdir -p "$HOME/.agents/skills"
echo "[bootstrap] Done. Point LLM base URLs at your centralized AI Gateway via runtime OIDC/proxy."
'''


def render_dispatch_agent() -> str:
    return r'''
#!/usr/bin/env bash
set -euo pipefail

# ADE-agnostic SSH/CLI dispatcher for running any coding agent inside an ephemeral CDE
# and harvesting proof artifacts back to the caller.

SSH_CMD=""
AGENT="claude"
PROMPT_FILE=""
ARTIFACTS_OUT="./.audit/cde-run"
TIMEOUT_SEC="${CDE_AGENT_TIMEOUT_SEC:-3600}"
READONLY_MODE="false"

usage() {
  cat <<'EOF'
Usage: dispatch-agent.sh --ssh-cmd "<cmd>" --agent <claude|codex|opencode|gemini|cursor> --prompt-file <file> [--artifacts-out <dir>] [--readonly]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ssh-cmd)       SSH_CMD="$2"; shift 2 ;;
    --agent)         AGENT="$2"; shift 2 ;;
    --prompt-file)   PROMPT_FILE="$2"; shift 2 ;;
    --artifacts-out) ARTIFACTS_OUT="$2"; shift 2 ;;
    --readonly)      READONLY_MODE="true"; shift ;;
    -h|--help)       usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; usage; exit 2 ;;
  esac
done

if [[ -z "$SSH_CMD" || -z "$PROMPT_FILE" || ! -f "$PROMPT_FILE" ]]; then
  echo "Error: --ssh-cmd and an existing --prompt-file are required." >&2
  usage
  exit 2
fi

mkdir -p "$ARTIFACTS_OUT"

case "$AGENT" in
  claude)   AGENT_CMD='claude -p "$(cat /tmp/cde-task.md)"' ;;
  codex)    AGENT_CMD='codex exec --full-auto "$(cat /tmp/cde-task.md)"' ;;
  opencode) AGENT_CMD='opencode run "$(cat /tmp/cde-task.md)"' ;;
  gemini)   AGENT_CMD='gemini -p "$(cat /tmp/cde-task.md)"' ;;
  cursor)   AGENT_CMD='cursor-agent -p "$(cat /tmp/cde-task.md)"' ;;
  *) echo "Unsupported agent: $AGENT" >&2; exit 2 ;;
esac

if [[ "$READONLY_MODE" == "true" ]]; then
  echo "[dispatch] Running in READ-ONLY verifier mode (will assert clean git status after run)."
fi

PROMPT_B64="$(base64 < "$PROMPT_FILE" | tr -d '\n')"

echo "[dispatch] Checking CDE health and dispatching agent=$AGENT (timeout=${TIMEOUT_SEC}s)..."
# shellcheck disable=SC2086
$SSH_CMD "bash -lc '
  set -euo pipefail
  mkdir -p /var/artifacts
  printf %s \"$PROMPT_B64\" | base64 -d > /tmp/cde-task.md
  if command -v env-ctl >/dev/null 2>&1; then env-ctl doctor; fi
  timeout ${TIMEOUT_SEC} bash -lc \"$AGENT_CMD\" 2>&1 | tee /var/artifacts/agent.log
  if [[ \"$READONLY_MODE\" == \"true\" ]] && [[ -n \"\$(git status --porcelain 2>/dev/null || true)\" ]]; then
    echo \"[dispatch] ERROR: read-only verifier modified workspace files!\" >&2
    exit 3
  fi
'" | tee "$ARTIFACTS_OUT/dispatch.log"

echo "[dispatch] Run finished. Output logged to $ARTIFACTS_OUT/dispatch.log"
'''


def render_cloud_init(agents: list[str]) -> str:
    agent_str = " ".join(agents)
    return f'''
#cloud-config
# Declarative VM bootstrap for ephemeral CDE (no secrets in cloud-init!)
package_update: true
packages:
  - git
  - curl
  - jq
  - ripgrep
  - tmux
  - sqlite3
  - ca-certificates
  - gnupg

users:
  - name: dev
    shell: /bin/bash
    groups: [docker]
    sudo: ["ALL=(ALL) NOPASSWD:/usr/bin/docker,/usr/local/bin/env-ctl"]

runcmd:
  - mkdir -p /var/artifacts && chown dev:dev /var/artifacts
  - su - dev -c "bash /opt/cde/bootstrap/install-agents.sh {agent_str}"
'''


def main() -> int:
    parser = argparse.ArgumentParser(description="Scaffold a cloud-agnostic Terraform/OpenTofu CDE workspace.")
    parser.add_argument("project_slug", help="DNS-safe project name (e.g. acme-app)")
    parser.add_argument("output_dir", nargs="?", default="infra/cde", help="Target directory (default: infra/cde)")
    parser.add_argument("--provider", default="aws,gcp,k8s,docker", help="Comma-separated providers: aws,gcp,azure,k8s,docker")
    parser.add_argument("--compute", default="both", choices=VALID_COMPUTE, help="Compute mode: vm | container | both")
    parser.add_argument("--agents", default="claude,codex,opencode,gemini", help="Comma-separated coding agents")
    parser.add_argument("--ttl", type=int, default=4, help="Default auto-destroy TTL in hours (1-24)")
    args = parser.parse_args()

    providers = [p.strip() for p in args.provider.split(",") if p.strip()]
    agents = [a.strip() for a in args.agents.split(",") if a.strip()]

    for p in providers:
        if p not in VALID_PROVIDERS:
            print(f"Error: invalid provider '{p}'. Choose from: {', '.join(VALID_PROVIDERS)}", file=sys.stderr)
            return 2
    for a in agents:
        if a not in VALID_AGENTS:
            print(f"Error: invalid agent '{a}'. Choose from: {', '.join(VALID_AGENTS)}", file=sys.stderr)
            return 2
    if not (1 <= args.ttl <= 24):
        print("Error: --ttl must be between 1 and 24.", file=sys.stderr)
        return 2

    out = Path(args.output_dir)
    default_compute = "vm" if args.compute in ("vm", "both") else "container"

    write_file(out / "variables.tf", render_root_variables(providers[0], default_compute, agents, args.ttl))
    write_file(out / "main.tf", render_root_main(args.project_slug, providers))
    write_file(out / "outputs.tf", render_root_outputs())

    for p in providers:
        write_file(out / "providers" / p / "main.tf", render_provider_stub(p, args.compute))

    write_file(out / "bootstrap" / "cloud-init.yaml", render_cloud_init(agents))
    write_file(out / "bootstrap" / "env-cli.sh", render_env_cli(), executable=True)
    write_file(out / "bootstrap" / "install-agents.sh", render_install_agents(agents), executable=True)
    write_file(out / "bootstrap" / "dispatch-agent.sh", render_dispatch_agent(), executable=True)
    write_file(
        out / "twins" / "README.md",
        "# Digital Twin Stubs\n\nAdd lightweight local clones of third-party SaaS APIs here (expose `/__admin/reset` and `/__admin/events`) so coding agents and holdout verifiers run without rate limits or production side effects.\n",
    )

    print(f"Scaffolded cloud-agnostic CDE in {out.resolve()} (providers={','.join(providers)}, compute={args.compute}, agents={','.join(agents)}, ttl={args.ttl}h)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
