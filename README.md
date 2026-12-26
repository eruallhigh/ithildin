# ithildin

[![CI](https://github.com/eruallhigh/ithildin/actions/workflows/ci.yml/badge.svg)](https://github.com/eruallhigh/ithildin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eruallhigh/ithildin)](https://github.com/eruallhigh/ithildin/releases/latest)
[![Go Reference](https://pkg.go.dev/badge/github.com/eruallhigh/ithildin.svg)](https://pkg.go.dev/github.com/eruallhigh/ithildin)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Operational blast-radius analysis and guardrails for Terraform, OpenTofu, and Kubernetes PRs — zero daemon, single binary.**

**Live interactive topology demo:** [eruallhigh.github.io/ithildin](https://eruallhigh.github.io/ithildin/)

Think of **ithildin** as **Infracost for operational downtime**:

- **Checkov / Trivy / tfsec** answer: *"Is this change insecure?"*
- **Infracost** answers: *"What will this change cost?"*
- **`terraform plan` / `helm diff`** answer: *"Which resource fields changed?"*
- **`ithildin`** answers: ***"What breaks downstream across Terraform and Kubernetes if we merge this PR?"***

---

## What a PR Comment Looks Like

```markdown
## ithildin Plan Impact — 🛑 BLOCK (`CRITICAL`)

| Metric | Value |
|---|---|
| **Decision** | **BLOCK** |
| **Overall Severity** | `CRITICAL` |
| **Planned Changes** | 0 create, 0 update, 1 replace, 0 delete |
| **Blast Radius** | **3** outage(s) (1 critical), **0** degraded |
| **Topology Mode** | `plan-only` (1 analyzed, 0 unmapped) |
```

```mermaid
flowchart LR
  n0["aws_security_group.db (replace)"]
  n1["database:tf:aws_db_instance/prod (OUTAGE)"]
  n2["workload:tf:aws_ecs_service/checkout (OUTAGE)"]
  n3["route:tf:aws_route53_record/api (OUTAGE)"]
  n0 --> n1
  n1 --> n2
  n2 --> n3
  classDef blocked fill:#b91c1c,stroke:#7f1d1d,color:#fff
  classDef outage fill:#dc2626,stroke:#991b1b,color:#fff
  class n0 blocked
  class n1,n2,n3 outage
```

> Both `tflint` and `checkov` report **0 issues** on this PR. `ithildin` catches the transitive cascade automatically — with **zero YAML configuration**.

---

## 30-Second Quickstart

### 1. Install

```bash
# Prebuilt binary (Linux/macOS amd64/arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/eruallhigh/ithildin/main/scripts/install.sh | sh

# Homebrew (macOS & Linux)
brew install --cask eruallhigh/tap/ithildin

# mise (via GitHub Releases; native aqua manifest in packaging/aqua/registry.yaml)
mise use github:eruallhigh/ithildin

# Or with Go
go install github.com/eruallhigh/ithildin/cmd/ithildin@latest

# Or build from source
make build
```

### 2. Try the 10 Real-World Outage Benchmarks (Zero Config)

```bash
# Destroy-first Security Group replace cascading through RDS -> ECS -> Route53
ithildin plan-impact examples/outage-benchmarks/01-destroy-first-sg/tfplan.json --format markdown

# Multi-state split-plan ElastiCache deletion bridged via terraform_remote_state
ithildin plan-impact \
  examples/outage-benchmarks/07-multi-state-redis-delete/data-tfplan.json \
  examples/outage-benchmarks/07-multi-state-redis-delete/app-tfplan.json

# Kubernetes pod label refactor breaking Service selector behind Ingress
ithildin k8s-impact \
  examples/outage-benchmarks/08-k8s-broken-service-selector/base.yaml \
  examples/outage-benchmarks/08-k8s-broken-service-selector/head.yaml --format markdown
```

See [`examples/outage-benchmarks/README.md`](examples/outage-benchmarks/README.md) for all 10 scenarios.

---

## GitHub Action (Terraform, OpenTofu & Kubernetes PRs)

Drop [`action.yml`](action.yml) into any PR workflow. It downloads a checksum-verified prebuilt release binary (falling back to source build if needed), renders a sticky PR comment with a Mermaid blast-radius diagram, emits inline GitHub annotations, and optionally outputs **SARIF 2.1.0** for Code Scanning.

### Terraform / OpenTofu PRs

```yaml
- name: Analyze Blast Radius & Comment on PR
  uses: eruallhigh/ithildin@v1
  with:
    plan-file: "infra/tfplan.json"     # Accepts multiple space-separated plans
    dir: .                             # Optional; standalone mode if no .ithildin/
    fail-on: block                     # none | warn | block
    comment-behavior: quiet-when-safe  # update | new | quiet-when-safe
    annotations: "true"
    sarif-file: "ithildin.sarif"
```

### Kubernetes / Helm / Kustomize PRs

```yaml
- name: Diff Kubernetes Manifests & Comment on PR
  uses: eruallhigh/ithildin@v1
  with:
    k8s-git-base: ${{ github.event.pull_request.base.sha }}
    k8s-head: k8s/
    fail-on: block
    comment-behavior: quiet-when-safe
```

Drop-in templates for **GitHub Actions**, **Atlantis**, **GitLab CI**, and **Terragrunt** live in [`examples/github-actions/`](examples/github-actions/) and [`examples/ci/`](examples/ci/).

---

## What `ithildin` Catches Out of the Box

### Terraform / OpenTofu (`ithildin plan-impact`)
- **Destroy-first vs `create_before_destroy` vs metadata-only updates:** Tags/description-only updates report `PASS / SAFE (benign)`. Stateless `create_before_destroy` replacements downgrade to `DEGRADED`. Stateful DB/storage replacements and destroy-first replacements flag `OUTAGE`/`CRITICAL`.
- **Single-AZ disruptive DB updates:** Detects in-place `instance_class`, `tier`, `sku_name`, `availability_zone`, or `engine_version` changes on non-Multi-AZ databases without HA replicas (`reboot` impact).
- **Unmapped cloud transit resources & inverse attachments:** Deleting or replacing an `aws_security_group`, `aws_kms_key`, `aws_iam_role`, `aws_security_group_rule`, or `aws_iam_role_policy_attachment` propagates impact to downstream RDS, EKS, ECS, and Route53 resources without bloating diagrams with orphan resources.
- **Cross-module variable & output tracing:** Follows `var.*` and `module.<child>.<output>` across nested modules.
- **Multi-state / monorepo PRs:** Pass multiple `tfplan.json` files at once and bridge `data.terraform_remote_state` / lookup outputs across stacks.
- **115+ first-class cloud resource mappings** across AWS, GCP, Azure, Cloudflare, DigitalOcean, Hetzner, Kubernetes, Helm, Docker, and Proxmox.

### Kubernetes / GitOps (`ithildin k8s-impact`)
- **Broken `Service` selectors** (matches `0` workloads in head while previously matching or routed to by an `Ingress`/`HTTPRoute`).
- **Deleted `Secret` / `ConfigMap` or missing key references** still mounted/referenced by non-optional workloads (secret values are **never** stored or printed).
- **`Ingress` / Gateway API `HTTPRoute` backend & port mismatches.**
- **Workload scale-to-zero (`replicas: 0`), HA drops (`>=2 → 1`), and immutable `StatefulSet` field edits.**

---

## Progressive Enhancement: Cross-Layer `.ithildin/` Graph

When you want custom **guardrails**, **runbooks**, **cross-layer Terraform↔Kubernetes stitching**, **drift detection**, or **SPOF analysis**, initialize a Git-native `.ithildin/` directory (no daemon or database required):

```bash
ithildin init --auto --name my-stack
ithildin validate
ithildin summary
ithildin spofs
ithildin drift
ithildin preflight drain compute:k8s-1
ithildin export html -o topology.html
ithildin export likec4 -o model.c4
ithildin export mermaid
ithildin export markdown -o ARCHITECTURE.md
```

- **Entity `aliases` & automatic Cloud↔K8s stitching:** Correlate Kubernetes Nodes (`spec.providerID`) with Terraform instances, CSI PVs (`volumeHandle`/`filesystem_id`) with EBS/EFS volumes, and Ingress/LB Services with cloud load balancers.
- **Built-in read-only collectors:** `terraform`/`opentofu`, `kubernetes`, `git-repo`, `docker`, `proxmox`, `libvirt`, and `linux-host`.
- **Git-churn hygiene:** `ithildin init` ignores `.ithildin/state/` by default; pass `ithildin discover --deterministic` if you explicitly commit `observed.json`.
- **External collector plugins:** Any executable named `ithildin-collector-<type>` emitting a `GraphFragment` matching [`spec/v1/fragment.schema.json`](spec/v1/fragment.schema.json) works out of the box.

---

## Exit Codes (CI-Friendly)

| Code | Meaning |
|---|---|
| `0` | Success / clean / PASS |
| `1` | Validation, config, or runtime error |
| `2` | Drift detected (`ithildin drift`) or blocked tool call (`ithildin hook pre-tool-use`) |
| `3` | Blocked by guardrail or `--fail-on` policy (`preflight`, `plan-impact`, `k8s-impact`) |

---

## Bonus: MCP Server & AI Agent Guardrails

Point any MCP client at `ithildin mcp` for hot-reloading read-only orientation and blast-radius tools (`ithildin_summary`, `ithildin_search`, `ithildin_get_entity`, `ithildin_trace`, `ithildin_impact`, `ithildin_spofs`, `ithildin_drift`, `ithildin_preflight`, `ithildin_plan_impact`, `ithildin_k8s_impact`):

```json
{
  "mcpServers": {
    "ithildin": {
      "command": "ithildin",
      "args": ["--dir", "/path/to/your/repo", "mcp"]
    }
  }
}
```

An optional best-effort `PreToolUse` shell guardrail hook (`ithildin hook pre-tool-use`) is also included — see [`examples/hooks/claude-settings.json`](examples/hooks/claude-settings.json). Static shell parsing is best-effort and should always be paired with OS/RBAC boundaries.

---

## Security Model & Formal Schemas

- **Zero-daemon, single dependency:** Pure Go 1.23 (`CGO_ENABLED=0`) depending only on `gopkg.in/yaml.v3`.
- **Secret hygiene:** `ithildin validate` rejects plaintext secrets in YAML attributes; Terraform collectors use a strict non-secret attribute whitelist; `k8s-impact` records only Secret key names and never values.
- **Untrusted repo safety:** `ithildin discover --no-local-plugins` and `ithildin publish --no-hooks` disable local script execution.
- **JSON Schemas (`spec/v1/`):** [`schema.json`](spec/v1/schema.json), [`config.schema.json`](spec/v1/config.schema.json), [`fragment.schema.json`](spec/v1/fragment.schema.json).

## License

MIT
