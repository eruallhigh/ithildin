# ithildin

> **Cross-layer topology, drift detection, blast-radius analysis, and executable guardrails for humans and AI agents.**

Named after the Elven star-moon inlay on the Doors of Durin that reveals hidden paths and boundaries when illuminated, **ithildin** sits in the narrow gap *between* static architecture-as-code tools ([LikeC4](https://likec4.dev)) and heavyweight DCIM/IPAM servers ([NetBox](https://netboxlabs.com)):

- **Zero-daemon, Git-native:** Drops into any repository with a `.ithildin/` directory — no database, operator, or server required.
- **Cross-layer seams:** Connects `route → VIP → workload → compute → hypervisor → storage → cluster quorum → code_unit → runbook` in one validated property graph (`ithildin/v1`).
- **Drift & SPOF math:** Compares declared Git intent against live collector observations (`MISSING`, `UNMANAGED`, `CONFIG_DRIFT`, `DEGRADED`) and automatically finds single points of failure with quorum/HA awareness.
- **Agent-native guardrails:** Ships a built-in JSON-RPC 2.0 **MCP server** (`ithildin mcp`) so AI coding agents can orient, trace paths, calculate blast radius, and run pre-flight safety checks before touching infrastructure.
- **Complements LikeC4 instead of competing with it:** Exports valid `.c4` DSL (with `#critical`, `#spof`, and `#drifted` tags), Mermaid, Markdown, and JSON.

---

## Quickstart

```bash
# Install directly with Go
go install github.com/eruallhigh/ithildin/cmd/ithildin@latest

# Or build from source
make build

# Zero-config onboarding: auto-detect Terraform state, Compose, K8s & code, discover, and adopt
./bin/ithildin init --auto --name my-stack

# Or scaffold an empty starter .ithildin/ in any repository
./bin/ithildin init --name my-stack

# Try the built-in generic synthetic example
./bin/ithildin --dir testdata/synthetic validate
./bin/ithildin --dir testdata/synthetic summary
./bin/ithildin --dir testdata/synthetic drift
./bin/ithildin --dir testdata/synthetic spofs
./bin/ithildin --dir testdata/synthetic impact host:nas-1 --action reboot
./bin/ithildin --dir testdata/synthetic preflight drain compute:k8s-1
./bin/ithildin --dir testdata/synthetic preflight reboot host:nas-1
```

### Export to LikeC4, Interactive HTML, Mermaid, Markdown, or Agent Guide

```bash
./bin/ithildin --dir testdata/synthetic export likec4 -o model.c4
# npx likec4 serve .   (LikeC4 takes the directory containing .c4 files)

./bin/ithildin --dir testdata/synthetic export html -o topology.html
./bin/ithildin --dir testdata/synthetic export mermaid
./bin/ithildin --dir testdata/synthetic export markdown -o ARCHITECTURE.md
./bin/ithildin --dir testdata/synthetic export agent-guide -o .ithildin/AGENT_GUIDE.md

# Or run all configured publishers (and optional post_hook commands) in one step:
./bin/ithildin publish
```

---

## Built-In Collectors (Zero Config Plugins)

| Collector `type` | Discovers | Target Options |
|---|---|---|
| `terraform` / `opentofu` | Multi-cloud resources (AWS, GCP, Azure, Cloudflare, DO, Hetzner, Proxmox, K8s, Helm, Docker) from v4 `.tfstate` or `terraform`/`tofu show -json`, plus `depends_on`, DNS→LB `routes_to`, RDS `replicates_to` & `member_of` edges (strict non-secret attribute whitelist) | `path`, `paths`, `use_cli`, `binary`, `chdir` |
| `git-repo` | Go/Node/Python modules, Docker Compose services + `depends_on` & named-volume `mounts` edges, K8s YAML manifests | `path` |
| `kubernetes` | Nodes, voting/etcd quorum, Deployments/StatefulSets/DaemonSets/CronJobs, pod placement, CNPG PG clusters + replication, PVs + PVC `mounts` edges, Services + Ingress & Gateway API `HTTPRoute` `routes_to` edges, VIP leases | `cluster_name`, `context`, `kubeconfig`, `vip_lease`, `vip_id`, `namespaces` |
| `proxmox` | PVE host, `pvecm` corosync quorum, VMs/LXCs, local ZFS pools (via read-only SSH) | `ssh`, `cluster_name`, `include_stopped` |
| `libvirt` | KVM/QEMU VMs, vCPU/RAM/disks/MACs/autostart (local or SSH) | `ssh`, `host_id`, `include_stopped` |
| `linux-host` | OS/kernel/CPU/RAM/IPs, ZFS pools, systemd unit health, mount checks (local or SSH) | `ssh`, `services`, `mounts`, `entity_id`, `entity_kind` |
| `docker` | Running (or all) Docker containers, images, health, ports (local or SSH) | `ssh`, `parent_id`, `include_stopped` |

### Drift Filtering (`.ithildin/config.yaml`)

```yaml
drift:
  ignore_unmanaged_kinds: [code_unit]
  ignore_unmanaged_prefixes: ["workload:kube-system/"]
```

---

## Exit Codes (CI-Friendly)

| Code | Meaning |
|---|---|
| `0` | Success / clean / preflight PASS or WARN |
| `1` | Validation, config, or runtime error |
| `2` | Drift detected (`ithildin drift`) or blocked tool call (`ithildin hook pre-tool-use`) |
| `3` | Blocked by guardrail (`ithildin preflight`) |

---

## MCP Server Setup

Point any MCP-compatible client (Antigravity, Claude Code, Cursor, Codex) at `ithildin mcp`:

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

### Exposed MCP Tools

| Tool | Purpose |
|---|---|
| `ithildin_summary` | Token-efficient overview of topology, clusters, drift counts, and top SPOFs |
| `ithildin_search` | Filter entities by kind, layer, tag, status, or substring/IP/domain |
| `ithildin_get_entity` | Inspect an entity, N-hop neighbors, linked guardrails, and runbooks |
| `ithildin_trace` | Shortest cross-layer paths between two entities |
| `ithildin_impact` | Quorum- and HA-aware blast-radius simulation |
| `ithildin_spofs` | Ranked automated single-point-of-failure analysis |
| `ithildin_drift` | Declared-vs-observed drift report |
| `ithildin_preflight` | Evaluate executable guardrails before modifying an entity |
| `ithildin_plan_impact` | Analyze cross-layer blast radius & guardrails for a Terraform/OpenTofu JSON plan |

---

## CLI Highlights

- `ithildin query [search] [--kind ...] [--layer ...] [--tag ...]` — accepts positional search text (`ithildin query nas-1`) or `--search`.
- `ithildin show <entity-id> [--depth N] [--direction both|out|in]` — prints description, tags, quorum, attributes, edges, guardrails, and runbooks. In `out` mode, follows downstream deps plus parent `hosts` edges without fanning out into unrelated sibling workloads.
- `ithildin discover [--collector <name>]` — incremental single-collector updates preserve all other cached collector fragments in `.ithildin/state/observed.json`.
- `ithildin spofs [--all] [--json]` — filters out HA-absorbed replication peers, surviving quorum-cluster members, and 1:1 leaf route tautologies by default so shared infrastructure bottlenecks stand out. Pass `--all` (or MCP `include_all: true`) for the exhaustive raw list.
- `ithildin preflight <action> <entity-id>` — supports canonical action aliases (`maintenance`/`maint` → `reboot`/`shutdown`/`drain`/`modify`, `restart`/`poweroff`/`halt`, `evacuate`/`cordon`, `destroy`/`rm`/`decommission`, `edit`/`update`/`upgrade`/`patch`), propagates guardrails across `OUTAGE` blast radius, and never silences `warn` or `block` guardrails to `PASS` on `OUTAGE`/`CRITICAL` impact.
- `ithildin plan-impact <tfplan.json|-> [--format text|markdown|json] [--fail-on none|warn|block] [-o file]` — evaluates every `update`, `replace`, and `delete` in a `terraform show -json tfplan` / `tofu show -json tfplan` payload (including implicit dependencies from `configuration.root_module` expression references). Works **zero-YAML** (synthesizing topology from `prior_state`) or cross-layer against `.ithildin/` intent, guardrails, and runbooks. Exits `3` when the decision violates `--fail-on`.
- `ithildin adopt [-o file] [--force]` (or `ithildin init --from-observed`) — generates starter `.ithildin/intent/discovered.yaml` from `.ithildin/state/observed.json` so existing clusters don't need to be hand-transcribed from scratch.
- `ithildin summary [--json]` — reports `observed_at`, age, and staleness against `drift.max_observed_age` (default `24h`, supports `12h`, `7d`, etc.). Pair with the `fresh_observation` guardrail check (`max_age: 6h`) to prevent agents from acting on stale snapshots.
- **Replication failover mode:** `replicates_to` edges default to automatic HA failover; set `attributes: { failover: manual }` (or `async` / `backup` / `cold`, or `auto_failover: false`) on backup replicas so they don't mask hard dependency outages.
- **Untrusted-repository safety:** `ithildin discover --no-local-plugins` (or `ITHILDIN_NO_LOCAL_PLUGINS=1`) refuses to execute binaries inside `.ithildin/plugins/`, and `ithildin publish --no-hooks` (or `ITHILDIN_NO_HOOKS=1`) skips `publishers[].post_hook`. SSH targets starting with `-` are rejected and `--` is passed before the host.
- **Example external collector plugin:** See [`examples/plugins/ithildin-collector-terraform-state`](examples/plugins/ithildin-collector-terraform-state) for a minimal external Python collector template (for production Terraform/OpenTofu discovery, prefer the built-in `terraform` / `opentofu` collector). Cross-platform release builds are configured via [`.goreleaser.yaml`](.goreleaser.yaml).
- `ithildin mcp` — hot-reloads `.ithildin/intent/` and `observed.json` on every tool/resource call (no restart needed after editing intent or running `discover`).

---

## GitHub Action — PR Blast-Radius Comments

Drop the reusable composite action ([`action.yml`](action.yml)) into any Terraform or OpenTofu PR workflow to post/update a sticky PR comment (and Step Summary) with cross-layer outages, quorum effects, guardrails, and runbooks — even in repos without `.ithildin/`:

```yaml
- name: Analyze Blast Radius & Comment on PR
  uses: eruallhigh/ithildin@v0.5.0
  with:
    plan-file: infra/tfplan.json   # output of `terraform show -json tfplan`
    dir: .                         # optional; standalone plan-only mode if no .ithildin/
    fail-on: block                 # none | warn | block
    comment-on-pr: "true"
```

See [`examples/github-actions/terraform-plan-impact.yml`](examples/github-actions/terraform-plan-impact.yml) for a complete workflow.

---

## Best-Effort Enforced Guardrails (PreToolUse Hook)

Turn guardrails from advisory MCP checks into **best-effort enforcement** before an AI agent executes disruptive shell commands (`kubectl [--context ...] drain/cordon/delete/scale --replicas=0`, `terraform`/`tofu destroy`, `helm uninstall`, `docker compose down -v`, `docker rm`/`volume rm`, `ssh ... [--] reboot/shutdown/zpool destroy/qm stop`, heredocs, `timeout`/`nohup`/`nice`/`env`/`watch`/`eval`, `bash -c`, pipes, and `$(...)` substitutions):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "ithildin hook pre-tool-use"
          }
        ]
      }
    ]
  }
}
```

See [`examples/hooks/claude-settings.json`](examples/hooks/claude-settings.json) and [`examples/hooks/pre-tool-use.sh`](examples/hooks/pre-tool-use.sh).

- Accepts Claude Code (`tool_input.command`), Antigravity (`tool_input.CommandLine`), or flat (`{"command": "..."}`) stdin JSON (honoring `cwd`/`Cwd` when `--dir` is not explicitly set), or `--command "..."`.
- Silently exits `0` in repositories without `.ithildin/` or on non-shell tools, so it is safe to enable globally.
- Exits `2` and emits `{"decision":"block","reason":"..."}` on stdout (plus linked runbook commands on stderr) whenever a guardrail (or the default high-impact policy `policy.default_on_impact`: `OUTAGE: warn`, `CRITICAL: block`) returns `BLOCK` (or `WARN` when `--strict` is set).
- **Limitations:** Static shell parsing is best-effort — it cannot evaluate runtime shell variables, `xargs`, or arbitrary scripts (`python -c`, custom binaries). Use OS/RBAC permissions alongside `ithildin` for hard security boundaries.

---

## Writing a Collector Plugin

Any executable named `ithildin-collector-<type>` in `.ithildin/plugins/` or `$PATH` is automatically discovered and invoked concurrently by `ithildin discover`:

- **stdin:** `PluginRequest` JSON (`apiVersion`, `name`, `type`, `root_dir`, `target`).
- **stdout:** `GraphFragment` JSON (`collector`, `collected_at`, `entities`, `edges`, `warnings`) matching [`spec/v1/fragment.schema.json`](spec/v1/fragment.schema.json).

No recompilation or fork of `ithildin` is required — write collectors in Go, Python, Bash, or TypeScript.

### Formal JSON Schemas (`spec/v1/`)

- [`spec/v1/schema.json`](spec/v1/schema.json) — `IntentDocument` (`.ithildin/intent/*.yaml`)
- [`spec/v1/config.schema.json`](spec/v1/config.schema.json) — `Config` (`.ithildin/config.yaml`)
- [`spec/v1/fragment.schema.json`](spec/v1/fragment.schema.json) — `GraphFragment` (external collector stdout)

---

## Design Choices & Security Model

- **Zero-daemon, Git-native:** No database, background agent, or operator — everything runs from one static Go binary against `.ithildin/`.
- **Reuses existing CLI auth:** Built-in `kubernetes`, `proxmox`, `libvirt`, `linux-host`, and `docker` collectors intentionally shell out to read-only `kubectl`, `ssh`, `virsh`, and `docker` commands rather than bundling heavy vendor SDKs. Credentials stay in your existing `~/.kube/config` and SSH agent.
- **Secret hygiene enforced at validation time:** `ithildin validate` rejects plaintext attributes matching secret key patterns (`password`, `secret`, `token`, `api_key`, `private_key`, etc.) unless referenced via `${ENV_VAR}` / `env:VAR`.
- **Safe shell interpolation:** `linux-host` sanitizes systemd unit names and mount paths (rejecting traversal/shell metacharacters) and quotes remote command arguments.

---

## License

MIT
