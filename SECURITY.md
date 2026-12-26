# Security Policy

## Supported Versions

Only the latest minor/patch release line receives security fixes:

| Version | Supported |
| --- | --- |
| `v1.x` | Yes |
| `< v1.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub's **Private Vulnerability Reporting** on this repository (`Security` tab → `Report a vulnerability`).

Include as much of the following as you can:

- A clear description of the issue and its potential impact.
- Steps to reproduce or a minimal fixture / `tfplan.json` / Kubernetes manifest (with secrets redacted).
- The `ithildin` version (`ithildin version`), OS, and invocation mode (CLI, GitHub Action, MCP server, or `hook pre-tool-use`).

## Response Expectations

- We aim to acknowledge reports within **3 business days**.
- Confirmed vulnerabilities will be patched in a new `v1.x` release along with a security advisory.

## Security Model Notes

- `ithildin` is a single static Go binary with zero daemon and only one runtime dependency (`gopkg.in/yaml.v3`).
- `ithildin k8s-impact` records only Secret key names and never values; Terraform collectors use a strict non-secret attribute whitelist.
- When running against untrusted repositories, pass `--no-local-plugins` to `ithildin discover` and `--no-hooks` to `ithildin publish`.
- `ithildin hook pre-tool-use` uses best-effort static shell parsing and should always be paired with proper OS/RBAC boundaries.
