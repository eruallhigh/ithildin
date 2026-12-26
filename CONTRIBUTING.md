# Contributing to ithildin

Thanks for contributing to **ithildin**!

## Development Setup

Requirements: Go **1.23+** (only external dependency is `gopkg.in/yaml.v3`).

```bash
go vet ./...
go test -race -cover -count=1 ./...
make build
```

## High-Impact Contribution Areas

1. **Terraform / OpenTofu resource mappings:** Expand `tfResourceMap` in [`internal/collector/terraform.go`](internal/collector/terraform.go) with tests in [`internal/collector/terraform_test.go`](internal/collector/terraform_test.go).
2. **Kubernetes diff checks:** Extend [`internal/k8simpact/`](internal/k8simpact/) for Gateway API policies, NetworkPolicies, or CRD edge wiring.
3. **Outage benchmarks:** Add new real-world anonymized postmortem scenarios to [`examples/outage-benchmarks/`](examples/outage-benchmarks/) and assert them in [`internal/cli/benchmarks_test.go`](internal/cli/benchmarks_test.go).
4. **External collector plugins:** Any executable named `ithildin-collector-<type>` emitting a `GraphFragment` matching [`spec/v1/fragment.schema.json`](spec/v1/fragment.schema.json) works without modifying core `ithildin`.

## Conventions

- Keep `go.mod` dependency-light (prefer Go stdlib + `gopkg.in/yaml.v3`).
- Never store or print secret values (`password`, `token`, `data`/`stringData` values).
- Run `gofmt -l .`, `go vet ./...`, and `go test -race -count=1 ./...` before opening a PR.
