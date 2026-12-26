## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (false positive / missed cascade / crash)
- [ ] New Terraform / OpenTofu / Kubernetes resource mapping
- [ ] New outage benchmark (`examples/outage-benchmarks/`)
- [ ] Documentation / CI / packaging
- [ ] Other (please describe)

## Checklist

- [ ] `gofmt -l .` returns no files
- [ ] `go vet ./...` passes
- [ ] `go test -race -count=1 ./...` passes
- [ ] No external Go dependencies added without discussion (`go.mod` stays minimal)
- [ ] No secrets or real infrastructure identifiers included in fixtures/tests
