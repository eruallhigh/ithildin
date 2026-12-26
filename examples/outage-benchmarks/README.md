# Outage Benchmark Suite (10 Real-World PR Outages)

Static IaC linters (`tflint`, `checkov`, `trivy`) check **syntax and security posture**, not **operational blast radius**. Every fixture below represents a real production outage pattern that passes security linters cleanly — and is caught **zero-config** by `ithildin` before merge.

| # | Scenario | Static Linters | `ithildin` Command |
|---|---|---|---|
| 01 | Destroy-first AWS Security Group replacement cascading through RDS → ECS → Route53 | PASS | `ithildin plan-impact 01-destroy-first-sg/tfplan.json --format markdown` |
| 02 | Deleting `aws_iam_role_policy_attachment` wired via inverse-attachment to ECS task role | PASS | `ithildin plan-impact 02-iam-policy-detach-ecs/tfplan.json --format markdown` |
| 03 | Cross-module `module.vpc` subnet recreation traced into `module.eks` | PASS | `ithildin plan-impact 03-cross-module-subnet-replace/tfplan.json --format markdown` |
| 04 | Single-AZ RDS `instance_class` resize triggering reboot outage | PASS | `ithildin plan-impact 04-rds-single-az-disruptive-update/tfplan.json --format markdown` |
| 05 | Destroy-first `aws_lb_listener` replacement dropping Route53 → ALB edge | PASS | `ithildin plan-impact 05-alb-listener-drop/tfplan.json --format markdown` |
| 06 | Deleting `aws_kms_key` transit node referenced by encrypted database & billing API | PASS | `ithildin plan-impact 06-kms-key-delete-storage/tfplan.json --format markdown` |
| 07 | Multi-state split-plan ElastiCache deletion bridged via `terraform_remote_state` | PASS | `ithildin plan-impact 07-multi-state-redis-delete/data-tfplan.json 07-multi-state-redis-delete/app-tfplan.json` |
| 08 | K8s pod label refactor breaking `Service` selector behind `Ingress` (0 endpoints) | PASS | `ithildin k8s-impact 08-k8s-broken-service-selector/base.yaml 08-k8s-broken-service-selector/head.yaml` |
| 09 | K8s `Secret` rename leaving `Deployment` referencing deleted secret | PASS | `ithildin k8s-impact 09-k8s-deleted-secret-mount/base.yaml 09-k8s-deleted-secret-mount/head.yaml` |
| 10 | K8s `Service` port rename breaking `Ingress` HTTP backend port reference | PASS | `ithildin k8s-impact 10-k8s-ingress-port-mismatch/base.yaml 10-k8s-ingress-port-mismatch/head.yaml` |

All 10 benchmarks are verified continuously in CI by [`internal/cli/benchmarks_test.go`](../../internal/cli/benchmarks_test.go).
