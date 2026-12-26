package planimpact

import (
	"strings"
	"testing"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

const sampleTFPlanReplaceDB = `{
  "format_version": "1.2",
  "prior_state": {
    "values": {
      "root_module": {
        "resources": [
          {
            "address": "aws_db_instance.main",
            "mode": "managed",
            "type": "aws_db_instance",
            "name": "main",
            "values": {
              "id": "db-main",
              "identifier": "prod-db",
              "endpoint": "prod-db.internal:5432",
              "engine": "postgres",
              "password": "MUST_NOT_LEAK"
            }
          },
          {
            "address": "aws_ecs_service.api",
            "mode": "managed",
            "type": "aws_ecs_service",
            "name": "api",
            "values": {
              "id": "svc-api",
              "name": "payments-api"
            },
            "depends_on": ["aws_db_instance.main"]
          },
          {
            "address": "aws_route53_record.app",
            "mode": "managed",
            "type": "aws_route53_record",
            "name": "app",
            "values": {
              "id": "Z123_api.example.com_A",
              "fqdn": "api.example.com"
            },
            "depends_on": ["aws_ecs_service.api"]
          }
        ]
      }
    }
  },
  "resource_changes": [
    {
      "address": "aws_db_instance.main",
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "main",
      "change": {
        "actions": ["delete", "create"]
      }
    },
    {
      "address": "aws_s3_bucket.logs",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "logs",
      "change": {
        "actions": ["create"]
      }
    },
    {
      "address": "aws_iam_role_policy_attachment.extra",
      "mode": "managed",
      "type": "aws_iam_role_policy_attachment",
      "name": "extra",
      "change": {
        "actions": ["update"]
      }
    },
    {
      "address": "aws_ecs_service.api",
      "mode": "managed",
      "type": "aws_ecs_service",
      "name": "api",
      "change": {
        "actions": ["no-op"]
      }
    }
  ]
}`

func TestAnalyzeTerraformPlanStandalone(t *testing.T) {
	rep, err := AnalyzeTerraformPlan(nil, []byte(sampleTFPlanReplaceDB))
	if err != nil {
		t.Fatalf("AnalyzeTerraformPlan failed: %v", err)
	}
	if rep.SourceMode != "plan-only" {
		t.Errorf("expected source_mode plan-only, got %q", rep.SourceMode)
	}
	if rep.Summary.Replaces != 1 || rep.Summary.Creates != 1 || rep.Summary.Updates != 1 || rep.Summary.NoOps != 1 {
		t.Errorf("unexpected summary counts: %+v", rep.Summary)
	}
	if rep.Summary.Analyzed != 1 || rep.Summary.Unmapped != 1 {
		t.Errorf("expected analyzed=1 unmapped=1, got %+v", rep.Summary)
	}
	if rep.Decision != "WARN" {
		t.Errorf("expected WARN on unprotected DB replace causing OUTAGE, got %q (severity=%s)", rep.Decision, rep.OverallSeverity)
	}
	if rep.OverallSeverity != model.ImpactOutage {
		t.Errorf("expected OUTAGE severity, got %s", rep.OverallSeverity)
	}
	if rep.Summary.TotalOutages != 2 {
		t.Errorf("expected 2 transitive outages (api + route), got %d", rep.Summary.TotalOutages)
	}
	if ShouldFail(rep, "block") || !ShouldFail(rep, "warn") || ShouldFail(rep, "none") {
		t.Errorf("ShouldFail returned unexpected results for WARN report")
	}

	md := FormatMarkdown(rep)
	if !strings.Contains(md, StickyCommentMarker) || !strings.Contains(md, "⚠️ WARN") || !strings.Contains(md, "aws_db_instance.main") {
		t.Errorf("unexpected markdown output:\n%s", md)
	}
	if strings.Contains(md, "MUST_NOT_LEAK") {
		t.Errorf("secret leaked into markdown output")
	}

	txt := FormatText(rep)
	if !strings.Contains(txt, "Plan Impact: WARN") || !strings.Contains(txt, "aws_db_instance.main") {
		t.Errorf("unexpected text output:\n%s", txt)
	}
}

func TestAnalyzeTerraformPlanCrossLayerWithProjectGuardrail(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{
				ID:          "database:tf:aws_db_instance/main",
				Kind:        model.KindDatabase,
				Name:        "prod-db",
				Layer:       "data",
				Status:      model.StatusHealthy,
				Criticality: model.CriticalityCritical,
				Attributes:  map[string]any{"terraform_address": "aws_db_instance.main"},
			},
			{
				ID:          "workload:prod/checkout",
				Kind:        model.KindWorkload,
				Name:        "checkout",
				Layer:       "platform",
				Status:      model.StatusHealthy,
				Criticality: model.CriticalityCritical,
			},
		},
		Edges: []model.Edge{
			{From: "workload:prod/checkout", To: "database:tf:aws_db_instance/main", Kind: model.EdgeDependsOn},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:no-db-destroy",
				Name:      "Protect production database",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"database:tf:aws_db_instance/main"}},
				Actions:   []string{"delete"},
				Message:   "Take a final RDS snapshot and open a maintenance window before replacing prod-db.",
				RunbookID: "rb:rds-replace",
			},
		},
		Runbooks: []model.Runbook{
			{
				ID:       "rb:rds-replace",
				Name:     "Safe RDS Replacement",
				Commands: []string{"aws rds create-db-snapshot --db-instance-identifier prod-db"},
			},
		},
	}
	baseGraph := graph.Reconcile(intent, nil)

	rep, err := AnalyzeTerraformPlan(baseGraph, []byte(sampleTFPlanReplaceDB))
	if err != nil {
		t.Fatalf("AnalyzeTerraformPlan failed: %v", err)
	}
	if rep.SourceMode != "project" {
		t.Errorf("expected source_mode project, got %q", rep.SourceMode)
	}
	if rep.Decision != "BLOCK" || len(rep.Changes) != 1 {
		t.Fatalf("expected 1 BLOCK change, got decision=%s changes=%+v", rep.Decision, rep.Changes)
	}
	ch := rep.Changes[0]
	foundCheckout := false
	for _, o := range ch.Outages {
		if o.EntityID == "workload:prod/checkout" {
			foundCheckout = true
		}
	}
	if !foundCheckout {
		t.Errorf("expected cross-layer outage on workload:prod/checkout, got outages=%+v", ch.Outages)
	}
	if len(ch.Guardrails) == 0 || ch.Guardrails[0].GuardrailID != "gr:no-db-destroy" {
		t.Errorf("expected guardrail gr:no-db-destroy, got %+v", ch.Guardrails)
	}
	if len(ch.Runbooks) == 0 || ch.Runbooks[0].ID != "rb:rds-replace" {
		t.Errorf("expected runbook rb:rds-replace, got %+v", ch.Runbooks)
	}
}

func TestAnalyzeTerraformPlanImplicitConfigurationReferences(t *testing.T) {
	// No depends_on in prior_state; dependency comes purely from configuration.root_module expressions.references.
	plan := `{
  "format_version": "1.2",
  "prior_state": {
    "values": {
      "root_module": {
        "resources": [
          {"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "values": {"id": "db-1", "identifier": "prod-db"}},
          {"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api", "values": {"id": "svc-1", "name": "payments-api"}},
          {"address": "aws_route53_record.app", "mode": "managed", "type": "aws_route53_record", "name": "app", "values": {"id": "r-1", "fqdn": "api.example.com"}}
        ]
      }
    }
  },
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_ecs_service.api",
          "mode": "managed",
          "type": "aws_ecs_service",
          "name": "api",
          "expressions": {
            "env": {"references": ["aws_db_instance.main.endpoint", "var.region"]}
          }
        },
        {
          "address": "aws_route53_record.app",
          "mode": "managed",
          "type": "aws_route53_record",
          "name": "app",
          "expressions": {
            "records": {"references": ["aws_ecs_service.api.id"]}
          }
        }
      ]
    }
  },
  "resource_changes": [
    {"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "change": {"actions": ["delete"]}}
  ]
}`
	rep, err := AnalyzeTerraformPlan(nil, []byte(plan))
	if err != nil {
		t.Fatalf("AnalyzeTerraformPlan failed: %v", err)
	}
	if rep.Summary.TotalOutages != 2 || rep.Decision != "WARN" {
		t.Fatalf("expected 2 outages via implicit configuration refs (api + route) and WARN, got summary=%+v decision=%s", rep.Summary, rep.Decision)
	}
}

func TestAnalyzeTerraformPlanBenignTagsAndCreateBeforeDestroy(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "prior_state": {
    "values": {
      "root_module": {
        "resources": [
          {"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api", "values": {"id": "svc-1", "name": "api"}},
          {"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "values": {"id": "db-1", "identifier": "prod-db", "multi_az": false}},
          {"address": "aws_route53_record.app", "mode": "managed", "type": "aws_route53_record", "name": "app", "values": {"id": "r-1", "fqdn": "api.example.com"}, "depends_on": ["aws_ecs_service.api"]},
          {"address": "aws_s3_bucket.assets", "mode": "managed", "type": "aws_s3_bucket", "name": "assets", "values": {"id": "b-1", "bucket": "assets"}}
        ]
      }
    }
  },
  "resource_changes": [
    {
      "address": "aws_s3_bucket.assets",
      "mode": "managed",
      "type": "aws_s3_bucket",
      "name": "assets",
      "change": {
        "actions": ["update"],
        "before": {"bucket": "assets", "tags": {"env": "prod"}},
        "after": {"bucket": "assets", "tags": {"env": "prod", "team": "platform"}}
      }
    },
    {
      "address": "aws_ecs_service.api",
      "mode": "managed",
      "type": "aws_ecs_service",
      "name": "api",
      "change": {
        "actions": ["create", "delete"]
      }
    },
    {
      "address": "aws_db_instance.main",
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "main",
      "change": {
        "actions": ["update"],
        "before": {"identifier": "prod-db", "instance_class": "db.t3.medium"},
        "after": {"identifier": "prod-db", "instance_class": "db.r6g.large"}
      }
    }
  ]
}`
	rep, err := AnalyzeTerraformPlan(nil, []byte(plan))
	if err != nil {
		t.Fatalf("AnalyzeTerraformPlan failed: %v", err)
	}
	if rep.Summary.BenignUpdates != 1 {
		t.Fatalf("expected 1 benign tags-only update, got %+v", rep.Summary)
	}
	byAddr := make(map[string]ResourceImpact)
	for _, ch := range rep.Changes {
		byAddr[ch.Address] = ch
	}
	if !byAddr["aws_s3_bucket.assets"].Benign || byAddr["aws_s3_bucket.assets"].Decision != "PASS" {
		t.Errorf("expected benign PASS on tags-only S3 update, got %+v", byAddr["aws_s3_bucket.assets"])
	}
	if byAddr["aws_ecs_service.api"].ReplaceOrder != "create-before-destroy" || byAddr["aws_ecs_service.api"].MappedAction != "modify" {
		t.Errorf("expected stateless create-before-destroy -> modify, got %+v", byAddr["aws_ecs_service.api"])
	}
	if byAddr["aws_db_instance.main"].MappedAction != "reboot" {
		t.Errorf("expected single-AZ RDS instance_class resize -> reboot, got %+v", byAddr["aws_db_instance.main"])
	}
}

func TestAnalyzeTerraformPlanTransitAndInverseAttachment(t *testing.T) {
	plan := `{
  "format_version": "1.2",
  "prior_state": {
    "values": {
      "root_module": {
        "resources": [
          {"address": "aws_security_group.db", "mode": "managed", "type": "aws_security_group", "name": "db", "values": {"id": "sg-1"}},
          {"address": "aws_security_group_rule.db_ingress", "mode": "managed", "type": "aws_security_group_rule", "name": "db_ingress", "values": {"id": "sgr-1"}, "depends_on": ["aws_security_group.db"]},
          {"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "values": {"id": "db-1", "identifier": "prod-db"}, "depends_on": ["aws_security_group.db"]},
          {"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api", "values": {"id": "svc-1", "name": "api"}, "depends_on": ["aws_db_instance.main"]}
        ]
      }
    }
  },
  "resource_changes": [
    {"address": "aws_security_group.db", "mode": "managed", "type": "aws_security_group", "name": "db", "change": {"actions": ["delete", "create"]}},
    {"address": "aws_security_group_rule.db_ingress", "mode": "managed", "type": "aws_security_group_rule", "name": "db_ingress", "change": {"actions": ["delete"]}}
  ]
}`
	rep, err := AnalyzeTerraformPlan(nil, []byte(plan))
	if err != nil {
		t.Fatalf("AnalyzeTerraformPlan failed: %v", err)
	}
	if rep.Summary.Analyzed != 2 || rep.Summary.TotalOutages < 2 {
		t.Fatalf("expected both SG and SG rule analyzed via transit + inverse attachment with >=2 outages, got summary=%+v changes=%+v", rep.Summary, rep.Changes)
	}
	md := FormatMarkdown(rep)
	if !strings.Contains(md, "```mermaid") || !strings.Contains(md, "flowchart LR") {
		t.Errorf("expected mermaid blast-radius diagram in markdown:\n%s", md)
	}
	sarif, err := FormatSARIF(rep)
	if err != nil || !strings.Contains(string(sarif), `"version": "2.1.0"`) {
		t.Errorf("expected valid SARIF 2.1.0, err=%v out=%s", err, string(sarif))
	}
	ann := FormatGitHubAnnotations(rep)
	if !strings.Contains(ann, "::error file=tfplan.json,line=1,title=ithildin BLOCK (CRITICAL)") {
		t.Errorf("expected GitHub Actions error annotation with file/line for CRITICAL SG/rule outage, got %q", ann)
	}
}

func TestAnalyzeTerraformPlanWithoutPriorState(t *testing.T) {
	// Redacted Terraform plan with NO prior_state — only configuration + resource_changes[].change.before.
	plan := `{
  "format_version": "1.2",
  "configuration": {
    "root_module": {
      "resources": [
        {
          "address": "aws_ecs_service.api",
          "mode": "managed",
          "type": "aws_ecs_service",
          "name": "api",
          "expressions": {"env": {"references": ["aws_db_instance.main.endpoint"]}}
        }
      ]
    }
  },
  "resource_changes": [
    {
      "address": "aws_db_instance.main",
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "main",
      "change": {
        "actions": ["delete"],
        "before": {"id": "db-1", "identifier": "prod-db", "password": "MUST_NOT_LEAK"}
      }
    },
    {
      "address": "aws_ecs_service.api",
      "mode": "managed",
      "type": "aws_ecs_service",
      "name": "api",
      "change": {
        "actions": ["no-op"],
        "before": {"id": "svc-1", "name": "api"}
      }
    }
  ]
}`
	rep, err := AnalyzeTerraformPlansWithSource(nil, [][]byte{[]byte(plan)}, "/home/mikel/ithildin", "/home/mikel/ithildin/examples/outage-benchmarks/01-destroy-first-sg/tfplan.json")
	if err != nil {
		t.Fatalf("AnalyzeTerraformPlansWithSource failed: %v", err)
	}
	if rep.Summary.TotalOutages != 1 || rep.Decision != "WARN" {
		t.Fatalf("expected 1 outage detected without prior_state, got summary=%+v decision=%s changes=%+v", rep.Summary, rep.Decision, rep.Changes)
	}
	sarif, err := FormatSARIF(rep)
	if err != nil {
		t.Fatalf("FormatSARIF failed: %v", err)
	}
	s := string(sarif)
	if strings.Contains(s, "home/mikel") || strings.Contains(s, "MUST_NOT_LEAK") {
		t.Fatalf("SARIF leaked absolute path or secret:\n%s", s)
	}
	if !strings.Contains(s, `"uri": "examples/outage-benchmarks/01-destroy-first-sg/tfplan.json"`) {
		t.Fatalf("expected clean repo-relative URI in SARIF, got:\n%s", s)
	}
}
