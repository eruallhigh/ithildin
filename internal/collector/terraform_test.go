package collector

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/eruallhigh/ithildin/internal/model"
)

func TestTerraformCollectorStateV4AndEdges(t *testing.T) {
	dir := t.TempDir()
	stateJSON := `{
  "version": 4,
  "resources": [
    {
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "primary",
      "instances": [{
        "attributes": {
          "id": "db-primary-1",
          "identifier": "app-db-primary",
          "endpoint": "primary.db.internal:5432",
          "engine": "postgres",
          "multi_az": true,
          "password": "SUPER_SECRET_MUST_NOT_LEAK"
        }
      }]
    },
    {
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "replica",
      "instances": [{
        "attributes": {
          "id": "db-replica-1",
          "identifier": "app-db-replica",
          "endpoint": "replica.db.internal:5432",
          "replicate_source_db": "db-primary-1"
        },
        "dependencies": ["aws_db_instance.primary"]
      }]
    },
    {
      "mode": "managed",
      "type": "aws_lb",
      "name": "api",
      "instances": [{
        "attributes": {
          "id": "alb-1",
          "name": "api-alb",
          "dns_name": "api-alb.us-east-1.elb.amazonaws.com"
        }
      }]
    },
    {
      "mode": "managed",
      "type": "aws_route53_record",
      "name": "api",
      "instances": [{
        "attributes": {
          "name": "api.example.com",
          "fqdn": "api.example.com"
        },
        "dependencies": ["aws_lb.api"]
      }]
    },
    {
      "mode": "managed",
      "type": "aws_ecs_service",
      "name": "api",
      "instances": [{
        "attributes": {"id": "ecs-api", "name": "api-svc"},
        "dependencies": ["aws_db_instance.primary"]
      }]
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(stateJSON), 0o644); err != nil {
		t.Fatalf("write state failed: %v", err)
	}

	col := NewTerraformCollector("tf-prod", dir, nil)
	frag, err := col.Collect(context.Background(), map[string]any{"path": "terraform.tfstate"})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(frag.Entities) != 5 {
		t.Fatalf("expected 5 entities, got %d: %+v", len(frag.Entities), frag.Entities)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("fragment validation failed (check secret leakage): %v", errs)
	}

	hasEdge := func(from, to string, kind model.EdgeKind) bool {
		for _, e := range frag.Edges {
			if e.From == from && e.To == to && e.Kind == kind {
				return true
			}
		}
		return false
	}
	if !hasEdge("route:tf:aws_route53_record/api", "vip:tf:aws_lb/api", model.EdgeRoutesTo) {
		t.Errorf("expected route53 -> alb routes_to edge, got %+v", frag.Edges)
	}
	if !hasEdge("database:tf:aws_db_instance/primary", "database:tf:aws_db_instance/replica", model.EdgeReplicatesTo) {
		t.Errorf("expected primary -> replica replicates_to edge, got %+v", frag.Edges)
	}
	if !hasEdge("workload:tf:aws_ecs_service/api", "database:tf:aws_db_instance/primary", model.EdgeDependsOn) {
		t.Errorf("expected ecs -> primary depends_on edge, got %+v", frag.Edges)
	}
}

func TestTerraformCollectorShowJSON(t *testing.T) {
	showJSON := `{
  "values": {
    "root_module": {
      "resources": [
        {
          "mode": "managed",
          "type": "google_compute_instance",
          "name": "web",
          "values": {"id": "vm-1", "name": "web-01", "private_ip": "10.0.2.5"}
        }
      ]
    }
  }
}`
	col := NewTerraformCollector("tofu", ".", mockRunner{fn: func(name string, args ...string) ([]byte, error) {
		if name != "tofu" {
			t.Fatalf("expected binary tofu, got %s", name)
		}
		return []byte(showJSON), nil
	}})
	frag, err := col.Collect(context.Background(), map[string]any{"use_cli": true, "binary": "tofu"})
	if err != nil {
		t.Fatalf("Collect(use_cli) failed: %v", err)
	}
	if len(frag.Entities) != 1 || frag.Entities[0].ID != "compute:tf:google_compute_instance/web" {
		t.Fatalf("unexpected entities: %+v", frag.Entities)
	}
}
