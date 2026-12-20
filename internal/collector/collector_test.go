package collector

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/eruallhigh/ithildin/internal/model"
)

func TestGitRepoCollector(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/myservice\n\ngo 1.23\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte("services:\n  redis:\n    image: redis:alpine\n"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "k8s"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "k8s", "app.yaml"), []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\n"), 0o644)

	col := NewGitRepoCollector("repo", dir)
	frag, err := col.Collect(context.Background(), nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if len(frag.Entities) != 3 {
		t.Fatalf("expected 3 discovered code units, got %d: %+v", len(frag.Entities), frag.Entities)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("invalid fragment: %v", errs)
	}
}

func TestGitRepoCollectorComposeDependsOnAndVolumes(t *testing.T) {
	dir := t.TempDir()
	compose := `services:
  web:
    image: myapp:1.0
    ports:
      - "8080:8080"
    depends_on:
      - db
      - cache
    volumes:
      - ./src:/app
      - uploads:/data/uploads
  worker:
    image: myapp-worker:1.0
    depends_on:
      db:
        condition: service_healthy
    volumes:
      - type: volume
        source: uploads
        target: /data/uploads
  db:
    image: postgres:16
    volumes:
      - pgdata:/var/lib/postgresql/data
  cache:
    image: redis:7
volumes:
  pgdata: {}
  uploads: {}
`
	if err := os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte(compose), 0o644); err != nil {
		t.Fatalf("write compose.yaml: %v", err)
	}

	col := NewGitRepoCollector("repo", dir)
	frag, err := col.Collect(context.Background(), nil)
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("invalid fragment: %v", errs)
	}
	hasEntity := func(id string) bool {
		for _, e := range frag.Entities {
			if e.ID == id {
				return true
			}
		}
		return false
	}
	hasEdge := func(from string, typ model.EdgeKind, to string) bool {
		for _, e := range frag.Edges {
			if e.From == from && e.Kind == typ && e.To == to {
				return true
			}
		}
		return false
	}
	for _, id := range []string{"code:compose:web", "code:compose:worker", "code:compose:db", "code:compose:cache", "storage:compose:pgdata", "storage:compose:uploads"} {
		if !hasEntity(id) {
			t.Errorf("expected entity %q, got %+v", id, frag.Entities)
		}
	}
	wantEdges := []model.Edge{
		{From: "code:compose:web", Kind: model.EdgeDependsOn, To: "code:compose:db"},
		{From: "code:compose:web", Kind: model.EdgeDependsOn, To: "code:compose:cache"},
		{From: "code:compose:worker", Kind: model.EdgeDependsOn, To: "code:compose:db"},
		{From: "code:compose:web", Kind: model.EdgeMounts, To: "storage:compose:uploads"},
		{From: "code:compose:worker", Kind: model.EdgeMounts, To: "storage:compose:uploads"},
		{From: "code:compose:db", Kind: model.EdgeMounts, To: "storage:compose:pgdata"},
	}
	for _, w := range wantEdges {
		if !hasEdge(w.From, w.Kind, w.To) {
			t.Errorf("expected edge %s -[%s]-> %s; got edges: %+v", w.From, w.Kind, w.To, frag.Edges)
		}
	}
}

func TestExternalPluginCollector(t *testing.T) {
	dir := t.TempDir()
	pluginDir := filepath.Join(dir, ".ithildin", "plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}
	script := `#!/bin/sh
cat >/dev/null
cat <<'EOF'
{
  "collector": "demo-plugin",
  "collected_at": "2026-12-19T12:00:00Z",
  "entities": [
    {"id": "host:ext-1", "kind": "host", "name": "External Host", "status": "healthy", "addresses": ["192.0.2.10"]}
  ]
}
EOF
`
	binPath := filepath.Join(pluginDir, "ithildin-collector-demo")
	if err := os.WriteFile(binPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write plugin failed: %v", err)
	}

	cfg := &model.Config{
		APIVersion: model.SchemaVersion,
		Project:    model.ProjectMeta{Name: "plugin-test"},
		Collectors: []model.CollectorConfig{
			{Name: "demo-plugin", Type: "demo", Enabled: true},
		},
	}

	state, errs := RunAll(context.Background(), cfg, dir, "")
	if len(errs) != 0 {
		t.Fatalf("RunAll returned errors: %v", errs)
	}
	if len(state.Fragments) != 1 || len(state.Fragments[0].Entities) != 1 {
		t.Fatalf("unexpected state: %+v", state)
	}
	if state.Fragments[0].Entities[0].ID != "host:ext-1" {
		t.Fatalf("expected host:ext-1, got %s", state.Fragments[0].Entities[0].ID)
	}
}

func TestExampleTerraformStatePlugin(t *testing.T) {
	pluginPath, err := filepath.Abs(filepath.Join("..", "..", "examples", "plugins", "ithildin-collector-terraform-state"))
	if err != nil {
		t.Fatalf("abs path failed: %v", err)
	}
	dir := t.TempDir()
	tfState := `{
  "version": 4,
  "resources": [
    {
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "main",
      "instances": [{"attributes": {"id": "db-1", "name": "main-db", "endpoint": "main.db.internal:5432", "password": "MUST_NOT_LEAK"}}]
    },
    {
      "mode": "managed",
      "type": "aws_instance",
      "name": "app",
      "instances": [{"attributes": {"id": "i-123", "private_ip": "10.0.1.5"}, "dependencies": ["aws_db_instance.main"]}]
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(tfState), 0o644); err != nil {
		t.Fatalf("write tfstate failed: %v", err)
	}
	col := NewExternalPluginCollector("tf", "terraform-state", dir, pluginPath)
	frag, err := col.Collect(context.Background(), map[string]any{"path": "terraform.tfstate"})
	if err != nil {
		t.Fatalf("terraform-state plugin failed: %v", err)
	}
	if len(frag.Entities) != 2 || len(frag.Edges) != 1 {
		t.Fatalf("expected 2 entities and 1 depends_on edge, got entities=%+v edges=%+v", frag.Entities, frag.Edges)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("invalid fragment from terraform-state plugin: %v", errs)
	}
}
