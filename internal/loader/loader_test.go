package loader

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/eruallhigh/ithildin/internal/model"
)

func TestInitAndLoadProject(t *testing.T) {
	dir := t.TempDir()
	if err := InitProject(dir, "demo-stack"); err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}

	sub := filepath.Join(dir, "nested", "subdir")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir failed: %v", err)
	}

	proj, err := LoadProject(sub, true)
	if err != nil {
		t.Fatalf("LoadProject(walkUp=true) failed: %v", err)
	}
	if proj.Config.Project.Name != "demo-stack" {
		t.Fatalf("expected project name demo-stack, got %q", proj.Config.Project.Name)
	}
	if len(proj.Intent.Entities) != 3 {
		t.Fatalf("expected 3 scaffolded entities, got %d", len(proj.Intent.Entities))
	}
	if errs := model.ValidateIntent(proj.Intent); len(errs) != 0 {
		t.Fatalf("scaffolded intent should validate cleanly, got: %v", errs)
	}

	obs := &model.ObservedState{
		CollectedAt: "2026-12-19T12:00:00Z",
		Fragments: []model.GraphFragment{
			{
				Collector:   "test",
				CollectedAt: "2026-12-19T12:00:00Z",
				Entities:    []model.Entity{{ID: "host:app-1", Kind: model.KindHost, Name: "Primary App Host", Status: model.StatusHealthy}},
			},
		},
	}
	if err := SaveObserved(proj.MetaDir, obs); err != nil {
		t.Fatalf("SaveObserved failed: %v", err)
	}
	reloaded, err := LoadProject(dir, false)
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if reloaded.Observed == nil || len(reloaded.Observed.Fragments) != 1 {
		t.Fatalf("expected 1 observed fragment after reload")
	}
}

func TestStrictYAMLRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	if err := InitProject(dir, "strict-demo"); err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}
	typoFile := filepath.Join(dir, ".ithildin", "intent", "typo.yaml")
	content := "apiVersion: ithildin/v1\nentities:\n  - id: host:t\n    kind: host\n    name: T\n    critcality: critical\n"
	if err := os.WriteFile(typoFile, []byte(content), 0o644); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	if _, err := LoadProject(dir, false); err == nil {
		t.Fatal("expected LoadProject to reject unknown YAML field 'critcality'")
	}
}

func TestAdoptObserved(t *testing.T) {
	dir := t.TempDir()
	if err := InitProject(dir, "adopt-demo"); err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}
	proj, err := LoadProject(dir, false)
	if err != nil {
		t.Fatalf("LoadProject failed: %v", err)
	}
	obs := &model.ObservedState{
		APIVersion:  model.SchemaVersion,
		CollectedAt: "2026-12-19T12:00:00Z",
		Fragments: []model.GraphFragment{{
			Collector:   "k8s",
			CollectedAt: "2026-12-19T12:00:00Z",
			Entities: []model.Entity{
				{ID: "host:app-1", Kind: model.KindHost, Name: "Primary App Host", Status: model.StatusHealthy}, // already declared
				{ID: "compute:node-a", Kind: model.KindCompute, Name: "node-a", Addresses: []string{"10.0.0.50"}, Status: model.StatusHealthy},
				{ID: "code:ignored", Kind: model.KindCodeUnit, Name: "ignored"},
			},
			Edges: []model.Edge{
				{From: "compute:node-a", To: "host:app-1", Kind: model.EdgeDependsOn},
			},
		}},
	}
	res, err := AdoptObserved(proj.MetaDir, proj.Intent, obs, &proj.Config.Drift, "", false)
	if err != nil {
		t.Fatalf("AdoptObserved failed: %v", err)
	}
	if res.AddedEntities != 1 || res.AddedEdges != 1 {
		t.Fatalf("expected 1 adopted entity and 1 edge, got %+v", res)
	}
	// Reloading must validate cleanly (strict YAML included).
	reloaded, err := LoadProject(dir, false)
	if err != nil {
		t.Fatalf("reload after adopt failed: %v", err)
	}
	if errs := model.ValidateIntent(reloaded.Intent); len(errs) != 0 {
		t.Fatalf("adopted intent invalid: %v", errs)
	}
}
