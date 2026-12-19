package exporter

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

func sampleGraph() *graph.MergedGraph {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "host:hv-1", Kind: model.KindHost, Name: "Hypervisor 1", Layer: "compute", Criticality: model.CriticalityCritical, Addresses: []string{"10.0.0.10"}},
			{ID: "compute:vm-1", Kind: model.KindCompute, Name: "App VM (prod)", Layer: "compute"},
			{ID: "wl:api", Kind: model.KindWorkload, Name: "API Service", Layer: "platform", Criticality: model.CriticalityCritical},
		},
		Edges: []model.Edge{
			{From: "host:hv-1", To: "compute:vm-1", Kind: model.EdgeHosts},
			{From: "wl:api", To: "compute:vm-1", Kind: model.EdgeRunsOn},
		},
	}
	return graph.Reconcile(intent, nil)
}

func TestExportLikeC4_ValidStructure(t *testing.T) {
	out := ExportLikeC4(sampleGraph(), "demo")
	if strings.Count(out, "{") != strings.Count(out, "}") {
		t.Fatalf("unbalanced braces in LikeC4 output:\n%s", out)
	}
	for _, want := range []string{"specification {", "model {", "views {", "host_hv_1 = host", "compute_vm_1 = compute", "#spof", "view index", "exclude element.kind = code_unit", "view infrastructure", "view services", "view code"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected LikeC4 output to contain %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "shape component") {
		t.Errorf("LikeC4 does not support 'shape component' — must use valid shape (e.g. rectangle)")
	}
}

func TestExportMermaidAndMarkdown(t *testing.T) {
	g := sampleGraph()
	m := ExportMermaid(g, "demo")
	if !strings.HasPrefix(m, "flowchart TB\n") || !strings.Contains(m, "n_host_hv_1") {
		t.Fatalf("unexpected mermaid output:\n%s", m)
	}
	md := ExportMarkdown(g, "demo")
	for _, want := range []string{"# demo — Architecture & Operations", "```mermaid", "## Entity Inventory", "## Automated Single Points of Failure"} {
		if !strings.Contains(md, want) {
			t.Errorf("expected markdown to contain %q\n%s", want, md)
		}
	}
}

func TestExportHTMLAgentGuideAndPublish(t *testing.T) {
	g := sampleGraph()
	htmlOut := ExportHTML(g, "demo")
	for _, want := range []string{"<!DOCTYPE html>", "<title>demo — ithildin Topology Map</title>", "const DATA =", "host:hv-1"} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("expected HTML output to contain %q", want)
		}
	}

	guide := ExportAgentGuide(g, "demo")
	if !strings.Contains(guide, "Agent Architecture Guide — demo") || !strings.Contains(guide, "ithildin preflight") {
		t.Fatalf("unexpected agent guide:\n%s", guide)
	}

	dir := t.TempDir()
	marker := filepath.Join(dir, "hook.ran")
	cfg := &model.Config{
		APIVersion: model.SchemaVersion,
		Project:    model.ProjectMeta{Name: "demo"},
		Publishers: []model.PublisherConfig{
			{Name: "md", Format: "markdown", Output: "docs/ARCH.md", PostHook: []string{"sh", "-c", "echo ok > " + marker}},
			{Name: "c4", Format: "likec4", Output: "docs/arch.c4"},
			{Name: "html", Format: "html", Output: "docs/map.html"},
		},
	}
	res, err := Publish(context.Background(), cfg, g, dir, true)
	if err != nil {
		t.Fatalf("Publish failed: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("expected 3 publish results, got %d", len(res))
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("expected post_hook marker file to exist: %v", err)
	}
}

func TestExporterCollisionFreeIdentsAndMarkdownEscaping(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "svc:a-b", Kind: model.KindWorkload, Name: "dash", Layer: "platform"},
			{ID: "svc:a_b", Kind: model.KindWorkload, Name: "underscore", Layer: "platform"},
			{ID: "svc:a.b", Kind: model.KindWorkload, Name: "dot | pipe\nline2", Layer: "platform"},
		},
	}
	g := graph.Reconcile(intent, nil)
	c4 := ExportLikeC4(g, "collision")
	if strings.Contains(c4, "svc_a_b =") {
		t.Fatalf("expected colliding IDs to get unique hash suffixes in LikeC4, got:\n%s", c4)
	}
	mm := ExportMermaid(g, "collision")
	if strings.Contains(mm, "n_svc_a_b[") {
		t.Fatalf("expected colliding IDs to get unique hash suffixes in Mermaid, got:\n%s", mm)
	}
	md := ExportMarkdown(g, "collision")
	if !strings.Contains(md, `dot \| pipe line2`) {
		t.Fatalf("expected pipe and newline escaped in Markdown table, got:\n%s", md)
	}
}
