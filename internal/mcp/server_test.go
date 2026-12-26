package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

func TestMCPServer_ParityAndAllTools(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "host:a", Kind: model.KindHost, Name: "Host A", Layer: "compute", Criticality: model.CriticalityCritical},
			{ID: "wl:web", Kind: model.KindWorkload, Name: "Web", Layer: "platform", Criticality: model.CriticalityHigh},
		},
		Edges: []model.Edge{
			{From: "wl:web", To: "host:a", Kind: model.EdgeRunsOn},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:host-a",
				Name:      "Protect Host A",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"host:a"}},
				Actions:   []string{"reboot"},
				Message:   "Do not reboot without approval.",
			},
		},
	}
	g := graph.Reconcile(intent, nil)
	srv := NewServer("0.1.0-test", g)

	requests := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ithildin_summary","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"ithildin_search","arguments":{"kind":"host"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"ithildin_get_entity","arguments":{"id":"host:a","depth":1}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ithildin_trace","arguments":{"from":"wl:web","to":"host:a"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ithildin_impact","arguments":{"id":"host:a","action":"reboot"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ithildin_spofs","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ithildin_drift","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ithildin_preflight","arguments":{"id":"host:a","action":"reboot"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"unknown_tool","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"resources/read","params":{"uri":"ithildin://summary"}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"ithildin_plan_impact","arguments":{"plan_json":"{\"format_version\":\"1.2\",\"resource_changes\":[]}"}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"ithildin_k8s_impact","arguments":{"base_yaml":"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n","head_yaml":""}}}`,
	}

	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(strings.Join(requests, "\n")+"\n"), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 14 {
		t.Fatalf("expected 14 responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}

	// Verify tool parity in tools/list response (index 1).
	var listResp struct {
		Result struct {
			Tools []toolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list failed: %v", err)
	}
	if len(listResp.Result.Tools) != len(ToolNames) {
		t.Fatalf("expected %d tools, got %d", len(ToolNames), len(listResp.Result.Tools))
	}

	// Verify unknown_tool returned isError: true (index 10).
	if !strings.Contains(lines[10], `"isError":true`) {
		t.Fatalf("expected unknown_tool to return isError:true, got %s", lines[10])
	}
	// Verify preflight blocked host:a reboot (index 9).
	if !strings.Contains(lines[9], "BLOCK") {
		t.Fatalf("expected preflight to BLOCK reboot on host:a, got %s", lines[9])
	}
}

func TestMCPServer_HotReload(t *testing.T) {
	calls := 0
	var currentErr error
	g1 := graph.Reconcile(&model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities:   []model.Entity{{ID: "host:one", Kind: model.KindHost, Name: "One"}},
	}, nil)
	g2 := graph.Reconcile(&model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "host:one", Kind: model.KindHost, Name: "One"},
			{ID: "host:two", Kind: model.KindHost, Name: "Two"},
		},
	}, nil)

	srv := NewServerWithLoader("0.1.0-test", func() (*graph.MergedGraph, error) {
		calls++
		if currentErr != nil {
			return nil, currentErr
		}
		if calls == 1 {
			return g1, nil
		}
		return g2, nil
	})

	var out bytes.Buffer
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ithildin_summary","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ithildin_summary","arguments":{}}}`,
	}, "\n") + "\n"
	if err := srv.Serve(strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if !strings.Contains(lines[0], `\"entity_count\": 1`) || !strings.Contains(lines[1], `\"entity_count\": 2`) {
		t.Fatalf("expected hot reload from 1 -> 2 entities, got:\n%s", out.String())
	}

	// Loader failure must return isError:true without crashing the server.
	currentErr = errors.New("temporary yaml syntax error")
	out.Reset()
	if err := srv.Serve(strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ithildin_summary","arguments":{}}}`+"\n"), &out); err != nil {
		t.Fatalf("Serve crashed on loader error: %v", err)
	}
	if !strings.Contains(out.String(), `"isError":true`) || !strings.Contains(out.String(), "temporary yaml syntax error") {
		t.Fatalf("expected graceful isError response, got: %s", out.String())
	}
}

func TestMCPServer_NotificationAndTypeValidation(t *testing.T) {
	g := graph.Reconcile(&model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities:   []model.Entity{{ID: "host:a", Kind: model.KindHost, Name: "A"}},
	}, nil)
	srv := NewServer("0.1.0-test", g)
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"some/unknown/notification"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ithildin_get_entity","arguments":{"id":"host:a","depth":"2"}}}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses (unknown notification skipped, id:null answered), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"isError":true`) || !strings.Contains(lines[0], "must be an integer") {
		t.Fatalf("expected integer type error for string depth, got %s", lines[0])
	}
	if !strings.Contains(lines[1], `"id":null`) {
		t.Fatalf("expected id:null echoed for explicit null id request, got %s", lines[1])
	}
}

func TestMCPServer_SPOFsIncludeAll(t *testing.T) {
	g := graph.Reconcile(&model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "wl:leaf", Kind: model.KindWorkload, Name: "Leaf"},
			{ID: "route:leaf", Kind: model.KindRoute, Name: "leaf.internal"},
		},
		Edges: []model.Edge{{From: "route:leaf", To: "wl:leaf", Kind: model.EdgeRoutesTo}},
	}, nil)
	srv := NewServer("0.1.0-test", g)
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ithildin_spofs","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ithildin_spofs","arguments":{"include_all":true}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(reqs), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if !strings.Contains(lines[0], `\"count\": 0`) || !strings.Contains(lines[1], `\"count\": 1`) {
		t.Fatalf("expected default SPOFs=0 and include_all SPOFs=1, got:\n%s", out.String())
	}
}

func TestMCPServer_PlanImpactMultiPaths(t *testing.T) {
	g := graph.Reconcile(&model.IntentDocument{APIVersion: model.SchemaVersion}, nil)
	srv := NewServer("0.1.0-test", g).WithRootDir("../../examples/outage-benchmarks/07-multi-state-redis-delete")
	req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ithildin_plan_impact","arguments":{"plan_paths":["data-tfplan.json","app-tfplan.json"]}}}` + "\n"
	var out bytes.Buffer
	if err := srv.Serve(strings.NewReader(req), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	if !strings.Contains(out.String(), `"isError":false`) || !strings.Contains(out.String(), `total_outages\": 1`) {
		t.Fatalf("expected multi-plan MCP call to detect 1 cross-state outage, got:\n%s", out.String())
	}
}
