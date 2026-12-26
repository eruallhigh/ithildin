package model

import (
	"strings"
	"testing"
)

func TestValidateIntent_Valid(t *testing.T) {
	doc := &IntentDocument{
		APIVersion: SchemaVersion,
		Entities: []Entity{
			{ID: "host:hv-1", Kind: KindHost, Name: "Hypervisor 1", Status: StatusHealthy, Criticality: CriticalityCritical},
			{ID: "cluster:k8s", Kind: KindCluster, Name: "K8s Cluster", Quorum: &QuorumSpec{Required: 2, Total: 3}},
			{ID: "compute:node-1", Kind: KindCompute, Name: "Node 1", Attributes: map[string]any{"api_token": "${NODE_TOKEN}"}},
		},
		Edges: []Edge{
			{From: "host:hv-1", To: "compute:node-1", Kind: EdgeHosts},
			{From: "compute:node-1", To: "cluster:k8s", Kind: EdgeMemberOf},
		},
		Runbooks: []Runbook{
			{ID: "rb:drain", Name: "Drain Node", Commands: []string{"kubectl drain node-1"}},
		},
		Guardrails: []Guardrail{
			{
				ID:        "gr:node-drain",
				Name:      "Protect nodes",
				Severity:  "block",
				AppliesTo: GuardrailSelector{Kinds: []EntityKind{KindCompute}},
				Actions:   []string{"drain"},
				Message:   "Check quorum first",
				RunbookID: "rb:drain",
			},
		},
	}

	if errs := ValidateIntent(doc); len(errs) != 0 {
		t.Fatalf("expected no validation errors, got: %v", errs)
	}
}

func TestValidateIntent_CatchesErrors(t *testing.T) {
	doc := &IntentDocument{
		APIVersion: "ithildin/v999",
		Entities: []Entity{
			{ID: "host:hv-1", Kind: KindHost, Name: "HV1", SourceFile: "a.yaml"},
			{ID: "host:hv-1", Kind: KindHost, Name: "Dup", SourceFile: "b.yaml"},
			{ID: "BAD ID!", Kind: EntityKind("toaster"), Name: ""},
			{ID: "cluster:bad", Kind: KindCluster, Name: "Bad Quorum", Quorum: &QuorumSpec{Required: 3, Total: 2}},
			{ID: "wl:secret", Kind: KindWorkload, Name: "Leaker", Attributes: map[string]any{"db_password": "super-secret-value"}},
		},
		Edges: []Edge{
			{From: "host:hv-1", To: "missing:target", Kind: EdgeDependsOn},
			{From: "host:hv-1", To: "host:hv-1", Kind: EdgeKind("zaps")},
		},
		Guardrails: []Guardrail{
			{ID: "gr:1", Severity: "maybe", AppliesTo: GuardrailSelector{}, Actions: nil, RunbookID: "rb:missing"},
		},
	}

	errs := ValidateIntent(doc)
	joined := make([]string, len(errs))
	for i, e := range errs {
		joined[i] = e.Error()
	}
	all := strings.Join(joined, "\n")

	expected := []string{
		"unsupported apiVersion",
		"duplicate entity id",
		"invalid kind",
		"quorum.required (3) cannot exceed quorum.total (2)",
		"plaintext secret",
		"does not exist",
		"invalid edge kind",
		"invalid severity",
		"at least one action",
		"runbook_id",
	}
	for _, want := range expected {
		if !strings.Contains(all, want) {
			t.Errorf("expected error containing %q, got:\n%s", want, all)
		}
	}
}

func TestValidateIntentWithObservedAllowsObservedEdgeTarget(t *testing.T) {
	doc := &IntentDocument{
		APIVersion: SchemaVersion,
		Entities: []Entity{
			{ID: "wl:web", Kind: KindWorkload, Name: "Web"},
		},
		Edges: []Edge{
			{From: "wl:web", To: "workload:default/redis", Kind: EdgeDependsOn},
		},
	}
	obs := &ObservedState{
		Fragments: []GraphFragment{{
			Collector: "k8s",
			Entities:  []Entity{{ID: "workload:default/redis", Kind: KindWorkload, Name: "redis"}},
		}},
	}
	if errs := ValidateIntent(doc); len(errs) == 0 {
		t.Fatal("expected error without observed state")
	}
	if errs := ValidateIntentWithObserved(doc, obs); len(errs) != 0 {
		t.Fatalf("expected intent edge to observed entity to validate, got: %v", errs)
	}
}

func TestValidateIntent_Aliases(t *testing.T) {
	valid := &IntentDocument{
		APIVersion: SchemaVersion,
		Entities: []Entity{
			{ID: "compute:node-1", Kind: KindCompute, Name: "node-1", Aliases: []string{"compute:tf:aws_instance/node-1"}},
			{ID: "wl:api", Kind: KindWorkload, Name: "api"},
		},
		Edges: []Edge{
			{From: "wl:api", To: "compute:tf:aws_instance/node-1", Kind: EdgeRunsOn},
		},
	}
	if errs := ValidateIntent(valid); len(errs) != 0 {
		t.Fatalf("expected valid aliases, got: %v", errs)
	}

	invalid := &IntentDocument{
		APIVersion: SchemaVersion,
		Entities: []Entity{
			{ID: "compute:a", Kind: KindCompute, Name: "a", Aliases: []string{"compute:dup", "compute:b"}},
			{ID: "compute:b", Kind: KindCompute, Name: "b", Aliases: []string{"compute:dup"}},
		},
	}
	errs := ValidateIntent(invalid)
	if len(errs) < 2 {
		t.Fatalf("expected duplicate/colliding alias errors, got: %v", errs)
	}
}
