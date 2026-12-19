package graph

import (
	"testing"

	"github.com/mikel/ithildin/internal/model"
)

func buildSyntheticGraph() (*model.IntentDocument, *model.ObservedState) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "host:hv-1", Kind: model.KindHost, Name: "Hypervisor 1", Layer: "compute", Criticality: model.CriticalityHigh, Addresses: []string{"10.0.0.11"}},
			{ID: "host:hv-2", Kind: model.KindHost, Name: "Hypervisor 2", Layer: "compute", Criticality: model.CriticalityHigh, Addresses: []string{"10.0.0.12"}},
			{ID: "host:nas-1", Kind: model.KindHost, Name: "Storage Server", Layer: "data", Criticality: model.CriticalityCritical, Addresses: []string{"10.0.0.20"}},
			{ID: "storage:nas-share", Kind: model.KindStorage, Name: "Shared Storage Pool", Layer: "data", Criticality: model.CriticalityCritical},
			{ID: "cluster:k8s", Kind: model.KindCluster, Name: "Control Plane", Layer: "platform", Criticality: model.CriticalityCritical, Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "compute:node-1", Kind: model.KindCompute, Name: "Node 1", Layer: "compute", Tags: []string{"ups-backed"}},
			{ID: "compute:node-2", Kind: model.KindCompute, Name: "Node 2", Layer: "compute"},
			{ID: "compute:node-3", Kind: model.KindCompute, Name: "Node 3", Layer: "compute"},
			{ID: "db:pg-1", Kind: model.KindDatabase, Name: "Postgres Primary", Layer: "data", Criticality: model.CriticalityCritical},
			{ID: "db:pg-2", Kind: model.KindDatabase, Name: "Postgres Standby", Layer: "data", Criticality: model.CriticalityCritical},
			{ID: "wl:api", Kind: model.KindWorkload, Name: "API Service", Layer: "platform", Criticality: model.CriticalityCritical},
			{ID: "wl:solo", Kind: model.KindWorkload, Name: "Single-Node Tool", Layer: "platform", Criticality: model.CriticalityHigh},
			{ID: "route:api", Kind: model.KindRoute, Name: "api.example.internal", Layer: "edge", Criticality: model.CriticalityCritical},
			{ID: "code:api", Kind: model.KindCodeUnit, Name: "api-repo", Layer: "code"},
		},
		Edges: []model.Edge{
			{From: "host:hv-1", To: "compute:node-1", Kind: model.EdgeHosts},
			{From: "host:hv-2", To: "compute:node-2", Kind: model.EdgeHosts},
			{From: "host:nas-1", To: "storage:nas-share", Kind: model.EdgeHosts},
			{From: "compute:node-1", To: "cluster:k8s", Kind: model.EdgeMemberOf},
			{From: "compute:node-2", To: "cluster:k8s", Kind: model.EdgeMemberOf},
			{From: "compute:node-3", To: "cluster:k8s", Kind: model.EdgeMemberOf},
			{From: "db:pg-1", To: "compute:node-1", Kind: model.EdgeRunsOn},
			{From: "db:pg-2", To: "compute:node-2", Kind: model.EdgeRunsOn},
			{From: "db:pg-1", To: "db:pg-2", Kind: model.EdgeReplicatesTo},
			{From: "wl:api", To: "compute:node-1", Kind: model.EdgeRunsOn},
			{From: "wl:api", To: "compute:node-2", Kind: model.EdgeRunsOn},
			{From: "wl:api", To: "db:pg-1", Kind: model.EdgeDependsOn},
			{From: "wl:api", To: "storage:nas-share", Kind: model.EdgeMounts},
			{From: "wl:solo", To: "compute:node-1", Kind: model.EdgeRunsOn},
			{From: "route:api", To: "wl:api", Kind: model.EdgeRoutesTo},
			{From: "wl:api", To: "code:api", Kind: model.EdgeDefinedIn},
		},
		Runbooks: []model.Runbook{
			{ID: "rb:drain", Name: "Safe Node Drain", Commands: []string{"kubectl drain <node>"}},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:drain-ups",
				Name:      "Protect UPS nodes",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{Tags: []string{"ups-backed"}},
				Actions:   []string{"drain", "reboot"},
				Message:   "Verify peer and quorum before draining.",
				RunbookID: "rb:drain",
				Checks: []model.PreflightCheck{
					{Type: "cluster_quorum_survives", Target: "cluster:k8s"},
					{Type: "peer_healthy", Target: "db:pg-1"},
				},
			},
			{
				ID:        "gr:nas-lock",
				Name:      "Block unverified NAS reboot",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"host:nas-1"}},
				Actions:   []string{"reboot", "shutdown"},
				Message:   "Storage host is a critical SPOF.",
			},
		},
	}

	observed := &model.ObservedState{
		CollectedAt: "2026-12-19T12:00:00Z",
		Fragments: []model.GraphFragment{
			{
				Collector: "mock",
				Entities: []model.Entity{
					{ID: "host:hv-1", Kind: model.KindHost, Name: "Hypervisor 1", Status: model.StatusHealthy, Addresses: []string{"10.0.0.99"}}, // CONFIG_DRIFT
					{ID: "host:hv-2", Kind: model.KindHost, Name: "Hypervisor 2", Status: model.StatusDegraded},                                  // DEGRADED
					{ID: "wl:shadow", Kind: model.KindWorkload, Name: "Shadow Container", Status: model.StatusHealthy},                           // UNMANAGED
					// host:nas-1 intentionally omitted -> MISSING
				},
			},
		},
	}
	return intent, observed
}

func TestDriftDetection(t *testing.T) {
	intent, obs := buildSyntheticGraph()
	g := Reconcile(intent, obs)

	kinds := make(map[model.DriftKind]int)
	for _, d := range g.Drift {
		kinds[d.Kind]++
	}
	if kinds[model.DriftConfigDrift] != 1 {
		t.Errorf("expected 1 CONFIG_DRIFT, got %d (%+v)", kinds[model.DriftConfigDrift], g.Drift)
	}
	if kinds[model.DriftDegraded] != 1 {
		t.Errorf("expected 1 DEGRADED, got %d (%+v)", kinds[model.DriftDegraded], g.Drift)
	}
	if kinds[model.DriftUnmanaged] != 1 {
		t.Errorf("expected 1 UNMANAGED, got %d (%+v)", kinds[model.DriftUnmanaged], g.Drift)
	}
	if kinds[model.DriftMissing] < 1 {
		t.Errorf("expected at least 1 MISSING, got %d (%+v)", kinds[model.DriftMissing], g.Drift)
	}
}

func TestQuorumAndReplicationImpact(t *testing.T) {
	intent, _ := buildSyntheticGraph()
	g := Reconcile(intent, nil)

	// Losing host:hv-1 drops node-1 (cluster 2/3 survives!), db:pg-1 fails over to pg-2, wl:api runs on node-2 -> DEGRADED,
	// while single-node wl:solo suffers OUTAGE!
	rep, err := g.AnalyzeImpact("host:hv-1", "reboot")
	if err != nil {
		t.Fatalf("AnalyzeImpact failed: %v", err)
	}
	if len(rep.QuorumEffects) != 1 || rep.QuorumEffects[0].Status != model.ImpactDegraded {
		t.Fatalf("expected cluster quorum DEGRADED (2/3 surviving), got: %+v", rep.QuorumEffects)
	}
	find := func(id string) *model.ImpactItem {
		for _, it := range append(append([]model.ImpactItem(nil), rep.Direct...), rep.Transitive...) {
			if it.EntityID == id {
				c := it
				return &c
			}
		}
		return nil
	}
	if api := find("wl:api"); api == nil || api.Severity != model.ImpactDegraded {
		t.Fatalf("expected wl:api DEGRADED via HA failover, got: %+v", api)
	}
	if solo := find("wl:solo"); solo == nil || solo.Severity != model.ImpactOutage {
		t.Fatalf("expected wl:solo OUTAGE, got: %+v", solo)
	}

	// Losing host:nas-1 cascades CRITICAL OUTAGE through storage:nas-share -> wl:api -> route:api.
	nasRep, err := g.AnalyzeImpact("host:nas-1", "reboot")
	if err != nil {
		t.Fatalf("AnalyzeImpact(nas) failed: %v", err)
	}
	if nasRep.OverallSeverity != model.ImpactCritical {
		t.Fatalf("expected CRITICAL overall severity for nas-1, got %s", nasRep.OverallSeverity)
	}
}

func TestFindSPOFsAndPreflight(t *testing.T) {
	intent, _ := buildSyntheticGraph()
	g := Reconcile(intent, nil)

	spofs := g.FindSPOFs()
	if spofs.Count == 0 {
		t.Fatal("expected automated SPOF detector to find SPOFs")
	}
	if spofs.Entries[0].EntityID != "host:nas-1" && spofs.Entries[0].EntityID != "storage:nas-share" {
		t.Fatalf("expected NAS host or share to rank #1 SPOF, got %s", spofs.Entries[0].EntityID)
	}

	// Preflight on compute:node-1 should PASS because quorum 2/3 survives and pg-2 peer is healthy.
	pfPass, err := g.EvaluatePreflight("compute:node-1", "drain")
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if pfPass.Decision != "PASS" {
		t.Fatalf("expected PASS for drain on compute:node-1, got %s (%+v)", pfPass.Decision, pfPass.Guardrails)
	}

	// Preflight on host:nas-1 must BLOCK (no checks override block severity).
	pfBlock, err := g.EvaluatePreflight("host:nas-1", "reboot")
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if pfBlock.Decision != "BLOCK" {
		t.Fatalf("expected BLOCK for reboot on host:nas-1, got %s", pfBlock.Decision)
	}
}

func TestTracePaths(t *testing.T) {
	intent, _ := buildSyntheticGraph()
	g := Reconcile(intent, nil)

	paths, err := g.TracePaths("route:api", "code:api", 6)
	if err != nil {
		t.Fatalf("TracePaths failed: %v", err)
	}
	if len(paths) == 0 {
		t.Fatal("expected path between route:api and code:api")
	}
	if len(paths[0]) != 2 {
		t.Fatalf("expected 2-hop shortest path route:api -> wl:api -> code:api, got %d: %+v", len(paths[0]), paths[0])
	}
}

func TestReconcileWithConfigAndNonVotingMembers(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "cluster:k", Kind: model.KindCluster, Name: "K", Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "compute:cp1", Kind: model.KindCompute, Name: "CP1"},
			{ID: "compute:cp2", Kind: model.KindCompute, Name: "CP2"},
			{ID: "compute:cp3", Kind: model.KindCompute, Name: "CP3"},
			{ID: "compute:w1", Kind: model.KindCompute, Name: "Worker1"},
		},
		Edges: []model.Edge{
			{From: "compute:cp1", To: "cluster:k", Kind: model.EdgeMemberOf},
			{From: "compute:cp2", To: "cluster:k", Kind: model.EdgeMemberOf},
			{From: "compute:cp3", To: "cluster:k", Kind: model.EdgeMemberOf},
			{From: "compute:w1", To: "cluster:k", Kind: model.EdgeMemberOf, Criticality: model.EdgeCriticalitySoft, Attributes: map[string]any{"voting": false}},
		},
	}
	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{
			{Collector: "c1", Entities: []model.Entity{
				{ID: "compute:cp1", Kind: model.KindCompute, Name: "CP1", Status: model.StatusHealthy},
				{ID: "code:mod1", Kind: model.KindCodeUnit, Name: "mod1", Status: model.StatusHealthy},
				{ID: "wl:kube-system/sys", Kind: model.KindWorkload, Name: "sys", Status: model.StatusHealthy},
				{ID: "wl:real-unmanaged", Kind: model.KindWorkload, Name: "real", Status: model.StatusHealthy},
			}},
			{Collector: "c2", Entities: []model.Entity{
				{ID: "compute:cp1", Kind: model.KindCompute, Name: "CP1", Status: model.StatusDegraded},
			}},
		},
	}
	cfg := &model.DriftConfig{
		IgnoreUnmanagedKinds:    []model.EntityKind{model.KindCodeUnit},
		IgnoreUnmanagedPrefixes: []string{"workload:kube-system/", "wl:kube-system/"},
	}
	g := ReconcileWithConfig(intent, obs, cfg)

	if g.Entities["compute:cp1"].Status != model.StatusDegraded {
		t.Fatalf("expected worst status DEGRADED to win across collectors, got %s", g.Entities["compute:cp1"].Status)
	}
	unmanaged := 0
	for _, d := range g.Drift {
		if d.Kind == model.DriftUnmanaged {
			unmanaged++
			if d.EntityID != "wl:real-unmanaged" {
				t.Errorf("unexpected unmanaged drift for %s", d.EntityID)
			}
		}
	}
	if unmanaged != 1 {
		t.Fatalf("expected exactly 1 unmanaged drift, got %d (%+v)", unmanaged, g.Drift)
	}

	// Rebooting non-voting worker must NOT decrement cluster quorum!
	wRep, err := g.AnalyzeImpact("compute:w1", "reboot")
	if err != nil {
		t.Fatalf("AnalyzeImpact(w1) failed: %v", err)
	}
	if len(wRep.QuorumEffects) != 0 {
		t.Fatalf("expected non-voting worker failure to cause 0 quorum effects, got %+v", wRep.QuorumEffects)
	}
}

func TestWarnGuardrailNotSilencedByPassingCheckOnCriticalImpact(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "cluster:hv", Kind: model.KindCluster, Name: "HV", Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "host:a", Kind: model.KindHost, Name: "A"},
			{ID: "host:b", Kind: model.KindHost, Name: "B"},
			{ID: "host:c", Kind: model.KindHost, Name: "C"},
			{ID: "wl:crit", Kind: model.KindWorkload, Name: "Crit", Criticality: model.CriticalityCritical},
		},
		Edges: []model.Edge{
			{From: "host:a", To: "cluster:hv", Kind: model.EdgeMemberOf},
			{From: "host:b", To: "cluster:hv", Kind: model.EdgeMemberOf},
			{From: "host:c", To: "cluster:hv", Kind: model.EdgeMemberOf},
			{From: "wl:crit", To: "host:a", Kind: model.EdgeRunsOn},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:warn-a",
				Name:      "Warn on host A",
				Severity:  "warn",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"host:a"}},
				Actions:   []string{"reboot"},
				Message:   "Verify workloads before reboot.",
				Checks:    []model.PreflightCheck{{Type: "cluster_quorum_survives", Target: "cluster:hv"}},
			},
		},
	}
	g := Reconcile(intent, nil)
	pf, err := g.EvaluatePreflight("host:a", "reboot")
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if pf.Decision != "WARN" {
		t.Fatalf("expected WARN decision when warn guardrail check passes but impact is CRITICAL, got %s (%+v)", pf.Decision, pf.Guardrails)
	}
}

func TestActionAliasesAndDirectedNeighborhood(t *testing.T) {
	intent, _ := buildSyntheticGraph()
	g := Reconcile(intent, nil)

	// "maintenance" must match gr:nas-spof (declared for reboot/shutdown).
	pf, err := g.EvaluatePreflight("host:nas-1", "maintenance")
	if err != nil {
		t.Fatalf("preflight maintenance failed: %v", err)
	}
	if pf.Decision != "BLOCK" {
		t.Fatalf("expected BLOCK for maintenance alias on host:nas-1, got %s", pf.Decision)
	}

	// Outbound depth-2 neighborhood from wl:api should walk down to host:hv-1 & host:nas-1
	// WITHOUT fanning back out to sibling wl:legacy-app or upstream route:api.
	view, err := g.GetNeighborhoodDirected("wl:api", 2, "out")
	if err != nil {
		t.Fatalf("GetNeighborhoodDirected failed: %v", err)
	}
	ids := make(map[string]bool)
	for _, n := range view.Neighbors {
		ids[n.ID] = true
	}
	if !ids["host:hv-1"] || !ids["host:nas-1"] {
		t.Fatalf("expected outbound walk to include host:hv-1 and host:nas-1, got %+v", ids)
	}
	if ids["wl:legacy-app"] || ids["route:api"] {
		t.Fatalf("expected outbound walk to exclude sibling wl:legacy-app and upstream route:api, got %+v", ids)
	}
}
