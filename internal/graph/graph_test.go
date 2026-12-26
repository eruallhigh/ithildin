package graph

import (
	"testing"

	"github.com/eruallhigh/ithildin/internal/model"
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

	// Preflight on compute:node-1 drain: quorum 2/3 survives, pg-2 failover peer is healthy,
	// and stateless wl:solo reschedules -> impact DEGRADED, decision PASS.
	pfDrain, err := g.EvaluatePreflight("compute:node-1", "drain")
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if pfDrain.Decision != "PASS" || pfDrain.Impact != model.ImpactDegraded {
		t.Fatalf("expected PASS (impact DEGRADED) for drain on compute:node-1, got %s (impact %s, %+v)", pfDrain.Decision, pfDrain.Impact, pfDrain.Guardrails)
	}
	// Reboot on compute:node-1 does not reschedule wl:solo -> impact OUTAGE, decision WARN.
	pfReboot, err := g.EvaluatePreflight("compute:node-1", "reboot")
	if err != nil {
		t.Fatalf("preflight reboot failed: %v", err)
	}
	if pfReboot.Decision != "WARN" || pfReboot.Impact != model.ImpactOutage {
		t.Fatalf("expected WARN (impact OUTAGE) for reboot on compute:node-1, got %s (impact %s)", pfReboot.Decision, pfReboot.Impact)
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

func TestGuardrailPeerHealthyCascadedFailureAndBlastRadius(t *testing.T) {
	intent, _ := buildSyntheticGraph()
	intent.Entities = append(intent.Entities, model.Entity{ID: "compute:node-3", Kind: model.KindCompute, Name: "node-3"})
	// Move pg-2 onto node-3 and give node-3 the ups-backed tag so draining node-3 kills peer pg-2.
	intent.Entities[len(intent.Entities)-1].Tags = []string{"ups-backed"}
	for i := range intent.Edges {
		if intent.Edges[i].From == "db:pg-2" && intent.Edges[i].Kind == model.EdgeRunsOn {
			intent.Edges[i].To = "compute:node-3"
		}
	}
	g := Reconcile(intent, nil)

	// peer_healthy checks db:pg-1; draining compute:node-3 kills db:pg-2, so peer_healthy MUST BLOCK.
	pf, err := g.EvaluatePreflight("compute:node-3", "drain")
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
	if pf.Decision != "BLOCK" {
		t.Fatalf("expected BLOCK when cascaded outage kills replication peer db:pg-2, got %s (%+v)", pf.Decision, pf.Guardrails)
	}

	// Rebooting host:hv-1 takes down UPS-backed compute:node-1; gr:ups-node-drain must fire via blast radius.
	pfHV, err := g.EvaluatePreflight("host:hv-1", "reboot")
	if err != nil {
		t.Fatalf("preflight host:hv-1 failed: %v", err)
	}
	foundInherited := false
	for _, ev := range pfHV.Guardrails {
		if ev.GuardrailID == "gr:drain-ups" && ev.Message != "" {
			foundInherited = true
		}
	}
	if !foundInherited {
		t.Fatalf("expected gr:drain-ups to fire via blast radius on host:hv-1 reboot, got %+v", pfHV.Guardrails)
	}
	if pfHV.Decision == "PASS" {
		t.Fatalf("expected non-PASS decision for CRITICAL host:hv-1 reboot, got %s", pfHV.Decision)
	}
}

func TestBlockGuardrailOnCriticalAndSafeImpact(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "cluster:c", Kind: model.KindCluster, Name: "C", Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "host:h1", Kind: model.KindHost, Name: "H1"},
			{ID: "host:h2", Kind: model.KindHost, Name: "H2"},
			{ID: "host:h3", Kind: model.KindHost, Name: "H3"},
			{ID: "wl:crit", Kind: model.KindWorkload, Name: "Crit", Criticality: model.CriticalityCritical},
		},
		Edges: []model.Edge{
			{From: "host:h1", To: "cluster:c", Kind: model.EdgeMemberOf},
			{From: "host:h2", To: "cluster:c", Kind: model.EdgeMemberOf},
			{From: "host:h3", To: "cluster:c", Kind: model.EdgeMemberOf},
			{From: "wl:crit", To: "host:h1", Kind: model.EdgeRunsOn},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:block-host",
				Name:      "Block host disruption",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{Kinds: []model.EntityKind{model.KindHost}},
				Actions:   []string{"reboot"},
				Message:   "Check quorum before reboot.",
				Checks:    []model.PreflightCheck{{Type: "cluster_quorum_survives", Target: "cluster:c"}},
			},
		},
	}
	g := Reconcile(intent, nil)

	// host:h1 has CRITICAL outage (wl:crit) -> block guardrail must NOT silently PASS.
	pf1, _ := g.EvaluatePreflight("host:h1", "reboot")
	if pf1.Decision != "WARN" {
		t.Fatalf("expected WARN for block guardrail with passing checks on CRITICAL impact, got %s", pf1.Decision)
	}
	// host:h2 only reduces quorum margin (DEGRADED) with passing check -> PASS.
	pf2, _ := g.EvaluatePreflight("host:h2", "reboot")
	if pf2.Decision != "PASS" {
		t.Fatalf("expected PASS for block guardrail with passing checks on DEGRADED impact, got %s", pf2.Decision)
	}
}

func TestMultiBackendRoutesToAndPreExistingDownMember(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "vip:lb", Kind: model.KindVIP, Name: "LB", Criticality: model.CriticalityCritical},
			{ID: "wl:web-a", Kind: model.KindWorkload, Name: "web-a"},
			{ID: "wl:web-b", Kind: model.KindWorkload, Name: "web-b"},
			{ID: "host:h1", Kind: model.KindHost, Name: "h1"},
			{ID: "host:h2", Kind: model.KindHost, Name: "h2"},
			{ID: "host:h3", Kind: model.KindHost, Name: "h3"},
			{ID: "cluster:c", Kind: model.KindCluster, Name: "c", Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "code:x", Kind: model.KindCodeUnit, Name: "x"},
		},
		Edges: []model.Edge{
			{From: "vip:lb", To: "wl:web-a", Kind: model.EdgeRoutesTo},
			{From: "vip:lb", To: "wl:web-b", Kind: model.EdgeRoutesTo},
			{From: "wl:web-a", To: "host:h1", Kind: model.EdgeRunsOn},
			{From: "wl:web-b", To: "host:h2", Kind: model.EdgeRunsOn},
			{From: "host:h1", To: "cluster:c", Kind: model.EdgeMemberOf},
			{From: "host:h2", To: "cluster:c", Kind: model.EdgeMemberOf},
			{From: "host:h3", To: "cluster:c", Kind: model.EdgeMemberOf},
		},
	}
	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{{
			Collector: "obs",
			Entities: []model.Entity{
				{ID: "host:h3", Kind: model.KindHost, Name: "h3", Status: model.StatusDown},
			},
		}},
	}
	g := Reconcile(intent, obs)

	// Unrelated code:x must remain SAFE even when host:h3 is already down.
	rx, _ := g.AnalyzeImpact("code:x", "failure")
	if rx.OverallSeverity != model.ImpactSafe || len(rx.QuorumEffects) != 0 {
		t.Fatalf("expected unrelated code:x to be SAFE with 0 quorum effects, got %s %+v", rx.OverallSeverity, rx.QuorumEffects)
	}

	// Failing one backend host degrades vip:lb instead of OUTAGE, while losing quorum on cluster:c (h3 down + h1 failed = 1/3).
	rh1, _ := g.AnalyzeImpact("host:h1", "failure")
	for _, item := range append(append([]model.ImpactItem(nil), rh1.Direct...), rh1.Transitive...) {
		if item.EntityID == "vip:lb" && item.Severity != model.ImpactDegraded {
			t.Fatalf("expected vip:lb to be DEGRADED with 1 surviving backend, got %s (%s)", item.Severity, item.Reason)
		}
	}
	if len(rh1.QuorumEffects) != 1 || rh1.QuorumEffects[0].Status != model.ImpactOutage || rh1.QuorumEffects[0].Surviving != 1 {
		t.Fatalf("expected cluster:c quorum OUTAGE (1/3 surviving) when h1 fails with h3 already down, got %+v", rh1.QuorumEffects)
	}

	// Single-backend route still suffers OUTAGE.
	intent2 := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "vip:single", Kind: model.KindVIP, Name: "Single", Criticality: model.CriticalityCritical},
			{ID: "wl:only", Kind: model.KindWorkload, Name: "only"},
		},
		Edges: []model.Edge{{From: "vip:single", To: "wl:only", Kind: model.EdgeRoutesTo}},
	}
	g2 := Reconcile(intent2, nil)
	rOnly, _ := g2.AnalyzeImpact("wl:only", "failure")
	if len(rOnly.Direct) != 1 || rOnly.Direct[0].EntityID != "vip:single" || rOnly.Direct[0].Severity != model.ImpactOutage {
		t.Fatalf("expected single-backend vip:single to suffer OUTAGE, got %+v", rOnly.Direct)
	}
}

func TestShouldExpectObservedScopedByKind(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "host:app-1", Kind: model.KindHost, Name: "Host"},
			{ID: "workload:web", Kind: model.KindWorkload, Name: "Web"},
		},
	}
	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{{
			Collector: "repo",
			Entities:  []model.Entity{{ID: "code:app", Kind: model.KindCodeUnit, Name: "app"}},
		}},
	}
	g := Reconcile(intent, obs)
	for _, d := range g.Drift {
		if d.Kind == model.DriftMissing {
			t.Fatalf("did not expect MISSING drift when only code_unit collector ran, got %+v", g.Drift)
		}
	}
}

func TestFindSPOFsFiltersNoiseAndPreservesSharedIngress(t *testing.T) {
	intent, _ := buildSyntheticGraph()
	// Add a shared ingress proxy fronting 2 routes (MUST stay in SPOFs)
	// and a leaf workload fronting 1 route (MUST be filtered by default).
	intent.Entities = append(intent.Entities,
		model.Entity{ID: "wl:caddy", Kind: model.KindWorkload, Name: "Caddy", Criticality: model.CriticalityCritical},
		model.Entity{ID: "route:r1", Kind: model.KindRoute, Name: "r1", Criticality: model.CriticalityHigh},
		model.Entity{ID: "route:r2", Kind: model.KindRoute, Name: "r2", Criticality: model.CriticalityHigh},
		model.Entity{ID: "wl:leaf", Kind: model.KindWorkload, Name: "Leaf"},
		model.Entity{ID: "route:leaf", Kind: model.KindRoute, Name: "leaf.internal"},
		model.Entity{ID: "host:empty-hv", Kind: model.KindHost, Name: "EmptyHV"},
		model.Entity{ID: "compute:witness", Kind: model.KindCompute, Name: "Witness"},
	)
	intent.Edges = append(intent.Edges,
		model.Edge{From: "route:r1", To: "wl:caddy", Kind: model.EdgeRoutesTo},
		model.Edge{From: "route:r2", To: "wl:caddy", Kind: model.EdgeRoutesTo},
		model.Edge{From: "route:leaf", To: "wl:leaf", Kind: model.EdgeRoutesTo},
		model.Edge{From: "host:empty-hv", To: "compute:witness", Kind: model.EdgeHosts},
		model.Edge{From: "compute:witness", To: "cluster:k8s", Kind: model.EdgeMemberOf},
	)
	g := Reconcile(intent, nil)

	defaultIDs := make(map[string]bool)
	for _, s := range g.FindSPOFs().Entries {
		defaultIDs[s.EntityID] = true
	}
	for _, want := range []string{"host:nas-1", "storage:nas-share", "host:hv-1", "compute:node-1", "wl:caddy"} {
		if !defaultIDs[want] {
			t.Errorf("expected real SPOF %s in default FindSPOFs, got %+v", want, defaultIDs)
		}
	}
	for _, noise := range []string{"wl:leaf", "host:empty-hv", "compute:node-2"} {
		if defaultIDs[noise] {
			t.Errorf("expected noisy entity %s filtered from default FindSPOFs, got %+v", noise, defaultIDs)
		}
	}

	allIDs := make(map[string]bool)
	for _, s := range g.FindSPOFsWithOptions(SPOFOptions{IncludeAll: true}).Entries {
		allIDs[s.EntityID] = true
	}
	for _, wantAll := range []string{"wl:leaf", "host:empty-hv", "compute:node-2"} {
		if !allIDs[wantAll] {
			t.Errorf("expected %s in FindSPOFsWithOptions(IncludeAll: true), got %+v", wantAll, allIDs)
		}
	}
}

func TestRoutesToKindGroupedTiers(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "route:app", Kind: model.KindRoute, Name: "app.internal", Criticality: model.CriticalityCritical},
			{ID: "vip:ingress", Kind: model.KindVIP, Name: "Ingress VIP", Criticality: model.CriticalityCritical},
			{ID: "wl:web-a", Kind: model.KindWorkload, Name: "web-a"},
			{ID: "wl:web-b", Kind: model.KindWorkload, Name: "web-b"},
		},
		Edges: []model.Edge{
			// Cross-layer route: requires VIP tier AND workload tier.
			{From: "route:app", To: "vip:ingress", Kind: model.EdgeRoutesTo},
			{From: "route:app", To: "wl:web-a", Kind: model.EdgeRoutesTo},
			{From: "route:app", To: "wl:web-b", Kind: model.EdgeRoutesTo},
			// Same-kind HA pool on VIP: 2 workloads.
			{From: "vip:ingress", To: "wl:web-a", Kind: model.EdgeRoutesTo},
			{From: "vip:ingress", To: "wl:web-b", Kind: model.EdgeRoutesTo},
		},
	}
	g := Reconcile(intent, nil)

	// Failing vip:ingress must OUTAGE route:app even though both workloads are healthy.
	rv, _ := g.AnalyzeImpact("vip:ingress", "failure")
	if rv.OverallSeverity != model.ImpactCritical || len(rv.Direct) != 1 || rv.Direct[0].EntityID != "route:app" || rv.Direct[0].Severity != model.ImpactOutage {
		t.Fatalf("expected vip:ingress failure to cause OUTAGE on route:app, got %s %+v", rv.OverallSeverity, rv.Direct)
	}

	// Failing only wl:web-a must DEGRADE (not OUTAGE) both vip:ingress and route:app.
	rw, _ := g.AnalyzeImpact("wl:web-a", "failure")
	for _, item := range append(append([]model.ImpactItem(nil), rw.Direct...), rw.Transitive...) {
		if (item.EntityID == "vip:ingress" || item.EntityID == "route:app") && item.Severity != model.ImpactDegraded {
			t.Fatalf("expected %s to be DEGRADED when 1 of 2 backends fails, got %s (%s)", item.EntityID, item.Severity, item.Reason)
		}
	}
}

func TestPreDownRuntimeAndRoutingPeersCauseOutage(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "compute:n1", Kind: model.KindCompute, Name: "n1"},
			{ID: "compute:n2", Kind: model.KindCompute, Name: "n2"},
			{ID: "wl:ha", Kind: model.KindWorkload, Name: "ha", Criticality: model.CriticalityCritical},
			{ID: "vip:lb", Kind: model.KindVIP, Name: "lb", Criticality: model.CriticalityCritical},
			{ID: "wl:b1", Kind: model.KindWorkload, Name: "b1"},
			{ID: "wl:b2", Kind: model.KindWorkload, Name: "b2"},
			{ID: "code:other", Kind: model.KindCodeUnit, Name: "other"},
		},
		Edges: []model.Edge{
			{From: "wl:ha", To: "compute:n1", Kind: model.EdgeRunsOn},
			{From: "wl:ha", To: "compute:n2", Kind: model.EdgeRunsOn},
			{From: "vip:lb", To: "wl:b1", Kind: model.EdgeRoutesTo},
			{From: "vip:lb", To: "wl:b2", Kind: model.EdgeRoutesTo},
		},
	}
	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{{
			Collector: "obs",
			Entities: []model.Entity{
				{ID: "compute:n2", Kind: model.KindCompute, Name: "n2", Status: model.StatusDown},
				{ID: "wl:b2", Kind: model.KindWorkload, Name: "b2", Status: model.StatusStopped},
			},
		}},
	}
	g := Reconcile(intent, obs)

	// Unrelated entity remains SAFE.
	rOther, _ := g.AnalyzeImpact("code:other", "failure")
	if rOther.OverallSeverity != model.ImpactSafe {
		t.Fatalf("expected unrelated code:other to stay SAFE, got %s", rOther.OverallSeverity)
	}

	// Draining remaining healthy node n1 causes OUTAGE on wl:ha.
	rn1, _ := g.AnalyzeImpact("compute:n1", "drain")
	if len(rn1.Direct) != 1 || rn1.Direct[0].EntityID != "wl:ha" || rn1.Direct[0].Severity != model.ImpactOutage {
		t.Fatalf("expected OUTAGE on wl:ha when n2 is pre-down and n1 drains, got %+v", rn1.Direct)
	}

	// Failing remaining healthy backend b1 causes OUTAGE on vip:lb.
	rb1, _ := g.AnalyzeImpact("wl:b1", "failure")
	if len(rb1.Direct) != 1 || rb1.Direct[0].EntityID != "vip:lb" || rb1.Direct[0].Severity != model.ImpactOutage {
		t.Fatalf("expected OUTAGE on vip:lb when b2 is pre-stopped and b1 fails, got %+v", rb1.Direct)
	}
}

func TestManualReplicationFailoverDoesNotMaskOutage(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "db:primary", Kind: model.KindDatabase, Name: "primary", Criticality: model.CriticalityCritical},
			{ID: "db:async", Kind: model.KindDatabase, Name: "async"},
			{ID: "wl:app", Kind: model.KindWorkload, Name: "app", Criticality: model.CriticalityCritical},
		},
		Edges: []model.Edge{
			{From: "db:primary", To: "db:async", Kind: model.EdgeReplicatesTo, Attributes: map[string]any{"failover": "manual"}},
			{From: "wl:app", To: "db:primary", Kind: model.EdgeDependsOn},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:db",
				Name:      "Require HA peer",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"db:primary"}},
				Actions:   []string{"reboot"},
				Message:   "Must have automatic failover peer.",
				Checks:    []model.PreflightCheck{{Type: "peer_healthy", Target: "db:primary"}},
			},
		},
	}
	g := Reconcile(intent, nil)

	rep, _ := g.AnalyzeImpact("db:primary", "failure")
	if len(rep.Direct) != 1 || rep.Direct[0].EntityID != "wl:app" || rep.Direct[0].Severity != model.ImpactOutage {
		t.Fatalf("expected manual/async replica NOT to mask hard dependency OUTAGE, got %+v", rep.Direct)
	}
	pf, _ := g.EvaluatePreflight("db:primary", "reboot")
	if pf.Decision != "BLOCK" {
		t.Fatalf("expected peer_healthy to BLOCK when only manual replica exists, got %s (%+v)", pf.Decision, pf.Guardrails)
	}
}

func TestMergeObservedUnionsAddressesAndFreshObservation(t *testing.T) {
	obs := &model.ObservedState{
		APIVersion:  model.SchemaVersion,
		CollectedAt: "2026-12-01T00:00:00Z",
		Fragments: []model.GraphFragment{
			{Collector: "c1", CollectedAt: "2026-12-01T00:00:00Z", Entities: []model.Entity{
				{ID: "host:h1", Kind: model.KindHost, Name: "h1", Status: model.StatusHealthy, Addresses: []string{"10.0.0.10"}},
			}},
			{Collector: "c2", CollectedAt: "2026-12-01T00:00:00Z", Entities: []model.Entity{
				{ID: "host:h1", Kind: model.KindHost, Name: "h1", Status: model.StatusHealthy, Addresses: []string{"100.64.0.10", "10.0.0.10"}},
			}},
		},
	}
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities:   []model.Entity{{ID: "host:h1", Kind: model.KindHost, Name: "h1"}},
		Guardrails: []model.Guardrail{{
			ID:        "gr:fresh",
			Name:      "Require fresh observation",
			Severity:  "warn",
			AppliesTo: model.GuardrailSelector{Kinds: []model.EntityKind{model.KindHost}},
			Actions:   []string{"reboot"},
			Message:   "Refresh state first.",
			Checks:    []model.PreflightCheck{{Type: "fresh_observation", MaxAge: "24h"}},
		}},
	}
	g := ReconcileWithConfig(intent, obs, &model.DriftConfig{MaxObservedAge: "7d"})
	gotAddrs := g.Entities["host:h1"].Addresses
	if len(gotAddrs) != 2 || gotAddrs[0] != "10.0.0.10" || gotAddrs[1] != "100.64.0.10" {
		t.Fatalf("expected unioned deduplicated addresses across collectors, got %v", gotAddrs)
	}
	if s := g.Summary(); !s.ObservedStale || s.ObservedAt != "2026-12-01T00:00:00Z" {
		t.Fatalf("expected stale summary, got %+v", s)
	}
	pf, _ := g.EvaluatePreflight("host:h1", "reboot")
	if pf.Decision != "WARN" || len(pf.Guardrails) != 1 || pf.Guardrails[0].Checks[0].Status != "WARN" {
		t.Fatalf("expected fresh_observation WARN on stale snapshot, got %+v", pf)
	}
}

func TestActionSemanticsDefaultPolicyAndServiceSeverity(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "cluster:k8s", Kind: model.KindCluster, Name: "k8s", Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "compute:n1", Kind: model.KindCompute, Name: "n1"},
			{ID: "compute:n2", Kind: model.KindCompute, Name: "n2"},
			{ID: "compute:n3", Kind: model.KindCompute, Name: "n3"},
			{ID: "db:pg-1", Kind: model.KindDatabase, Name: "pg-1", Criticality: model.CriticalityCritical},
			{ID: "db:pg-2", Kind: model.KindDatabase, Name: "pg-2", Criticality: model.CriticalityCritical},
			{ID: "wl:stateless", Kind: model.KindWorkload, Name: "stateless", Criticality: model.CriticalityCritical},
			{ID: "wl:pinned", Kind: model.KindWorkload, Name: "pinned", Criticality: model.CriticalityCritical, Tags: []string{"pinned"}},
		},
		Edges: []model.Edge{
			{From: "compute:n1", To: "cluster:k8s", Kind: model.EdgeMemberOf},
			{From: "compute:n2", To: "cluster:k8s", Kind: model.EdgeMemberOf},
			{From: "compute:n3", To: "cluster:k8s", Kind: model.EdgeMemberOf},
			{From: "db:pg-1", To: "compute:n1", Kind: model.EdgeRunsOn},
			{From: "db:pg-2", To: "compute:n2", Kind: model.EdgeRunsOn},
			{From: "db:pg-1", To: "db:pg-2", Kind: model.EdgeReplicatesTo},
			{From: "wl:stateless", To: "compute:n1", Kind: model.EdgeRunsOn},
			{From: "wl:pinned", To: "compute:n3", Kind: model.EdgeRunsOn},
		},
	}
	g := Reconcile(intent, nil)

	// modify starts target as DEGRADED (not total OUTAGE).
	rMod, _ := g.AnalyzeImpact("compute:n3", "modify")
	if rMod.OverallSeverity != model.ImpactDegraded {
		t.Fatalf("expected modify to produce DEGRADED, got %s", rMod.OverallSeverity)
	}

	// drain on n1: db:pg-1 fails over to pg-2 (service-level DEGRADED) and wl:stateless reschedules (DEGRADED) -> overall DEGRADED.
	rDrainN1, _ := g.AnalyzeImpact("compute:n1", "drain")
	if rDrainN1.OverallSeverity != model.ImpactDegraded {
		t.Fatalf("expected drain on n1 (HA DB + reschedulable workload) to be DEGRADED, got %s (%+v)", rDrainN1.OverallSeverity, rDrainN1.Direct)
	}

	// drain on n3: wl:pinned cannot reschedule -> CRITICAL.
	rDrainN3, _ := g.AnalyzeImpact("compute:n3", "drain")
	if rDrainN3.OverallSeverity != model.ImpactCritical {
		t.Fatalf("expected drain on n3 with pinned critical workload to be CRITICAL, got %s", rDrainN3.OverallSeverity)
	}

	// Unguarded delete on n3 (CRITICAL impact, 0 explicit guardrails) must BLOCK via default_on_impact policy.
	pfDel, _ := g.EvaluatePreflight("compute:n3", "delete")
	if pfDel.Decision != "BLOCK" || len(pfDel.Guardrails) != 1 || pfDel.Guardrails[0].GuardrailID != "default:unprotected-impact" {
		t.Fatalf("expected default high-impact policy BLOCK for unguarded CRITICAL delete, got %+v", pfDel)
	}
}

func TestAliasesAndCrossCollectorStitching(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{
				ID:      "compute:prod-node-1",
				Kind:    model.KindCompute,
				Name:    "prod-node-1",
				Aliases: []string{"compute:tf:aws_instance/node-1"},
			},
			{
				ID:   "workload:prod/api",
				Kind: model.KindWorkload,
				Name: "api",
			},
		},
		Edges: []model.Edge{
			{From: "workload:prod/api", To: "compute:tf:aws_instance/node-1", Kind: model.EdgeRunsOn},
		},
	}

	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{
			{
				Collector: "terraform",
				Entities: []model.Entity{
					{
						ID:         "compute:tf:aws_instance/node-1",
						Kind:       model.KindCompute,
						Name:       "node-1",
						Status:     model.StatusHealthy,
						Attributes: map[string]any{"id": "i-0abc123"},
					},
					{
						ID:         "compute:tf:aws_instance/node-2",
						Kind:       model.KindCompute,
						Name:       "node-2",
						Status:     model.StatusHealthy,
						Attributes: map[string]any{"id": "i-0def456"},
					},
					{
						ID:         "storage:tf:aws_efs_file_system/shared",
						Kind:       model.KindStorage,
						Name:       "shared-efs",
						Status:     model.StatusHealthy,
						Attributes: map[string]any{"id": "fs-12345"},
					},
				},
			},
			{
				Collector: "kubernetes",
				Entities: []model.Entity{
					{
						ID:         "compute:ip-10-0-1-22",
						Kind:       model.KindCompute,
						Name:       "ip-10-0-1-22",
						Status:     model.StatusHealthy,
						Attributes: map[string]any{"cloud_instance_id": "i-0def456"},
					},
					{
						ID:         "storage:k8s/pv-shared",
						Kind:       model.KindStorage,
						Name:       "pv-shared",
						Status:     model.StatusHealthy,
						Attributes: map[string]any{"filesystem_id": "fs-12345"},
					},
				},
				Edges: []model.Edge{
					{From: "workload:prod/api", To: "storage:k8s/pv-shared", Kind: model.EdgeMounts},
				},
			},
		},
	}

	g := Reconcile(intent, obs)

	// Explicit alias merges into canonical compute:prod-node-1 without creating duplicate.
	if _, ok := g.Entities["compute:tf:aws_instance/node-1"]; ok {
		t.Fatalf("expected aliased entity to be merged into compute:prod-node-1")
	}
	if ent := g.Entities["compute:prod-node-1"]; ent == nil || !ent.Observed {
		t.Fatalf("expected compute:prod-node-1 to be marked observed via alias")
	}

	// Automatic cloud_instance_id unification merges node-2 and ip-10-0-1-22 into one entity.
	_, hasK8s := g.Entities["compute:ip-10-0-1-22"]
	_, hasTF := g.Entities["compute:tf:aws_instance/node-2"]
	if hasK8s && hasTF {
		t.Fatalf("expected K8s node and TF aws_instance with matching cloud_instance_id to unify")
	}

	// Cross-layer seam: K8s PV mounts -> depends_on -> TF EFS.
	hasEdge := false
	for _, e := range g.Edges {
		if e.From == "storage:k8s/pv-shared" && e.To == "storage:tf:aws_efs_file_system/shared" && e.Kind == model.EdgeDependsOn {
			hasEdge = true
		}
	}
	if !hasEdge {
		t.Fatalf("expected automatic K8s PV -> TF EFS depends_on edge, got edges: %+v", g.Edges)
	}

	// Cross-layer ExternalName -> Cloud RDS database stitching.
	extObs := &model.ObservedState{
		Fragments: []model.GraphFragment{
			{
				Collector: "terraform",
				Entities: []model.Entity{{
					ID:         "database:tf:aws_db_instance/prod",
					Kind:       model.KindDatabase,
					Name:       "prod-db",
					Status:     model.StatusHealthy,
					Addresses:  []string{"prod-db.abc123.us-east-1.rds.amazonaws.com:5432"},
					Attributes: map[string]any{"endpoint": "prod-db.abc123.us-east-1.rds.amazonaws.com:5432"},
				}},
			},
			{
				Collector: "kubernetes",
				Entities: []model.Entity{{
					ID:         "vip:k8s-ext:prod/pg",
					Kind:       model.KindVIP,
					Name:       "prod/pg",
					Status:     model.StatusHealthy,
					Addresses:  []string{"prod-db.abc123.us-east-1.rds.amazonaws.com"},
					Attributes: map[string]any{"external_name": "prod-db.abc123.us-east-1.rds.amazonaws.com"},
				}},
			},
		},
	}
	gExt := Reconcile(&model.IntentDocument{APIVersion: model.SchemaVersion}, extObs)
	foundExtDB := false
	for _, e := range gExt.Edges {
		if e.From == "vip:k8s-ext:prod/pg" && e.To == "database:tf:aws_db_instance/prod" && e.Kind == model.EdgeDependsOn {
			foundExtDB = true
		}
	}
	if !foundExtDB {
		t.Fatalf("expected K8s ExternalName -> TF RDS depends_on edge, got %+v", gExt.Edges)
	}
}

func TestAliasesEndToEndAcrossQueryImpactAndGuardrails(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{
				ID:          "database:prod-pg",
				Kind:        model.KindDatabase,
				Name:        "Prod Postgres",
				Aliases:     []string{"database:tf:aws_db_instance/main"},
				Criticality: model.CriticalityCritical,
			},
			{
				ID:   "workload:api",
				Kind: model.KindWorkload,
				Name: "API",
			},
		},
		Edges: []model.Edge{
			{From: "workload:api", To: "database:prod-pg", Kind: model.EdgeDependsOn},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:alias-guard",
				Name:      "Guard via alias",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"database:tf:aws_db_instance/main"}},
				Actions:   []string{"delete"},
				Message:   "Protected by alias selector",
			},
		},
	}
	g := Reconcile(intent, nil)
	if got := g.ResolveID("database:tf:aws_db_instance/main"); got != "database:prod-pg" {
		t.Fatalf("ResolveID failed: got %q", got)
	}
	if _, err := g.GetNeighborhoodDirected("database:tf:aws_db_instance/main", 1, "both"); err != nil {
		t.Fatalf("GetNeighborhoodDirected via alias failed: %v", err)
	}
	if paths, err := g.TracePaths("workload:api", "database:tf:aws_db_instance/main", 4); err != nil || len(paths) == 0 {
		t.Fatalf("TracePaths via alias failed: err=%v paths=%+v", err, paths)
	}
	if res := g.Search(SearchOpts{Query: "aws_db_instance/main"}); len(res) != 1 || res[0].ID != "database:prod-pg" {
		t.Fatalf("Search via alias failed: %+v", res)
	}
	if imp, err := g.AnalyzeImpact("database:tf:aws_db_instance/main", "delete"); err != nil || imp.TargetID != "database:prod-pg" {
		t.Fatalf("AnalyzeImpact via alias failed: err=%v imp=%+v", err, imp)
	}
	pf, err := g.EvaluatePreflight("database:tf:aws_db_instance/main", "delete")
	if err != nil || pf.Decision != "BLOCK" || len(pf.Guardrails) != 1 || pf.Guardrails[0].GuardrailID != "gr:alias-guard" {
		t.Fatalf("EvaluatePreflight via alias failed: err=%v pf=%+v", err, pf)
	}
}
