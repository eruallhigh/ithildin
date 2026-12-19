package graph

import (
	"fmt"
	"sort"

	"github.com/mikel/ithildin/internal/model"
)

// AnalyzeImpact simulates the failure/disruption of targetID and propagates cross-layer effects
// accounting for containment (hosts/runs_on), cluster quorum (member_of), HA replication peers
// (replicates_to), and hard vs soft dependencies (depends_on/mounts/routes_to).
func (g *MergedGraph) AnalyzeImpact(targetID, action string) (*model.ImpactReport, error) {
	target, ok := g.Entities[targetID]
	if !ok {
		return nil, fmt.Errorf("entity %q not found", targetID)
	}
	if action == "" {
		action = "failure"
	}

	failed := map[string]bool{targetID: true}
	degraded := make(map[string]bool)
	impactMap := make(map[string]model.ImpactItem)
	quorumMap := make(map[string]model.QuorumEffect)

	// Iterative fixed-point propagation until no new outages or degradations occur.
	type stepCandidate struct {
		id     string
		sev    model.ImpactSeverity
		reason string
		depth  int
	}

	depthOf := map[string]int{targetID: 0}

	for iter := 0; iter < len(g.Entities)+5; iter++ {
		changed := false
		var candidates []stepCandidate

		// 1. Evaluate cluster quorum impact from any failed member_of sources.
		for _, ent := range g.SortedEntities() {
			if ent.Quorum == nil || failed[ent.ID] {
				continue
			}
			var members []string
			var lost []string
			for _, e := range g.incoming[ent.ID] {
				if e.Kind == model.EdgeMemberOf {
					if !isVotingMemberEdge(e) {
						continue
					}
					members = append(members, e.From)
					if failed[e.From] {
						lost = append(lost, e.From)
					} else if m, ok := g.Entities[e.From]; ok && m.Status == model.StatusDown {
						lost = append(lost, e.From)
					}
				}
			}
			if len(lost) == 0 {
				continue
			}
			total := ent.Quorum.Total
			if total == 0 {
				total = len(members)
			}
			surviving := total - len(lost)
			if surviving < 0 {
				surviving = 0
			}
			// Determine min depth among lost members.
			minD := 1
			for _, l := range lost {
				if d, ok := depthOf[l]; ok && d+1 > minD {
					minD = d + 1
				}
			}

			lostLabel := lost[0]
			if len(lost) > 1 {
				lostLabel = fmt.Sprintf("%s (+%d more)", lost[0], len(lost)-1)
			}

			if surviving < ent.Quorum.Required {
				quorumMap[ent.ID] = model.QuorumEffect{
					ClusterID:  ent.ID,
					Name:       ent.Name,
					Total:      total,
					Required:   ent.Quorum.Required,
					Surviving:  surviving,
					Status:     model.ImpactOutage,
					LostMember: lostLabel,
				}
				candidates = append(candidates, stepCandidate{
					id:     ent.ID,
					sev:    model.ImpactOutage,
					reason: fmt.Sprintf("quorum lost (%d/%d surviving, need %d)", surviving, total, ent.Quorum.Required),
					depth:  minD,
				})
			} else if surviving < total {
				quorumMap[ent.ID] = model.QuorumEffect{
					ClusterID:  ent.ID,
					Name:       ent.Name,
					Total:      total,
					Required:   ent.Quorum.Required,
					Surviving:  surviving,
					Status:     model.ImpactDegraded,
					LostMember: lostLabel,
				}
				candidates = append(candidates, stepCandidate{
					id:     ent.ID,
					sev:    model.ImpactDegraded,
					reason: fmt.Sprintf("quorum margin reduced (%d/%d surviving, need %d)", surviving, total, ent.Quorum.Required),
					depth:  minD,
				})
			}
		}

		// 2. Physical/virtual containment: parent --hosts--> child.
		for _, e := range g.Edges {
			if e.Kind != model.EdgeHosts {
				continue
			}
			if !failed[e.From] && !degraded[e.From] {
				continue
			}
			if failed[e.To] {
				continue
			}
			d := depthOf[e.From] + 1
			if failed[e.From] {
				candidates = append(candidates, stepCandidate{
					id:     e.To,
					sev:    model.ImpactOutage,
					reason: fmt.Sprintf("hosted on failed %s", e.From),
					depth:  d,
				})
			} else {
				candidates = append(candidates, stepCandidate{
					id:     e.To,
					sev:    model.ImpactDegraded,
					reason: fmt.Sprintf("hosted on degraded %s", e.From),
					depth:  d,
				})
			}
		}

		// 3. Multi-target placement: workload --runs_on--> compute/host.
		// If a workload has multiple runs_on targets and at least one survives, it is DEGRADED, not OUTAGE.
		for _, ent := range g.SortedEntities() {
			if failed[ent.ID] {
				continue
			}
			var runTargets []string
			var deadTargets []string
			var degradedTargets []string
			for _, e := range g.outgoing[ent.ID] {
				if e.Kind != model.EdgeRunsOn {
					continue
				}
				runTargets = append(runTargets, e.To)
				if failed[e.To] {
					deadTargets = append(deadTargets, e.To)
				} else if degraded[e.To] {
					degradedTargets = append(degradedTargets, e.To)
				}
			}
			if len(deadTargets) == 0 && len(degradedTargets) == 0 {
				continue
			}
			if len(deadTargets) == len(runTargets) {
				d := depthOf[deadTargets[0]] + 1
				candidates = append(candidates, stepCandidate{
					id:     ent.ID,
					sev:    model.ImpactOutage,
					reason: fmt.Sprintf("all runtime target(s) down (%s)", deadTargets[0]),
					depth:  d,
				})
			} else {
				src := ""
				if len(deadTargets) > 0 {
					src = deadTargets[0]
				} else {
					src = degradedTargets[0]
				}
				d := depthOf[src] + 1
				candidates = append(candidates, stepCandidate{
					id:     ent.ID,
					sev:    model.ImpactDegraded,
					reason: fmt.Sprintf("reduced runtime placement (%d/%d targets healthy)", len(runTargets)-len(deadTargets), len(runTargets)),
					depth:  d,
				})
			}
		}

		// 4. Dependencies: consumer --(depends_on|mounts|routes_to)--> dependency.
		for _, e := range g.Edges {
			if e.Kind != model.EdgeDependsOn && e.Kind != model.EdgeMounts && e.Kind != model.EdgeRoutesTo {
				continue
			}
			if failed[e.From] {
				continue
			}
			if !failed[e.To] && !degraded[e.To] {
				continue
			}
			d := depthOf[e.To] + 1
			if failed[e.To] {
				// If dependency has a surviving replication peer, degrade rather than outage.
				if peer, hasPeer := g.survivingReplicationPeer(e.To, failed); hasPeer {
					candidates = append(candidates, stepCandidate{
						id:     e.From,
						sev:    model.ImpactDegraded,
						reason: fmt.Sprintf("%s %s failed; failover peer %s available", e.Kind, e.To, peer),
						depth:  d,
					})
				} else if e.EffectiveCriticality() == model.EdgeCriticalitySoft {
					candidates = append(candidates, stepCandidate{
						id:     e.From,
						sev:    model.ImpactDegraded,
						reason: fmt.Sprintf("soft %s on failed %s", e.Kind, e.To),
						depth:  d,
					})
				} else {
					candidates = append(candidates, stepCandidate{
						id:     e.From,
						sev:    model.ImpactOutage,
						reason: fmt.Sprintf("hard %s on failed %s", e.Kind, e.To),
						depth:  d,
					})
				}
			} else {
				candidates = append(candidates, stepCandidate{
					id:     e.From,
					sev:    model.ImpactDegraded,
					reason: fmt.Sprintf("%s on degraded %s", e.Kind, e.To),
					depth:  d,
				})
			}
		}

		// Apply candidates; OUTAGE always overrides DEGRADED.
		for _, c := range candidates {
			if c.id == targetID {
				continue
			}
			ent, ok := g.Entities[c.id]
			if !ok {
				continue
			}
			prev, exists := impactMap[c.id]
			if c.sev == model.ImpactOutage {
				if !failed[c.id] {
					failed[c.id] = true
					delete(degraded, c.id)
					depthOf[c.id] = c.depth
					impactMap[c.id] = model.ImpactItem{
						EntityID:    ent.ID,
						Name:        ent.Name,
						Kind:        ent.Kind,
						Criticality: ent.Criticality,
						Severity:    model.ImpactOutage,
						Reason:      c.reason,
						Depth:       c.depth,
					}
					changed = true
				}
			} else if c.sev == model.ImpactDegraded {
				if !failed[c.id] && (!exists || prev.Severity != model.ImpactDegraded) {
					degraded[c.id] = true
					if _, hasD := depthOf[c.id]; !hasD {
						depthOf[c.id] = c.depth
					}
					impactMap[c.id] = model.ImpactItem{
						EntityID:    ent.ID,
						Name:        ent.Name,
						Kind:        ent.Kind,
						Criticality: ent.Criticality,
						Severity:    model.ImpactDegraded,
						Reason:      c.reason,
						Depth:       c.depth,
					}
					changed = true
				}
			}
		}

		if !changed {
			break
		}
	}

	report := &model.ImpactReport{
		TargetID:        target.ID,
		TargetName:      target.Name,
		Action:          action,
		OverallSeverity: model.ImpactSafe,
	}

	for _, item := range impactMap {
		if item.Depth == 1 {
			report.Direct = append(report.Direct, item)
		} else {
			report.Transitive = append(report.Transitive, item)
		}
		if item.Severity == model.ImpactOutage {
			if item.Criticality == model.CriticalityCritical {
				report.OverallSeverity = model.ImpactCritical
			} else if report.OverallSeverity != model.ImpactCritical {
				report.OverallSeverity = model.ImpactOutage
			}
		} else if item.Severity == model.ImpactDegraded && report.OverallSeverity == model.ImpactSafe {
			report.OverallSeverity = model.ImpactDegraded
		}
	}

	sortImpact := func(items []model.ImpactItem) {
		sort.Slice(items, func(i, j int) bool {
			if items[i].Severity != items[j].Severity {
				return items[i].Severity == model.ImpactOutage
			}
			if items[i].Depth != items[j].Depth {
				return items[i].Depth < items[j].Depth
			}
			return items[i].EntityID < items[j].EntityID
		})
	}
	sortImpact(report.Direct)
	sortImpact(report.Transitive)

	for _, q := range quorumMap {
		report.QuorumEffects = append(report.QuorumEffects, q)
	}
	sort.Slice(report.QuorumEffects, func(i, j int) bool {
		return report.QuorumEffects[i].ClusterID < report.QuorumEffects[j].ClusterID
	})

	// Evaluate matching guardrails and gather linked runbooks.
	evals, rbs := g.evaluateGuardrailsWithImpact(target, action, report)
	report.Guardrails = evals
	report.Runbooks = rbs

	return report, nil
}

// FindSPOFs ranks every infrastructure entity whose simulated single failure causes OUTAGE to at least one other entity.
func (g *MergedGraph) FindSPOFs() *model.SPOFReport {
	var entries []model.SPOFEntry
	for _, ent := range g.SortedEntities() {
		switch ent.Kind {
		case model.KindCodeUnit, model.KindRunbook, model.KindMonitor, model.KindBackup:
			continue
		}
		rep, err := g.AnalyzeImpact(ent.ID, "failure")
		if err != nil {
			continue
		}
		var outages []string
		var critOutages []string
		degraded := 0
		for _, item := range append(append([]model.ImpactItem(nil), rep.Direct...), rep.Transitive...) {
			if item.Severity == model.ImpactOutage {
				outages = append(outages, item.EntityID)
				if item.Criticality == model.CriticalityCritical {
					critOutages = append(critOutages, item.EntityID)
				}
			} else if item.Severity == model.ImpactDegraded {
				degraded++
			}
		}
		if len(outages) == 0 {
			continue
		}
		sort.Strings(outages)
		sort.Strings(critOutages)
		entries = append(entries, model.SPOFEntry{
			EntityID:         ent.ID,
			Name:             ent.Name,
			Kind:             ent.Kind,
			Layer:            ent.Layer,
			CriticalOutages:  len(critOutages),
			TotalOutages:     len(outages),
			DegradedCount:    degraded,
			AffectedCritical: critOutages,
			AffectedOutages:  outages,
			Criticality:      ent.Criticality,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].CriticalOutages != entries[j].CriticalOutages {
			return entries[i].CriticalOutages > entries[j].CriticalOutages
		}
		if entries[i].TotalOutages != entries[j].TotalOutages {
			return entries[i].TotalOutages > entries[j].TotalOutages
		}
		return entries[i].EntityID < entries[j].EntityID
	})

	return &model.SPOFReport{
		Count:   len(entries),
		Entries: entries,
	}
}

func isVotingMemberEdge(e model.Edge) bool {
	if e.Criticality == model.EdgeCriticalitySoft {
		return false
	}
	if e.Attributes != nil {
		if v, ok := e.Attributes["voting"].(bool); ok && !v {
			return false
		}
	}
	return true
}

func (g *MergedGraph) survivingReplicationPeer(id string, failed map[string]bool) (string, bool) {
	for _, e := range g.outgoing[id] {
		if e.Kind == model.EdgeReplicatesTo && !failed[e.To] {
			if peer, ok := g.Entities[e.To]; ok && peer.Status != model.StatusDown {
				return e.To, true
			}
		}
	}
	for _, e := range g.incoming[id] {
		if e.Kind == model.EdgeReplicatesTo && !failed[e.From] {
			if peer, ok := g.Entities[e.From]; ok && peer.Status != model.StatusDown {
				return e.From, true
			}
		}
	}
	return "", false
}
