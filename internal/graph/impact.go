package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/model"
)

// AnalyzeImpact simulates the failure/disruption of targetID and propagates cross-layer effects
// using an adjacency-driven worklist accounting for containment (hosts/runs_on), cluster quorum
// (member_of), HA replication peers (replicates_to), multi-backend routing (routes_to), and
// hard vs soft dependencies (depends_on/mounts).
func (g *MergedGraph) AnalyzeImpact(targetID, action string) (*model.ImpactReport, error) {
	targetID = g.ResolveID(targetID)
	target, ok := g.Entities[targetID]
	if !ok {
		return nil, fmt.Errorf("entity %q not found", targetID)
	}
	if action == "" {
		action = "failure"
	}

	actLower := strings.ToLower(strings.TrimSpace(action))
	isModify := actLower == "modify" || actLower == "edit" || actLower == "update" || actLower == "upgrade" || actLower == "patch"
	isDrain := actLower == "drain" || actLower == "evacuate" || actLower == "cordon"

	failed := make(map[string]bool)
	degraded := make(map[string]bool)
	if isModify {
		degraded[targetID] = true
	} else {
		failed[targetID] = true
	}
	impactMap := make(map[string]model.ImpactItem)
	quorumMap := make(map[string]model.QuorumEffect)
	depthOf := map[string]int{targetID: 0}

	queue := []string{targetID}
	inQueue := map[string]bool{targetID: true}
	enqueue := func(id string) {
		if !inQueue[id] {
			inQueue[id] = true
			queue = append(queue, id)
		}
	}

	apply := func(id, causeID string, sev model.ImpactSeverity, reason string, depth int) {
		if id == targetID {
			return
		}
		ent, exists := g.Entities[id]
		if !exists {
			return
		}
		if depth < 1 {
			depth = 1
		}
		prev, hasPrev := impactMap[id]
		if sev == model.ImpactOutage {
			if !failed[id] {
				failed[id] = true
				delete(degraded, id)
				depthOf[id] = depth
				impactMap[id] = model.ImpactItem{
					EntityID:    ent.ID,
					Name:        ent.Name,
					Kind:        ent.Kind,
					Criticality: ent.Criticality,
					Severity:    model.ImpactOutage,
					Reason:      reason,
					Depth:       depth,
					CauseID:     causeID,
				}
				enqueue(id)
			}
		} else if sev == model.ImpactDegraded {
			if !failed[id] && (!hasPrev || prev.Severity != model.ImpactDegraded) {
				degraded[id] = true
				if _, hasD := depthOf[id]; !hasD {
					depthOf[id] = depth
				}
				impactMap[id] = model.ImpactItem{
					EntityID:    ent.ID,
					Name:        ent.Name,
					Kind:        ent.Kind,
					Criticality: ent.Criticality,
					Severity:    model.ImpactDegraded,
					Reason:      reason,
					Depth:       depth,
					CauseID:     causeID,
				}
				enqueue(id)
			}
		}
	}

	evalCluster := func(clusterID string) {
		ent, ok := g.Entities[clusterID]
		if !ok || ent.Quorum == nil || failed[clusterID] {
			return
		}
		var members []string
		var failedMembers []string
		var preDownMembers []string
		for _, e := range g.incoming[clusterID] {
			if e.Kind != model.EdgeMemberOf || !isVotingMemberEdge(e) {
				continue
			}
			members = append(members, e.From)
			if failed[e.From] {
				failedMembers = append(failedMembers, e.From)
			} else if m, ok := g.Entities[e.From]; ok && m.Status == model.StatusDown {
				preDownMembers = append(preDownMembers, e.From)
			}
		}
		// Only attribute a quorum effect when this simulated action causes at least one voting member failure.
		if len(failedMembers) == 0 {
			return
		}
		lost := append(append([]string(nil), failedMembers...), preDownMembers...)
		total := ent.Quorum.Total
		if total == 0 {
			total = len(members)
		}
		surviving := total - len(lost)
		if surviving < 0 {
			surviving = 0
		}
		minD := -1
		causeMember := failedMembers[0]
		for _, l := range failedMembers {
			if d, ok := depthOf[l]; ok && (minD == -1 || d+1 < minD) {
				minD = d + 1
				causeMember = l
			}
		}
		if minD < 1 {
			minD = 1
		}

		lostLabel := lost[0]
		if len(lost) > 1 {
			lostLabel = fmt.Sprintf("%s (+%d more)", lost[0], len(lost)-1)
		}

		if surviving < ent.Quorum.Required {
			quorumMap[clusterID] = model.QuorumEffect{
				ClusterID:  ent.ID,
				Name:       ent.Name,
				Total:      total,
				Required:   ent.Quorum.Required,
				Surviving:  surviving,
				Status:     model.ImpactOutage,
				LostMember: lostLabel,
			}
			apply(clusterID, causeMember, model.ImpactOutage, fmt.Sprintf("quorum lost (%d/%d surviving, need %d)", surviving, total, ent.Quorum.Required), minD)
		} else if surviving < total {
			quorumMap[clusterID] = model.QuorumEffect{
				ClusterID:  ent.ID,
				Name:       ent.Name,
				Total:      total,
				Required:   ent.Quorum.Required,
				Surviving:  surviving,
				Status:     model.ImpactDegraded,
				LostMember: lostLabel,
			}
			apply(clusterID, causeMember, model.ImpactDegraded, fmt.Sprintf("quorum margin reduced (%d/%d surviving, need %d)", surviving, total, ent.Quorum.Required), minD)
		}
	}

	evalRunsOn := func(wlID string) {
		if failed[wlID] {
			return
		}
		var runTargets, deadTargets, preDownTargets, degradedTargets []string
		for _, e := range g.outgoing[wlID] {
			if e.Kind != model.EdgeRunsOn {
				continue
			}
			runTargets = append(runTargets, e.To)
			if failed[e.To] {
				deadTargets = append(deadTargets, e.To)
			} else if degraded[e.To] {
				degradedTargets = append(degradedTargets, e.To)
			} else if isEntityPreDown(g.Entities[e.To]) {
				preDownTargets = append(preDownTargets, e.To)
			}
		}
		// Only attribute impact when the simulated action newly affects at least one runtime target.
		if len(deadTargets) == 0 && len(degradedTargets) == 0 {
			return
		}
		unavailable := len(deadTargets) + len(preDownTargets)
		if unavailable == len(runTargets) {
			d := depthOf[deadTargets[0]] + 1
			if isDrain && g.canRescheduleOnDrain(wlID, deadTargets, failed) {
				apply(wlID, deadTargets[0], model.ImpactDegraded, fmt.Sprintf("reschedulable during drain of %s (brief disruption)", deadTargets[0]), d)
			} else {
				apply(wlID, deadTargets[0], model.ImpactOutage, fmt.Sprintf("all runtime target(s) down (%s)", deadTargets[0]), d)
			}
		} else {
			src := ""
			if len(deadTargets) > 0 {
				src = deadTargets[0]
			} else {
				src = degradedTargets[0]
			}
			d := depthOf[src] + 1
			apply(wlID, src, model.ImpactDegraded, fmt.Sprintf("reduced runtime placement (%d/%d targets healthy)", len(runTargets)-unavailable, len(runTargets)), d)
		}
	}

	evalRoutesTo := func(srcID string) {
		if failed[srcID] {
			return
		}
		// Group routes_to targets by EntityKind so cross-layer hops (e.g. route -> vip AND route -> workload)
		// are each treated as required tiers, while multiple same-kind backends remain HA-redundant.
		type routeGroup struct {
			total         int
			hardDead      int
			softDead      int
			preDownHard   int
			preDownSoft   int
			failover      int
			deg           int
			healthy       int
			newlyAffected bool
			firstSrc      string
			firstDead     string
		}
		groups := make(map[string]*routeGroup)
		for _, e := range g.outgoing[srcID] {
			if e.Kind != model.EdgeRoutesTo {
				continue
			}
			kindKey := "unknown"
			if tEnt, ok := g.Entities[e.To]; ok && tEnt.Kind != "" {
				kindKey = string(tEnt.Kind)
			}
			grp := groups[kindKey]
			if grp == nil {
				grp = &routeGroup{}
				groups[kindKey] = grp
			}
			grp.total++
			if failed[e.To] {
				grp.newlyAffected = true
				if grp.firstDead == "" {
					grp.firstDead = e.To
				}
				if grp.firstSrc == "" {
					grp.firstSrc = e.To
				}
				if _, hasPeer := g.survivingReplicationPeer(e.To, failed); hasPeer {
					grp.failover++
				} else if e.EffectiveCriticality() == model.EdgeCriticalitySoft {
					grp.softDead++
				} else {
					grp.hardDead++
				}
			} else if degraded[e.To] {
				grp.newlyAffected = true
				if grp.firstSrc == "" {
					grp.firstSrc = e.To
				}
				grp.deg++
			} else if isEntityPreDown(g.Entities[e.To]) {
				if e.EffectiveCriticality() == model.EdgeCriticalitySoft {
					grp.preDownSoft++
				} else {
					grp.preDownHard++
				}
			} else {
				grp.healthy++
			}
		}
		if len(groups) == 0 {
			return
		}
		keys := make([]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Strings(keys)

		var degKey string
		var degGrp *routeGroup
		for _, k := range keys {
			grp := groups[k]
			if !grp.newlyAffected {
				continue
			}
			d := depthOf[grp.firstSrc] + 1
			totalDead := grp.hardDead + grp.softDead + grp.preDownHard + grp.preDownSoft
			if totalDead == grp.total && (grp.hardDead+grp.preDownHard) > 0 {
				cause := grp.firstDead
				if cause == "" {
					cause = grp.firstSrc
				}
				apply(srcID, cause, model.ImpactOutage, fmt.Sprintf("all %s routing target(s) failed (%s)", k, grp.firstDead), d)
				return
			}
			if degGrp == nil {
				degKey = k
				degGrp = grp
			}
		}
		if degGrp != nil {
			d := depthOf[degGrp.firstSrc] + 1
			apply(srcID, degGrp.firstSrc, model.ImpactDegraded, fmt.Sprintf("reduced %s routing targets (%d/%d healthy)", degKey, degGrp.healthy, degGrp.total), d)
		}
	}

	evalDepEdge := func(e model.Edge) {
		if failed[e.From] {
			return
		}
		if !failed[e.To] && !degraded[e.To] {
			return
		}
		d := depthOf[e.To] + 1
		if failed[e.To] {
			if peer, hasPeer := g.survivingReplicationPeer(e.To, failed); hasPeer {
				apply(e.From, e.To, model.ImpactDegraded, fmt.Sprintf("%s %s failed; failover peer %s available", e.Kind, e.To, peer), d)
			} else if e.EffectiveCriticality() == model.EdgeCriticalitySoft {
				apply(e.From, e.To, model.ImpactDegraded, fmt.Sprintf("soft %s on failed %s", e.Kind, e.To), d)
			} else {
				apply(e.From, e.To, model.ImpactOutage, fmt.Sprintf("hard %s on failed %s", e.Kind, e.To), d)
			}
		} else {
			apply(e.From, e.To, model.ImpactDegraded, fmt.Sprintf("%s on degraded %s", e.Kind, e.To), d)
		}
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		delete(inQueue, u)
		uFailed := failed[u]

		for _, e := range g.outgoing[u] {
			switch e.Kind {
			case model.EdgeHosts:
				if failed[e.To] {
					continue
				}
				d := depthOf[u] + 1
				if uFailed {
					apply(e.To, u, model.ImpactOutage, fmt.Sprintf("hosted on failed %s", u), d)
				} else {
					apply(e.To, u, model.ImpactDegraded, fmt.Sprintf("hosted on degraded %s", u), d)
				}
			case model.EdgeMemberOf:
				if uFailed && isVotingMemberEdge(e) {
					evalCluster(e.To)
				}
			case model.EdgeReplicatesTo:
				// If u just failed and its replication peer p was already failed, consumers of p may lose failover.
				if uFailed && failed[e.To] {
					for _, pe := range g.incoming[e.To] {
						switch pe.Kind {
						case model.EdgeDependsOn, model.EdgeMounts:
							evalDepEdge(pe)
						case model.EdgeRoutesTo:
							evalRoutesTo(pe.From)
						}
					}
				}
			}
		}

		for _, e := range g.incoming[u] {
			switch e.Kind {
			case model.EdgeRunsOn:
				evalRunsOn(e.From)
			case model.EdgeRoutesTo:
				evalRoutesTo(e.From)
			case model.EdgeDependsOn, model.EdgeMounts:
				evalDepEdge(e)
			case model.EdgeReplicatesTo:
				if uFailed && failed[e.From] {
					for _, pe := range g.incoming[e.From] {
						switch pe.Kind {
						case model.EdgeDependsOn, model.EdgeMounts:
							evalDepEdge(pe)
						case model.EdgeRoutesTo:
							evalRoutesTo(pe.From)
						}
					}
				}
			}
		}
	}

	report := &model.ImpactReport{
		TargetID:        target.ID,
		TargetName:      target.Name,
		Action:          action,
		OverallSeverity: model.ImpactSafe,
	}

	clusterLostQuorum := make(map[string]bool)
	for _, q := range quorumMap {
		if q.Status == model.ImpactOutage {
			clusterLostQuorum[q.ClusterID] = true
		}
	}
	isAbsorbedForSeverity := func(id string) bool {
		if _, hasPeer := g.survivingReplicationPeer(id, failed); hasPeer {
			return true
		}
		e, ok := g.Entities[id]
		if !ok || (e.Kind != model.KindCompute && e.Kind != model.KindHost) {
			return false
		}
		hasCluster := false
		for _, edge := range g.outgoing[id] {
			if edge.Kind != model.EdgeMemberOf || !isVotingMemberEdge(edge) {
				continue
			}
			cl, ok := g.Entities[edge.To]
			if !ok || cl.Quorum == nil {
				continue
			}
			hasCluster = true
			if clusterLostQuorum[cl.ID] {
				return false
			}
		}
		return hasCluster
	}

	for _, item := range impactMap {
		if item.Depth == 1 {
			report.Direct = append(report.Direct, item)
		} else {
			report.Transitive = append(report.Transitive, item)
		}
		if item.Severity == model.ImpactOutage {
			if isAbsorbedForSeverity(item.EntityID) {
				if report.OverallSeverity == model.ImpactSafe {
					report.OverallSeverity = model.ImpactDegraded
				}
			} else if item.Criticality == model.CriticalityCritical {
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

	// Evaluate matching guardrails (including blast-radius inheritance) and gather linked runbooks.
	evals, rbs := g.evaluateGuardrailsWithImpact(target, action, report)
	report.Guardrails = evals
	report.Runbooks = rbs

	return report, nil
}

// SPOFOptions tunes signal vs exhaustiveness for automated SPOF detection.
type SPOFOptions struct {
	IncludeAll bool
}

// ClassifySPOF evaluates whether a single entity's failure impact qualifies as a SPOF.
// When includeAll is false, it absorbs HA replication peers whose failover survives,
// surviving quorum-cluster members (when quorum itself survives), and 1:1 leaf route tautologies.
func (g *MergedGraph) ClassifySPOF(ent *model.Entity, rep *model.ImpactReport, includeAll bool) (model.SPOFEntry, bool) {
	if ent == nil || rep == nil {
		return model.SPOFEntry{}, false
	}
	switch ent.Kind {
	case model.KindCodeUnit, model.KindRunbook, model.KindMonitor, model.KindBackup:
		return model.SPOFEntry{}, false
	}

	failedSet := map[string]bool{ent.ID: true}
	for _, item := range rep.Direct {
		if item.Severity == model.ImpactOutage {
			failedSet[item.EntityID] = true
		}
	}
	for _, item := range rep.Transitive {
		if item.Severity == model.ImpactOutage {
			failedSet[item.EntityID] = true
		}
	}

	clusterLostQuorum := make(map[string]bool)
	for _, q := range rep.QuorumEffects {
		if q.Status == model.ImpactOutage {
			clusterLostQuorum[q.ClusterID] = true
		}
	}

	isAbsorbedClusterMember := func(id string) bool {
		e, ok := g.Entities[id]
		if !ok || (e.Kind != model.KindCompute && e.Kind != model.KindHost) {
			return false
		}
		hasQuorumCluster := false
		for _, edge := range g.outgoing[id] {
			if edge.Kind != model.EdgeMemberOf || !isVotingMemberEdge(edge) {
				continue
			}
			cl, ok := g.Entities[edge.To]
			if !ok || cl.Quorum == nil {
				continue
			}
			hasQuorumCluster = true
			if clusterLostQuorum[cl.ID] {
				return false
			}
		}
		return hasQuorumCluster
	}

	var outages []string
	var critOutages []string
	degraded := 0
	processItem := func(item model.ImpactItem) {
		if item.Severity == model.ImpactDegraded {
			degraded++
			return
		}
		if item.Severity != model.ImpactOutage {
			return
		}
		if !includeAll {
			if _, hasPeer := g.survivingReplicationPeer(item.EntityID, failedSet); hasPeer {
				degraded++
				return
			}
			if isAbsorbedClusterMember(item.EntityID) {
				degraded++
				return
			}
		}
		outages = append(outages, item.EntityID)
		if item.Criticality == model.CriticalityCritical {
			critOutages = append(critOutages, item.EntityID)
		}
	}
	for _, item := range rep.Direct {
		processItem(item)
	}
	for _, item := range rep.Transitive {
		processItem(item)
	}
	if len(outages) == 0 {
		return model.SPOFEntry{}, false
	}

	// Filter 1:1 leaf tautologies (e.g. single workload/db/vip -> single route), while preserving
	// shared ingress proxies/VIPs that front multiple routes (routeCount > 1).
	if !includeAll && (ent.Kind == model.KindWorkload || ent.Kind == model.KindDatabase || ent.Kind == model.KindVIP) {
		nonRouteVIP := 0
		routeCount := 0
		for _, id := range outages {
			e := g.Entities[id]
			if e == nil {
				continue
			}
			switch e.Kind {
			case model.KindRoute:
				routeCount++
			case model.KindVIP:
				// Treat fronting VIP alongside route as part of the same ingress path.
			default:
				nonRouteVIP++
			}
		}
		if nonRouteVIP == 0 && routeCount <= 1 {
			return model.SPOFEntry{}, false
		}
	}

	sort.Strings(outages)
	sort.Strings(critOutages)
	return model.SPOFEntry{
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
	}, true
}

// FindSPOFs ranks high-signal single points of failure across the graph.
// HA replication peers, surviving cluster members, and 1:1 leaf route tautologies are filtered by default.
func (g *MergedGraph) FindSPOFs() *model.SPOFReport {
	return g.FindSPOFsWithOptions(SPOFOptions{IncludeAll: false})
}

// FindSPOFsWithOptions ranks single points of failure using the supplied filtering options.
func (g *MergedGraph) FindSPOFsWithOptions(opts SPOFOptions) *model.SPOFReport {
	if !opts.IncludeAll && g.spofCache != nil {
		return g.spofCache
	}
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
		if entry, ok := g.ClassifySPOF(ent, rep, opts.IncludeAll); ok {
			entries = append(entries, entry)
		}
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

	report := &model.SPOFReport{
		Count:   len(entries),
		Entries: entries,
	}
	if !opts.IncludeAll {
		g.spofCache = report
	}
	return report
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

func isEntityPreDown(e *model.Entity) bool {
	return e != nil && (e.Status == model.StatusDown || e.Status == model.StatusStopped)
}

func (g *MergedGraph) canRescheduleOnDrain(wlID string, deadTargets []string, failed map[string]bool) bool {
	ent, ok := g.Entities[wlID]
	if !ok || ent.Kind != model.KindWorkload {
		return false
	}
	if hasTag(ent, "pinned") || hasTag(ent, "local-storage") {
		return false
	}
	if ent.Attributes != nil {
		if v, ok := ent.Attributes["pinned"].(bool); ok && v {
			return false
		}
		if v, ok := ent.Attributes["host_network"].(bool); ok && v {
			return false
		}
		if mgr, ok := ent.Attributes["manager"].(string); ok && mgr == "systemd" {
			return false
		}
		if rt, ok := ent.Attributes["runtime"].(string); ok && rt == "docker" {
			return false
		}
		if kind, ok := ent.Attributes["k8s_kind"].(string); ok && strings.EqualFold(kind, "daemonset") {
			return false
		}
	}
	// Workload can reschedule if any dead compute target belongs to a cluster with >=1 surviving compute member.
	for _, dt := range deadTargets {
		for _, e := range g.outgoing[dt] {
			if e.Kind != model.EdgeMemberOf {
				continue
			}
			for _, mEdge := range g.incoming[e.To] {
				if mEdge.Kind != model.EdgeMemberOf || mEdge.From == dt || failed[mEdge.From] {
					continue
				}
				if peer, ok := g.Entities[mEdge.From]; ok && peer.Kind == model.KindCompute && !isEntityPreDown(peer) {
					return true
				}
			}
		}
	}
	return false
}

func isAutoFailoverReplicationEdge(e model.Edge) bool {
	if e.Criticality == model.EdgeCriticalitySoft {
		return false
	}
	if e.Attributes != nil {
		if v, ok := e.Attributes["auto_failover"].(bool); ok && !v {
			return false
		}
		for _, k := range []string{"failover", "mode"} {
			if s, ok := e.Attributes[k].(string); ok {
				switch strings.ToLower(strings.TrimSpace(s)) {
				case "manual", "async", "backup", "cold":
					return false
				}
			}
		}
	}
	return true
}

func (g *MergedGraph) survivingReplicationPeer(id string, failed map[string]bool) (string, bool) {
	for _, e := range g.outgoing[id] {
		if e.Kind == model.EdgeReplicatesTo && isAutoFailoverReplicationEdge(e) && !failed[e.To] {
			if peer, ok := g.Entities[e.To]; ok && !isEntityPreDown(peer) {
				return e.To, true
			}
		}
	}
	for _, e := range g.incoming[id] {
		if e.Kind == model.EdgeReplicatesTo && isAutoFailoverReplicationEdge(e) && !failed[e.From] {
			if peer, ok := g.Entities[e.From]; ok && !isEntityPreDown(peer) {
				return e.From, true
			}
		}
	}
	return "", false
}
