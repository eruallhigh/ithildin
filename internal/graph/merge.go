package graph

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/model"
)

// MergedGraph combines declared intent with live observed state and drift findings.
type MergedGraph struct {
	Entities   map[string]*model.Entity
	Edges      []model.Edge
	Guardrails []model.Guardrail
	Runbooks   map[string]model.Runbook
	Drift      []model.DriftFinding
	HasObs     bool

	outgoing       map[string][]model.Edge
	incoming       map[string][]model.Edge
	sortedEntities []*model.Entity
	spofCache      *model.SPOFReport
}

// Reconcile merges an IntentDocument and optional ObservedState using default drift rules.
func Reconcile(intent *model.IntentDocument, observed *model.ObservedState) *MergedGraph {
	return ReconcileWithConfig(intent, observed, nil)
}

// ReconcileWithConfig merges an IntentDocument and optional ObservedState, applying DriftConfig filters.
func ReconcileWithConfig(intent *model.IntentDocument, observed *model.ObservedState, driftCfg *model.DriftConfig) *MergedGraph {
	g := &MergedGraph{
		Entities: make(map[string]*model.Entity),
		Runbooks: make(map[string]model.Runbook),
		outgoing: make(map[string][]model.Edge),
		incoming: make(map[string][]model.Edge),
	}

	declaredMap := make(map[string]model.Entity)
	if intent != nil {
		for _, ent := range intent.Entities {
			copyEnt := cloneEntity(ent)
			copyEnt.Declared = true
			if copyEnt.Status == "" {
				copyEnt.Status = model.StatusUnknown
			}
			declaredMap[copyEnt.ID] = copyEnt
			g.Entities[copyEnt.ID] = &copyEnt
		}
		g.Guardrails = append(g.Guardrails, intent.Guardrails...)
		for _, rb := range intent.Runbooks {
			g.Runbooks[rb.ID] = rb
		}
	}

	// Collect observed entities and track which collectors ran and which kinds were observed.
	observedMap := make(map[string]model.Entity)
	observedEdges := make([]model.Edge, 0)
	collectorsRan := make(map[string]bool)
	observedKinds := make(map[model.EntityKind]bool)
	if observed != nil && len(observed.Fragments) > 0 {
		g.HasObs = true
		for _, frag := range observed.Fragments {
			if frag.Collector != "" {
				collectorsRan[frag.Collector] = true
			}
			for _, ent := range frag.Entities {
				copyEnt := cloneEntity(ent)
				copyEnt.Observed = true
				observedKinds[copyEnt.Kind] = true
				if copyEnt.Collector == "" {
					copyEnt.Collector = frag.Collector
				}
				if copyEnt.Status == "" {
					copyEnt.Status = model.StatusHealthy
				}
				if existing, ok := observedMap[copyEnt.ID]; ok {
					// Merge observed attributes when multiple collectors report the same entity.
					merged := mergeEntityValues(existing, copyEnt)
					merged.Observed = true
					observedMap[copyEnt.ID] = merged
				} else {
					observedMap[copyEnt.ID] = copyEnt
				}
			}
			for _, edge := range frag.Edges {
				e := edge
				e.Observed = true
				observedEdges = append(observedEdges, e)
			}
		}
	}

	// Detect MISSING, CONFIG_DRIFT, and DEGRADED against declared entities.
	var declIDs []string
	for id := range declaredMap {
		declIDs = append(declIDs, id)
	}
	sort.Strings(declIDs)

	for _, id := range declIDs {
		decl := declaredMap[id]
		obs, wasObs := observedMap[id]
		if !wasObs {
			// Only report MISSING when observed state exists and either the entity's named collector ran
			// or a collector actually observed entities of this kind (static kinds are excluded unless assigned).
			if g.HasObs && shouldExpectObserved(decl, collectorsRan, observedKinds) {
				sev := "warning"
				if decl.Criticality == model.CriticalityCritical || decl.Criticality == model.CriticalityHigh {
					sev = "critical"
				}
				g.Drift = append(g.Drift, model.DriftFinding{
					Kind:     model.DriftMissing,
					Severity: sev,
					EntityID: id,
					Declared: "present",
					Observed: "absent",
					Message:  fmt.Sprintf("declared %s %q is missing from observed state", decl.Kind, decl.Name),
				})
			}
			continue
		}

		// Merge observed state into entity record (observed status & attributes overlay declared).
		merged := mergeEntityValues(decl, obs)
		merged.Declared = true
		merged.Observed = true
		g.Entities[id] = &merged

		// Track status drift and runtime degradation.
		if obs.Status == model.StatusDown || obs.Status == model.StatusDegraded {
			sev := "warning"
			if obs.Status == model.StatusDown || decl.Criticality == model.CriticalityCritical {
				sev = "critical"
			}
			g.Drift = append(g.Drift, model.DriftFinding{
				Kind:     model.DriftDegraded,
				Severity: sev,
				EntityID: id,
				Field:    "status",
				Declared: string(decl.Status),
				Observed: string(obs.Status),
				Message:  fmt.Sprintf("live status of %q is %s", decl.Name, obs.Status),
			})
		}

		// Track address drift if both declare addresses.
		if len(decl.Addresses) > 0 && len(obs.Addresses) > 0 && !equalStringSlicesUnordered(decl.Addresses, obs.Addresses) {
			g.Drift = append(g.Drift, model.DriftFinding{
				Kind:     model.DriftConfigDrift,
				Severity: "warning",
				EntityID: id,
				Field:    "addresses",
				Declared: decl.Addresses,
				Observed: obs.Addresses,
				Message:  fmt.Sprintf("addresses drifted on %q", decl.Name),
			})
		}

		// Track attribute drift for keys present in both declared and observed.
		var attrKeys []string
		for k := range decl.Attributes {
			attrKeys = append(attrKeys, k)
		}
		sort.Strings(attrKeys)
		for _, k := range attrKeys {
			obsVal, ok := obs.Attributes[k]
			if !ok {
				continue
			}
			declVal := decl.Attributes[k]
			if fmt.Sprintf("%v", declVal) != fmt.Sprintf("%v", obsVal) && !reflect.DeepEqual(declVal, obsVal) {
				g.Drift = append(g.Drift, model.DriftFinding{
					Kind:     model.DriftConfigDrift,
					Severity: "warning",
					EntityID: id,
					Field:    "attributes." + k,
					Declared: declVal,
					Observed: obsVal,
					Message:  fmt.Sprintf("attribute %q drifted on %q", k, decl.Name),
				})
			}
		}
	}

	// Detect UNMANAGED observed entities not declared in intent.
	var obsIDs []string
	for id := range observedMap {
		obsIDs = append(obsIDs, id)
	}
	sort.Strings(obsIDs)

	for _, id := range obsIDs {
		if _, declared := declaredMap[id]; declared {
			continue
		}
		obs := observedMap[id]
		copyEnt := cloneEntity(obs)
		copyEnt.Declared = false
		copyEnt.Observed = true
		g.Entities[id] = &copyEnt
		if !isIgnoredUnmanaged(obs, driftCfg) {
			g.Drift = append(g.Drift, model.DriftFinding{
				Kind:     model.DriftUnmanaged,
				Severity: "info",
				EntityID: id,
				Observed: string(obs.Kind),
				Message:  fmt.Sprintf("observed %s %q is not declared in intent", obs.Kind, obs.Name),
			})
		}
		if obs.Status == model.StatusDown || obs.Status == model.StatusDegraded {
			g.Drift = append(g.Drift, model.DriftFinding{
				Kind:     model.DriftDegraded,
				Severity: "warning",
				EntityID: id,
				Field:    "status",
				Observed: string(obs.Status),
				Message:  fmt.Sprintf("unmanaged entity %q is %s", obs.Name, obs.Status),
			})
		}
	}

	// Merge and deduplicate edges deterministically.
	type edgeKey struct {
		from string
		to   string
		kind model.EdgeKind
	}
	edgeMap := make(map[edgeKey]model.Edge)
	if intent != nil {
		for _, e := range intent.Edges {
			k := edgeKey{e.From, e.To, e.Kind}
			e.Declared = true
			edgeMap[k] = e
		}
	}
	for _, e := range observedEdges {
		if _, ok := g.Entities[e.From]; !ok {
			continue
		}
		if _, ok := g.Entities[e.To]; !ok {
			if e.Kind != model.EdgeGovernedBy {
				continue
			}
			if _, rbOK := g.Runbooks[e.To]; !rbOK {
				continue
			}
		}
		k := edgeKey{e.From, e.To, e.Kind}
		if existing, ok := edgeMap[k]; ok {
			existing.Observed = true
			edgeMap[k] = existing
		} else {
			e.Observed = true
			edgeMap[k] = e
		}
	}

	for _, e := range edgeMap {
		g.Edges = append(g.Edges, e)
	}
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].From != g.Edges[j].From {
			return g.Edges[i].From < g.Edges[j].From
		}
		if g.Edges[i].To != g.Edges[j].To {
			return g.Edges[i].To < g.Edges[j].To
		}
		return g.Edges[i].Kind < g.Edges[j].Kind
	})

	for _, e := range g.Edges {
		g.outgoing[e.From] = append(g.outgoing[e.From], e)
		g.incoming[e.To] = append(g.incoming[e.To], e)
	}

	sort.Slice(g.Drift, func(i, j int) bool {
		if g.Drift[i].EntityID != g.Drift[j].EntityID {
			return g.Drift[i].EntityID < g.Drift[j].EntityID
		}
		if g.Drift[i].Kind != g.Drift[j].Kind {
			return g.Drift[i].Kind < g.Drift[j].Kind
		}
		return g.Drift[i].Field < g.Drift[j].Field
	})

	g.sortedEntities = make([]*model.Entity, 0, len(g.Entities))
	for _, e := range g.Entities {
		g.sortedEntities = append(g.sortedEntities, e)
	}
	sort.Slice(g.sortedEntities, func(i, j int) bool {
		return g.sortedEntities[i].ID < g.sortedEntities[j].ID
	})

	return g
}

// SortedEntities returns all entities sorted deterministically by ID.
func (g *MergedGraph) SortedEntities() []*model.Entity {
	if g.sortedEntities != nil {
		return g.sortedEntities
	}
	out := make([]*model.Entity, 0, len(g.Entities))
	for _, e := range g.Entities {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func shouldExpectObserved(decl model.Entity, collectorsRan map[string]bool, observedKinds map[model.EntityKind]bool) bool {
	if decl.Collector != "" {
		return collectorsRan[decl.Collector]
	}
	// Static documentation/code/backup entities aren't expected from infra collectors unless explicitly assigned.
	switch decl.Kind {
	case model.KindRunbook, model.KindCodeUnit, model.KindDNSZone, model.KindNetwork, model.KindBackup, model.KindRoute, model.KindMonitor:
		return false
	default:
		return observedKinds[decl.Kind]
	}
}

func isIgnoredUnmanaged(obs model.Entity, cfg *model.DriftConfig) bool {
	if cfg == nil {
		return false
	}
	for _, k := range cfg.IgnoreUnmanagedKinds {
		if obs.Kind == k {
			return true
		}
	}
	for _, pfx := range cfg.IgnoreUnmanagedPrefixes {
		if pfx != "" && strings.HasPrefix(obs.ID, pfx) {
			return true
		}
	}
	return false
}

func statusRank(s model.EntityStatus) int {
	switch s {
	case model.StatusDown:
		return 4
	case model.StatusDegraded:
		return 3
	case model.StatusStopped:
		return 2
	case model.StatusHealthy:
		return 1
	default:
		return 0
	}
}

func mergeEntityValues(base, overlay model.Entity) model.Entity {
	out := cloneEntity(base)
	if overlay.Name != "" && out.Name == "" {
		out.Name = overlay.Name
	}
	if overlay.Layer != "" && out.Layer == "" {
		out.Layer = overlay.Layer
	}
	if overlay.Description != "" && out.Description == "" {
		out.Description = overlay.Description
	}
	if overlay.Status != "" && overlay.Status != model.StatusUnknown {
		if out.Observed && overlay.Observed {
			// Among multiple live collectors, the worst reported status wins.
			if statusRank(overlay.Status) > statusRank(out.Status) {
				out.Status = overlay.Status
			}
		} else {
			out.Status = overlay.Status
		}
	}
	if len(overlay.Addresses) > 0 && len(out.Addresses) == 0 {
		out.Addresses = append([]string(nil), overlay.Addresses...)
	}
	if overlay.Quorum != nil && out.Quorum == nil {
		q := *overlay.Quorum
		out.Quorum = &q
	}
	if len(overlay.Attributes) > 0 {
		if out.Attributes == nil {
			out.Attributes = make(map[string]any, len(overlay.Attributes))
		}
		for k, v := range overlay.Attributes {
			if _, exists := out.Attributes[k]; !exists {
				out.Attributes[k] = v
			}
		}
	}
	if len(overlay.Tags) > 0 {
		tagSet := make(map[string]bool, len(out.Tags)+len(overlay.Tags))
		for _, t := range out.Tags {
			tagSet[t] = true
		}
		for _, t := range overlay.Tags {
			tagSet[t] = true
		}
		tags := make([]string, 0, len(tagSet))
		for t := range tagSet {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		out.Tags = tags
	}
	return out
}

func cloneEntity(e model.Entity) model.Entity {
	out := e
	if e.Tags != nil {
		out.Tags = append([]string(nil), e.Tags...)
	}
	if e.Addresses != nil {
		out.Addresses = append([]string(nil), e.Addresses...)
	}
	if e.Attributes != nil {
		out.Attributes = make(map[string]any, len(e.Attributes))
		for k, v := range e.Attributes {
			out.Attributes[k] = v
		}
	}
	if e.Quorum != nil {
		q := *e.Quorum
		out.Quorum = &q
	}
	return out
}

func equalStringSlicesUnordered(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	ac := append([]string(nil), a...)
	bc := append([]string(nil), b...)
	sort.Strings(ac)
	sort.Strings(bc)
	for i := range ac {
		if ac[i] != bc[i] {
			return false
		}
	}
	return true
}
