package graph

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

const DefaultMaxObservedAge = 24 * time.Hour

// MergedGraph combines declared intent with live observed state and drift findings.
type MergedGraph struct {
	Entities        map[string]*model.Entity
	Edges           []model.Edge
	Guardrails      []model.Guardrail
	Runbooks        map[string]model.Runbook
	Drift           []model.DriftFinding
	HasObs          bool
	ObservedAt      string
	MaxObservedAge  time.Duration
	DefaultOnImpact map[model.ImpactSeverity]string

	outgoing       map[string][]model.Edge
	incoming       map[string][]model.Edge
	aliasIndex     map[string]string
	sortedEntities []*model.Entity
	spofCache      *model.SPOFReport
	nowFn          func() time.Time
}

// Reconcile merges an IntentDocument and optional ObservedState using default drift rules.
func Reconcile(intent *model.IntentDocument, observed *model.ObservedState) *MergedGraph {
	return ReconcileWithConfig(intent, observed, nil)
}

// ReconcileWithConfig merges an IntentDocument and optional ObservedState, applying DriftConfig filters.
func ReconcileWithConfig(intent *model.IntentDocument, observed *model.ObservedState, driftCfg *model.DriftConfig) *MergedGraph {
	return ReconcileWithOptions(intent, observed, driftCfg, nil)
}

// ReconcileWithOptions merges an IntentDocument and optional ObservedState, applying DriftConfig and PolicyConfig.
func ReconcileWithOptions(intent *model.IntentDocument, observed *model.ObservedState, driftCfg *model.DriftConfig, policyCfg *model.PolicyConfig) *MergedGraph {
	defaultPolicy := map[model.ImpactSeverity]string{
		model.ImpactOutage:   "WARN",
		model.ImpactCritical: "BLOCK",
	}
	if policyCfg != nil && len(policyCfg.DefaultOnImpact) > 0 {
		for k, v := range policyCfg.DefaultOnImpact {
			sev := model.ImpactSeverity(strings.ToUpper(strings.TrimSpace(k)))
			out := strings.ToUpper(strings.TrimSpace(v))
			if out == "PASS" || out == "WARN" || out == "BLOCK" {
				defaultPolicy[sev] = out
			}
		}
	}
	g := &MergedGraph{
		Entities:        make(map[string]*model.Entity),
		Runbooks:        make(map[string]model.Runbook),
		MaxObservedAge:  DefaultMaxObservedAge,
		DefaultOnImpact: defaultPolicy,
		outgoing:        make(map[string][]model.Edge),
		incoming:        make(map[string][]model.Edge),
		aliasIndex:      make(map[string]string),
	}
	if driftCfg != nil && strings.TrimSpace(driftCfg.MaxObservedAge) != "" {
		if d, err := ParseDurationExt(driftCfg.MaxObservedAge); err == nil && d > 0 {
			g.MaxObservedAge = d
		}
	}

	declaredMap := make(map[string]model.Entity)
	aliasToCanonical := make(map[string]string)
	if intent != nil {
		for _, ent := range intent.Entities {
			copyEnt := cloneEntity(ent)
			copyEnt.Declared = true
			if copyEnt.Status == "" {
				copyEnt.Status = model.StatusUnknown
			}
			declaredMap[copyEnt.ID] = copyEnt
			g.Entities[copyEnt.ID] = &copyEnt
			for _, a := range copyEnt.Aliases {
				if a != "" && a != copyEnt.ID {
					aliasToCanonical[a] = copyEnt.ID
				}
			}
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
		var newestObs time.Time
		trackTS := func(raw string) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				return
			}
			if t, err := time.Parse(time.RFC3339, raw); err == nil {
				if newestObs.IsZero() || t.After(newestObs) {
					newestObs = t
					g.ObservedAt = t.UTC().Format(time.RFC3339)
				}
			}
		}
		trackTS(observed.CollectedAt)
		for _, frag := range observed.Fragments {
			trackTS(frag.CollectedAt)
			if frag.Collector != "" {
				collectorsRan[frag.Collector] = true
			}
			for _, ent := range frag.Entities {
				copyEnt := cloneEntity(ent)
				if canon, ok := aliasToCanonical[copyEnt.ID]; ok {
					copyEnt.ID = canon
				}
				copyEnt.Observed = true
				observedKinds[copyEnt.Kind] = true
				if copyEnt.Collector == "" {
					copyEnt.Collector = frag.Collector
				}
				if copyEnt.Status == "" {
					copyEnt.Status = model.StatusHealthy
				}
				if existing, ok := observedMap[copyEnt.ID]; ok {
					// When multiple live collectors report the same entity, merge with worst-status and unioned addresses/tags.
					merged := mergeObservedEntities(existing, copyEnt)
					merged.Observed = true
					observedMap[copyEnt.ID] = merged
				} else {
					observedMap[copyEnt.ID] = copyEnt
				}
			}
			for _, edge := range frag.Edges {
				e := edge
				if canon, ok := aliasToCanonical[e.From]; ok {
					e.From = canon
				}
				if canon, ok := aliasToCanonical[e.To]; ok {
					e.To = canon
				}
				e.Observed = true
				observedEdges = append(observedEdges, e)
			}
		}
	}

	// Automatic cross-collector entity unification for unambiguous 1:1 cloud correlation keys
	// (e.g., K8s Node spec.providerID cloud_instance_id <-> Terraform aws_instance id, or unique normalized address).
	unifyRemap := computeCrossCollectorUnification(declaredMap, observedMap)
	for secID, canonID := range unifyRemap {
		sec, ok := observedMap[secID]
		if !ok {
			continue
		}
		delete(observedMap, secID)
		sec.ID = canonID
		if existing, exists := observedMap[canonID]; exists {
			merged := mergeObservedEntities(existing, sec)
			merged.Observed = true
			merged.Aliases = unionSortedStrings(merged.Aliases, []string{secID})
			observedMap[canonID] = merged
		} else {
			sec.Aliases = unionSortedStrings(sec.Aliases, []string{secID})
			observedMap[canonID] = sec
		}
		if declEnt, decExists := g.Entities[canonID]; decExists {
			declEnt.Aliases = unionSortedStrings(declEnt.Aliases, []string{secID})
		}
		aliasToCanonical[secID] = canonID
	}
	resolveID := func(id string) string {
		for i := 0; i < 4; i++ {
			next, ok := aliasToCanonical[id]
			if !ok || next == id {
				break
			}
			id = next
		}
		return id
	}
	for k, v := range aliasToCanonical {
		g.aliasIndex[k] = resolveID(v)
	}
	for i := range observedEdges {
		observedEdges[i].From = resolveID(observedEdges[i].From)
		observedEdges[i].To = resolveID(observedEdges[i].To)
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

		// Reconcile declared intent with live observation: declared metadata/addresses remain canonical
		// (divergences are recorded in Drift), live status updates from observation, tags union, and
		// observed-only attributes fill gaps not specified in intent.
		merged := mergeDeclaredWithObserved(decl, obs)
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
			e.From = resolveID(e.From)
			e.To = resolveID(e.To)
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

	// Automatic cross-layer seam wiring (K8s PV <-> TF EBS/EFS, K8s Route/Ingress <-> TF LB VIP,
	// K8s Node <-> TF EKS/GKE/AKS cluster by name).
	for _, e := range inferCrossLayerEdges(g.Entities) {
		k := edgeKey{e.From, e.To, e.Kind}
		if _, ok := edgeMap[k]; !ok {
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

// ResolveID returns the canonical entity ID for an exact ID or alias (declared or auto-unified).
func (g *MergedGraph) ResolveID(id string) string {
	if g == nil || id == "" {
		return id
	}
	if _, ok := g.Entities[id]; ok {
		return id
	}
	cur := id
	for i := 0; i < 4; i++ {
		next, ok := g.aliasIndex[cur]
		if !ok || next == cur {
			break
		}
		cur = next
		if _, exists := g.Entities[cur]; exists {
			return cur
		}
	}
	return id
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

// mergeObservedEntities combines two observations of the same entity from different live collectors.
// Worst reported status wins; addresses and tags are unioned/deduplicated; attributes fill gaps.
func mergeObservedEntities(existing, incoming model.Entity) model.Entity {
	out := cloneEntity(existing)
	if incoming.Name != "" && out.Name == "" {
		out.Name = incoming.Name
	}
	if incoming.Layer != "" && out.Layer == "" {
		out.Layer = incoming.Layer
	}
	if incoming.Description != "" && out.Description == "" {
		out.Description = incoming.Description
	}
	if incoming.Status != "" && incoming.Status != model.StatusUnknown {
		if statusRank(incoming.Status) > statusRank(out.Status) {
			out.Status = incoming.Status
		}
	}
	if len(incoming.Addresses) > 0 {
		out.Addresses = unionSortedStrings(out.Addresses, incoming.Addresses)
	}
	if incoming.Quorum != nil && out.Quorum == nil {
		q := *incoming.Quorum
		out.Quorum = &q
	}
	if len(incoming.Attributes) > 0 {
		if out.Attributes == nil {
			out.Attributes = make(map[string]any, len(incoming.Attributes))
		}
		for k, v := range incoming.Attributes {
			if _, exists := out.Attributes[k]; !exists {
				out.Attributes[k] = v
			}
		}
	}
	if len(incoming.Tags) > 0 {
		out.Tags = unionSortedStrings(out.Tags, incoming.Tags)
	}
	return out
}

// mergeDeclaredWithObserved preserves canonical declared intent (name, layer, description, addresses,
// quorum, and declared attribute keys) while applying live observed status, unioning tags, and
// supplementing missing fields/attributes from observed state.
func mergeDeclaredWithObserved(decl, obs model.Entity) model.Entity {
	out := cloneEntity(decl)
	if obs.Name != "" && out.Name == "" {
		out.Name = obs.Name
	}
	if obs.Layer != "" && out.Layer == "" {
		out.Layer = obs.Layer
	}
	if obs.Description != "" && out.Description == "" {
		out.Description = obs.Description
	}
	if obs.Status != "" && obs.Status != model.StatusUnknown {
		out.Status = obs.Status
	}
	if len(obs.Addresses) > 0 && len(out.Addresses) == 0 {
		out.Addresses = append([]string(nil), obs.Addresses...)
	}
	if obs.Quorum != nil && out.Quorum == nil {
		q := *obs.Quorum
		out.Quorum = &q
	}
	if len(obs.Attributes) > 0 {
		if out.Attributes == nil {
			out.Attributes = make(map[string]any, len(obs.Attributes))
		}
		for k, v := range obs.Attributes {
			if _, exists := out.Attributes[k]; !exists {
				out.Attributes[k] = v
			}
		}
	}
	if len(obs.Tags) > 0 {
		out.Tags = unionSortedStrings(out.Tags, obs.Tags)
	}
	return out
}

func unionSortedStrings(a, b []string) []string {
	set := make(map[string]bool, len(a)+len(b))
	for _, s := range a {
		if s != "" {
			set[s] = true
		}
	}
	for _, s := range b {
		if s != "" {
			set[s] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// ParseDurationExt parses Go durations (e.g. "12h", "30m") as well as day suffixes (e.g. "7d").
func ParseDurationExt(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if strings.HasSuffix(s, "d") || strings.HasSuffix(s, "D") {
		num := strings.TrimSpace(s[:len(s)-1])
		days, err := strconv.ParseFloat(num, 64)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

func formatCompactAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

func (g *MergedGraph) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func cloneEntity(e model.Entity) model.Entity {
	out := e
	if e.Aliases != nil {
		out.Aliases = append([]string(nil), e.Aliases...)
	}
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

func normalizeCorrelationAddr(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, ':'); idx > 0 && !strings.Contains(s[idx+1:], ":") {
		s = s[:idx]
	}
	return strings.Trim(s, ".")
}

// computeCrossCollectorUnification returns secondaryObservedID -> canonicalID mappings
// when two same-kind entities from different sources share an unambiguous 1:1 cloud_instance_id/id
// or normalized primary hostname/address.
func computeCrossCollectorUnification(declaredMap, observedMap map[string]model.Entity) map[string]string {
	remap := make(map[string]string)
	if len(observedMap) == 0 {
		return remap
	}

	// Build candidate key -> entity IDs per EntityKind from both declared and observed.
	type keyRef struct {
		kind model.EntityKind
		key  string
	}
	owners := make(map[keyRef][]string)
	collectorOf := make(map[string]string)
	isDeclared := make(map[string]bool)

	addKey := func(kind model.EntityKind, key, id string) {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			return
		}
		kr := keyRef{kind: kind, key: key}
		for _, prev := range owners[kr] {
			if prev == id {
				return
			}
		}
		owners[kr] = append(owners[kr], id)
	}

	for id, ent := range declaredMap {
		isDeclared[id] = true
		collectorOf[id] = "__declared__"
		if ent.Attributes != nil {
			if cid, ok := ent.Attributes["cloud_instance_id"].(string); ok {
				addKey(ent.Kind, "inst:"+cid, id)
			}
			if tid, ok := ent.Attributes["id"].(string); ok && strings.HasPrefix(tid, "i-") {
				addKey(ent.Kind, "inst:"+tid, id)
			}
		}
	}

	obsIDs := make([]string, 0, len(observedMap))
	for id := range observedMap {
		obsIDs = append(obsIDs, id)
	}
	sort.Strings(obsIDs)

	for _, id := range obsIDs {
		ent := observedMap[id]
		if _, dec := declaredMap[id]; !dec {
			collectorOf[id] = ent.Collector
		}
		if ent.Attributes != nil {
			if cid, ok := ent.Attributes["cloud_instance_id"].(string); ok {
				addKey(ent.Kind, "inst:"+cid, id)
			}
			if tid, ok := ent.Attributes["id"].(string); ok && (ent.Kind == model.KindCompute || ent.Kind == model.KindHost) {
				addKey(ent.Kind, "inst:"+tid, id)
			}
		}
		if ent.Kind == model.KindVIP || ent.Kind == model.KindDatabase {
			for _, a := range ent.Addresses {
				if na := normalizeCorrelationAddr(a); na != "" && na != "localhost" && na != "127.0.0.1" {
					addKey(ent.Kind, "addr:"+na, id)
				}
			}
		}
	}

	keys := make([]keyRef, 0, len(owners))
	for kr := range owners {
		if len(owners[kr]) == 2 {
			keys = append(keys, kr)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].key < keys[j].key
	})

	for _, kr := range keys {
		pair := owners[kr]
		a, b := pair[0], pair[1]
		if a == b || collectorOf[a] == collectorOf[b] {
			continue
		}
		// Never unify two different declared entities.
		if isDeclared[a] && isDeclared[b] {
			continue
		}
		canon, sec := a, b
		if isDeclared[b] {
			canon, sec = b, a
		} else if !isDeclared[a] {
			// Prefer non-TF canonical ID? Wait: keep deterministic lexicographical ordering.
			if b < a {
				canon, sec = b, a
			}
		}
		if _, exists := remap[sec]; !exists {
			remap[sec] = canon
		}
	}
	return remap
}

// inferCrossLayerEdges synthesizes edges connecting Kubernetes and Terraform/cloud entities
// when unique structural identifiers match across layers.
func inferCrossLayerEdges(entities map[string]*model.Entity) []model.Edge {
	var out []model.Edge
	storageByCloudID := make(map[string]string)
	vipByHost := make(map[string]string)
	dbByEndpoint := make(map[string]string)
	clusterByName := make(map[string]string)

	for id, ent := range entities {
		if ent == nil {
			continue
		}
		switch ent.Kind {
		case model.KindDatabase:
			for _, a := range ent.Addresses {
				if na := normalizeCorrelationAddr(a); na != "" && na != "localhost" && na != "127.0.0.1" {
					dbByEndpoint[na] = id
				}
			}
			if ent.Attributes != nil {
				for _, k := range []string{"endpoint", "address", "fqdn"} {
					if s, ok := ent.Attributes[k].(string); ok {
						if na := normalizeCorrelationAddr(s); na != "" && na != "localhost" && na != "127.0.0.1" {
							dbByEndpoint[na] = id
						}
					}
				}
			}
		case model.KindStorage:
			if ent.Attributes != nil {
				for _, k := range []string{"id", "file_system_id"} {
					if v, ok := ent.Attributes[k].(string); ok && v != "" && !strings.HasPrefix(id, "storage:k8s/") {
						storageByCloudID[strings.TrimSpace(v)] = id
					}
				}
			}
		case model.KindVIP:
			for _, a := range ent.Addresses {
				if na := normalizeCorrelationAddr(a); na != "" {
					if _, dup := vipByHost[na]; !dup {
						vipByHost[na] = id
					}
				}
			}
		case model.KindCluster:
			if strings.Contains(id, ":tf:") && ent.Name != "" {
				clusterByName[strings.ToLower(strings.TrimSpace(ent.Name))] = id
			}
		}
	}

	ids := make([]string, 0, len(entities))
	for id := range entities {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		ent := entities[id]
		if ent == nil {
			continue
		}
		switch ent.Kind {
		case model.KindStorage:
			if ent.Attributes == nil {
				continue
			}
			for _, k := range []string{"volume_handle", "filesystem_id"} {
				if v, ok := ent.Attributes[k].(string); ok && v != "" {
					if targetID, found := storageByCloudID[strings.TrimSpace(v)]; found && targetID != id {
						out = append(out, model.Edge{From: id, To: targetID, Kind: model.EdgeDependsOn})
						break
					}
				}
			}
		case model.KindRoute:
			if ent.Attributes == nil {
				continue
			}
			if lbHost, ok := ent.Attributes["lb_hostname"].(string); ok && lbHost != "" {
				if targetID, found := vipByHost[normalizeCorrelationAddr(lbHost)]; found && targetID != id {
					out = append(out, model.Edge{From: id, To: targetID, Kind: model.EdgeRoutesTo})
				}
			}
		case model.KindCluster:
			if !strings.Contains(id, ":tf:") && ent.Name != "" {
				if targetID, found := clusterByName[strings.ToLower(strings.TrimSpace(ent.Name))]; found && targetID != id {
					out = append(out, model.Edge{From: id, To: targetID, Kind: model.EdgeDependsOn})
				}
			}
		case model.KindWorkload, model.KindVIP, model.KindNetwork:
			var candidates []string
			candidates = append(candidates, ent.Addresses...)
			if ent.Attributes != nil {
				if extName, ok := ent.Attributes["external_name"].(string); ok && extName != "" {
					candidates = append(candidates, extName)
				}
				if extList, ok := ent.Attributes["external_endpoints"].([]string); ok {
					candidates = append(candidates, extList...)
				} else if extAny, ok := ent.Attributes["external_endpoints"].([]any); ok {
					for _, item := range extAny {
						if s, ok := item.(string); ok && s != "" {
							candidates = append(candidates, s)
						}
					}
				}
			}
			for _, raw := range candidates {
				if dbID, found := dbByEndpoint[normalizeCorrelationAddr(raw)]; found && dbID != id {
					out = append(out, model.Edge{From: id, To: dbID, Kind: model.EdgeDependsOn})
				}
			}
		}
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
