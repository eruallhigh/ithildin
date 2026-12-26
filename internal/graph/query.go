package graph

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// GraphSummary is a compact, token-efficient overview ideal for AI agent orientation.
type GraphSummary struct {
	EntityCount    int            `json:"entity_count"`
	EdgeCount      int            `json:"edge_count"`
	HasObserved    bool           `json:"has_observed"`
	ObservedAt     string         `json:"observed_at,omitempty"`
	ObservedAge    string         `json:"observed_age,omitempty"`
	ObservedStale  bool           `json:"observed_stale,omitempty"`
	ByKind         map[string]int `json:"by_kind"`
	ByLayer        map[string]int `json:"by_layer"`
	Clusters       []ClusterBrief `json:"clusters,omitempty"`
	DriftCounts    map[string]int `json:"drift_counts"`
	SPOFCount      int            `json:"spof_count"`
	TopSPOFs       []string       `json:"top_spofs,omitempty"`
	GuardrailCount int            `json:"guardrail_count"`
	RunbookCount   int            `json:"runbook_count"`
}

// ClusterBrief summarizes a cluster's quorum state.
type ClusterBrief struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Required int    `json:"required,omitempty"`
	Total    int    `json:"total,omitempty"`
	Members  int    `json:"members"`
}

// SearchOpts filters entities in the merged graph.
type SearchOpts struct {
	Kind   string
	Layer  string
	Tag    string
	Status string
	Query  string
}

// NeighborhoodView describes an entity, its nearby relationships, and attached policies.
type NeighborhoodView struct {
	Entity     *model.Entity     `json:"entity"`
	Neighbors  []*model.Entity   `json:"neighbors,omitempty"`
	Edges      []model.Edge      `json:"edges,omitempty"`
	Guardrails []model.Guardrail `json:"guardrails,omitempty"`
	Runbooks   []model.Runbook   `json:"runbooks,omitempty"`
}

// TraceStep represents one hop in a cross-layer path trace.
type TraceStep struct {
	From      string         `json:"from"`
	To        string         `json:"to"`
	Kind      model.EdgeKind `json:"kind"`
	Direction string         `json:"direction"` // forward | reverse
	Label     string         `json:"label,omitempty"`
}

// Summary produces a compact GraphSummary.
func (g *MergedGraph) Summary() GraphSummary {
	s := GraphSummary{
		EntityCount:    len(g.Entities),
		EdgeCount:      len(g.Edges),
		HasObserved:    g.HasObs,
		ObservedAt:     g.ObservedAt,
		ByKind:         make(map[string]int),
		ByLayer:        make(map[string]int),
		DriftCounts:    make(map[string]int),
		GuardrailCount: len(g.Guardrails),
		RunbookCount:   len(g.Runbooks),
	}
	if g.HasObs && g.ObservedAt != "" {
		if t, err := time.Parse(time.RFC3339, g.ObservedAt); err == nil {
			age := g.now().Sub(t)
			s.ObservedAge = formatCompactAge(age)
			maxAge := g.MaxObservedAge
			if maxAge <= 0 {
				maxAge = DefaultMaxObservedAge
			}
			s.ObservedStale = age > maxAge
		}
	}

	for _, e := range g.SortedEntities() {
		s.ByKind[string(e.Kind)]++
		layer := e.Layer
		if layer == "" {
			layer = "unassigned"
		}
		s.ByLayer[layer]++
		if e.Kind == model.KindCluster {
			members := 0
			for _, edge := range g.incoming[e.ID] {
				if edge.Kind == model.EdgeMemberOf {
					members++
				}
			}
			cb := ClusterBrief{ID: e.ID, Name: e.Name, Members: members}
			if e.Quorum != nil {
				cb.Required = e.Quorum.Required
				cb.Total = e.Quorum.Total
			}
			s.Clusters = append(s.Clusters, cb)
		}
	}

	for _, d := range g.Drift {
		s.DriftCounts[string(d.Kind)]++
	}

	spofs := g.FindSPOFs()
	s.SPOFCount = spofs.Count
	for i := 0; i < len(spofs.Entries) && i < 5; i++ {
		s.TopSPOFs = append(s.TopSPOFs, spofs.Entries[i].EntityID)
	}
	return s
}

// SummaryWithSPOFs builds a GraphSummary using a precomputed SPOF map (avoiding duplicate FindSPOFs work).
func (g *MergedGraph) SummaryWithSPOFs(spofMap map[string]model.SPOFEntry) GraphSummary {
	var entries []model.SPOFEntry
	for _, entry := range spofMap {
		entries = append(entries, entry)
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
	g.spofCache = &model.SPOFReport{Count: len(entries), Entries: entries}
	return g.Summary()
}

// Search returns entities matching all supplied filters, sorted by ID.
func (g *MergedGraph) Search(opts SearchOpts) []*model.Entity {
	kind := strings.ToLower(strings.TrimSpace(opts.Kind))
	layer := strings.ToLower(strings.TrimSpace(opts.Layer))
	tag := strings.ToLower(strings.TrimSpace(opts.Tag))
	status := strings.ToLower(strings.TrimSpace(opts.Status))
	q := strings.ToLower(strings.TrimSpace(opts.Query))

	var out []*model.Entity
	for _, e := range g.SortedEntities() {
		if kind != "" && strings.ToLower(string(e.Kind)) != kind {
			continue
		}
		if layer != "" && strings.ToLower(e.Layer) != layer {
			continue
		}
		if status != "" && strings.ToLower(string(e.Status)) != status {
			continue
		}
		if tag != "" && !hasTag(e, tag) {
			continue
		}
		if q != "" && !matchesQuery(e, q) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// GetNeighborhood returns an entity and all connected edges/entities within depth hops.
func (g *MergedGraph) GetNeighborhood(id string, depth int) (*NeighborhoodView, error) {
	return g.GetNeighborhoodDirected(id, depth, "both")
}

// GetNeighborhoodDirected returns an entity and neighbors filtered by direction:
// "both" (default), "out" (downstream dependencies plus parent hosts containment), or "in" (upstream consumers).
func (g *MergedGraph) GetNeighborhoodDirected(id string, depth int, direction string) (*NeighborhoodView, error) {
	id = g.ResolveID(id)
	ent, ok := g.Entities[id]
	if !ok {
		return nil, fmt.Errorf("entity %q not found", id)
	}
	dir := strings.ToLower(strings.TrimSpace(direction))
	if dir == "" {
		dir = "both"
	}
	if dir != "both" && dir != "out" && dir != "in" {
		return nil, fmt.Errorf("invalid direction %q (expected both, out, or in)", direction)
	}
	if depth < 0 {
		depth = 0
	}
	if depth > 4 {
		depth = 4
	}

	visited := map[string]bool{id: true}
	frontier := []string{id}
	edgeSeen := make(map[string]bool)
	var edges []model.Edge

	for d := 0; d < depth && len(frontier) > 0; d++ {
		var next []string
		for _, cur := range frontier {
			if dir == "both" || dir == "out" {
				for _, e := range g.outgoing[cur] {
					key := e.From + "|" + string(e.Kind) + "|" + e.To
					if !edgeSeen[key] {
						edgeSeen[key] = true
						edges = append(edges, e)
					}
					if !visited[e.To] {
						visited[e.To] = true
						next = append(next, e.To)
					}
				}
			}
			for _, e := range g.incoming[cur] {
				// In "out" mode, follow reverse `hosts` edges so workload -> compute -> host works
				// without fanning out into unrelated sibling workloads sharing the host/storage.
				if dir == "out" && e.Kind != model.EdgeHosts {
					continue
				}
				key := e.From + "|" + string(e.Kind) + "|" + e.To
				if !edgeSeen[key] {
					edgeSeen[key] = true
					edges = append(edges, e)
				}
				if !visited[e.From] {
					visited[e.From] = true
					next = append(next, e.From)
				}
			}
		}
		frontier = next
	}

	var neighbors []*model.Entity
	for nid := range visited {
		if nid == id {
			continue
		}
		if ne, exists := g.Entities[nid]; exists {
			neighbors = append(neighbors, ne)
		}
	}
	sort.Slice(neighbors, func(i, j int) bool {
		return neighbors[i].ID < neighbors[j].ID
	})
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		return edges[i].To < edges[j].To
	})

	view := &NeighborhoodView{
		Entity:    ent,
		Neighbors: neighbors,
		Edges:     edges,
	}

	// Collect matching guardrails (any action) and linked runbooks.
	rbSeen := make(map[string]bool)
	for _, gr := range g.Guardrails {
		if guardrailMatchesEntity(gr, ent) {
			view.Guardrails = append(view.Guardrails, gr)
			if gr.RunbookID != "" && !rbSeen[gr.RunbookID] {
				if rb, ok := g.Runbooks[gr.RunbookID]; ok {
					view.Runbooks = append(view.Runbooks, rb)
					rbSeen[gr.RunbookID] = true
				}
			}
		}
	}
	for _, e := range g.outgoing[id] {
		if e.Kind == model.EdgeGovernedBy && !rbSeen[e.To] {
			if rb, ok := g.Runbooks[e.To]; ok {
				view.Runbooks = append(view.Runbooks, rb)
				rbSeen[e.To] = true
			}
		}
	}
	return view, nil
}

// TracePaths finds up to maxPaths shortest cross-layer paths (undirected traversal) between two entities.
func (g *MergedGraph) TracePaths(fromID, toID string, maxDepth int) ([][]TraceStep, error) {
	fromID = g.ResolveID(fromID)
	toID = g.ResolveID(toID)
	if _, ok := g.Entities[fromID]; !ok {
		return nil, fmt.Errorf("source entity %q not found", fromID)
	}
	if _, ok := g.Entities[toID]; !ok {
		return nil, fmt.Errorf("target entity %q not found", toID)
	}
	if fromID == toID {
		return [][]TraceStep{}, nil
	}
	if maxDepth <= 0 {
		maxDepth = 8
	}

	type queueItem struct {
		node string
		path []TraceStep
	}
	visited := map[string]int{fromID: 0}
	queue := []queueItem{{node: fromID}}
	var results [][]TraceStep
	shortest := -1

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		if shortest != -1 && len(cur.path) >= shortest {
			continue
		}
		if len(cur.path) >= maxDepth {
			continue
		}

		// Explore forward and reverse edges to cross all layers seamlessly.
		candidates := make([]struct {
			next string
			step TraceStep
		}, 0, len(g.outgoing[cur.node])+len(g.incoming[cur.node]))

		for _, e := range g.outgoing[cur.node] {
			candidates = append(candidates, struct {
				next string
				step TraceStep
			}{
				next: e.To,
				step: TraceStep{From: e.From, To: e.To, Kind: e.Kind, Direction: "forward", Label: e.Label},
			})
		}
		for _, e := range g.incoming[cur.node] {
			candidates = append(candidates, struct {
				next string
				step TraceStep
			}{
				next: e.From,
				step: TraceStep{From: e.To, To: e.From, Kind: e.Kind, Direction: "reverse", Label: e.Label},
			})
		}

		for _, c := range candidates {
			if _, isEnt := g.Entities[c.next]; !isEnt {
				continue
			}
			newPath := append(append([]TraceStep(nil), cur.path...), c.step)
			if c.next == toID {
				shortest = len(newPath)
				results = append(results, newPath)
				if len(results) >= 5 {
					return results, nil
				}
				continue
			}
			nextDepth := len(newPath)
			if prev, seen := visited[c.next]; seen && prev < nextDepth {
				continue
			}
			visited[c.next] = nextDepth
			queue = append(queue, queueItem{node: c.next, path: newPath})
		}
	}

	return results, nil
}

func hasTag(e *model.Entity, lowerTag string) bool {
	for _, t := range e.Tags {
		if strings.ToLower(t) == lowerTag {
			return true
		}
	}
	return false
}

func matchesQuery(e *model.Entity, lowerQuery string) bool {
	if strings.Contains(strings.ToLower(e.ID), lowerQuery) ||
		strings.Contains(strings.ToLower(e.Name), lowerQuery) ||
		strings.Contains(strings.ToLower(e.Description), lowerQuery) {
		return true
	}
	for _, a := range e.Addresses {
		if strings.Contains(strings.ToLower(a), lowerQuery) {
			return true
		}
	}
	for _, al := range e.Aliases {
		if strings.Contains(strings.ToLower(al), lowerQuery) {
			return true
		}
	}
	for _, t := range e.Tags {
		if strings.Contains(strings.ToLower(t), lowerQuery) {
			return true
		}
	}
	for k, v := range e.Attributes {
		if strings.Contains(strings.ToLower(k), lowerQuery) ||
			strings.Contains(strings.ToLower(fmt.Sprintf("%v", v)), lowerQuery) {
			return true
		}
	}
	return false
}
