package loader

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/eruallhigh/ithildin/internal/model"
)

// AdoptResult summarizes entities and edges written by AdoptObserved.
type AdoptResult struct {
	OutputPath    string
	AddedEntities int
	AddedEdges    int
	Content       string
}

// AdoptObserved generates a starter ithildin/v1 intent YAML file from observed.json,
// skipping already-declared entities/edges and entries filtered by driftCfg.
// Pass outPath="-" or "/dev/stdout" to return the rendered YAML in Content without writing a file.
func AdoptObserved(metaDir string, intent *model.IntentDocument, obs *model.ObservedState, driftCfg *model.DriftConfig, outPath string, force bool) (*AdoptResult, error) {
	if obs == nil || len(obs.Fragments) == 0 {
		return nil, fmt.Errorf("no observed state found in %s (run 'ithildin discover' first)", filepath.Join(metaDir, "state", "observed.json"))
	}
	toStdout := outPath == "-" || outPath == "/dev/stdout"
	if outPath == "" {
		outPath = filepath.Join(metaDir, "intent", "discovered.yaml")
	}
	if !toStdout && !force {
		if _, err := os.Stat(outPath); err == nil {
			return nil, fmt.Errorf("output file %s already exists (use --force to overwrite)", outPath)
		}
	}

	declaredEnts := make(map[string]bool)
	aliasToCanonical := make(map[string]string)
	type edgeKey struct {
		from string
		to   string
		kind model.EdgeKind
	}
	declaredEdges := make(map[edgeKey]bool)
	if intent != nil {
		for _, e := range intent.Entities {
			declaredEnts[e.ID] = true
			for _, a := range e.Aliases {
				if a != "" {
					aliasToCanonical[a] = e.ID
					declaredEnts[a] = true
				}
			}
		}
		for _, edge := range intent.Edges {
			from := edge.From
			if c, ok := aliasToCanonical[from]; ok {
				from = c
			}
			to := edge.To
			if c, ok := aliasToCanonical[to]; ok {
				to = c
			}
			declaredEdges[edgeKey{from, to, edge.Kind}] = true
		}
	}

	isIgnored := func(e model.Entity) bool {
		if driftCfg == nil {
			return false
		}
		for _, k := range driftCfg.IgnoreUnmanagedKinds {
			if e.Kind == k {
				return true
			}
		}
		for _, pfx := range driftCfg.IgnoreUnmanagedPrefixes {
			if pfx != "" && strings.HasPrefix(e.ID, pfx) {
				return true
			}
		}
		return false
	}

	adoptedMap := make(map[string]model.Entity)
	allKnown := make(map[string]bool, len(declaredEnts))
	for id := range declaredEnts {
		allKnown[id] = true
	}

	for _, frag := range obs.Fragments {
		for _, ent := range frag.Entities {
			if ent.ID == "" || declaredEnts[ent.ID] || isIgnored(ent) {
				continue
			}
			allKnown[ent.ID] = true
			if existing, ok := adoptedMap[ent.ID]; ok {
				existing.Addresses = unionSortedStrings(existing.Addresses, ent.Addresses)
				existing.Tags = unionSortedStrings(existing.Tags, ent.Tags)
				if existing.Name == "" {
					existing.Name = ent.Name
				}
				if existing.Layer == "" {
					existing.Layer = ent.Layer
				}
				if existing.Quorum == nil && ent.Quorum != nil {
					q := *ent.Quorum
					existing.Quorum = &q
				}
				if len(ent.Attributes) > 0 {
					if existing.Attributes == nil {
						existing.Attributes = make(map[string]any, len(ent.Attributes))
					}
					for k, v := range ent.Attributes {
						if _, exists := existing.Attributes[k]; !exists {
							existing.Attributes[k] = v
						}
					}
				}
				adoptedMap[ent.ID] = existing
				continue
			}
			cp := model.Entity{
				ID:          ent.ID,
				Kind:        ent.Kind,
				Name:        ent.Name,
				Layer:       ent.Layer,
				Description: ent.Description,
				Criticality: ent.Criticality,
				Collector:   ent.Collector,
				Tags:        unionSortedStrings(nil, ent.Tags),
				Addresses:   unionSortedStrings(nil, ent.Addresses),
			}
			if cp.Collector == "" {
				cp.Collector = frag.Collector
			}
			if cp.Name == "" {
				cp.Name = cp.ID
			}
			if ent.Quorum != nil {
				q := *ent.Quorum
				cp.Quorum = &q
			}
			if len(ent.Attributes) > 0 {
				cp.Attributes = make(map[string]any, len(ent.Attributes))
				for k, v := range ent.Attributes {
					cp.Attributes[k] = v
				}
			}
			adoptedMap[ent.ID] = cp
		}
	}

	var entities []model.Entity
	for _, e := range adoptedMap {
		entities = append(entities, e)
	}
	sort.Slice(entities, func(i, j int) bool {
		return entities[i].ID < entities[j].ID
	})

	seenEdges := make(map[edgeKey]bool)
	var edges []model.Edge
	for _, frag := range obs.Fragments {
		for _, edge := range frag.Edges {
			from := edge.From
			if c, ok := aliasToCanonical[from]; ok {
				from = c
			}
			to := edge.To
			if c, ok := aliasToCanonical[to]; ok {
				to = c
			}
			k := edgeKey{from, to, edge.Kind}
			if declaredEdges[k] || seenEdges[k] {
				continue
			}
			if !allKnown[from] || !allKnown[to] {
				continue
			}
			seenEdges[k] = true
			edges = append(edges, model.Edge{
				From:        from,
				To:          to,
				Kind:        edge.Kind,
				Criticality: edge.Criticality,
				Label:       edge.Label,
			})
		}
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		if edges[i].To != edges[j].To {
			return edges[i].To < edges[j].To
		}
		return edges[i].Kind < edges[j].Kind
	})

	doc := model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities:   entities,
		Edges:      edges,
	}
	raw, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, fmt.Errorf("marshal adopted intent: %w", err)
	}
	header := "# Generated by 'ithildin adopt' from .ithildin/state/observed.json — review and organize as needed.\n"
	content := header + string(raw)

	if !toStdout {
		if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
			return nil, fmt.Errorf("create intent dir: %w", err)
		}
		if err := os.WriteFile(outPath, []byte(content), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", outPath, err)
		}
	}
	return &AdoptResult{
		OutputPath:    outPath,
		AddedEntities: len(entities),
		AddedEdges:    len(edges),
		Content:       content,
	}, nil
}

func unionSortedStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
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
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
