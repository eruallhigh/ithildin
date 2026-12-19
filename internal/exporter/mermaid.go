package exporter

import (
	"fmt"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

// ExportMermaid renders a MergedGraph as a deterministic Mermaid flowchart TB.
func ExportMermaid(g *graph.MergedGraph, projectName string) string {
	groups := make(map[string][]*model.Entity)
	var entityIDs []string
	for _, e := range g.SortedEntities() {
		if e.Kind == model.KindRunbook {
			continue
		}
		entityIDs = append(entityIDs, e.ID)
		layer := e.Layer
		if layer == "" {
			layer = string(e.Kind)
		}
		groups[layer] = append(groups[layer], e)
	}
	identOf := buildUniqueIdents(entityIDs)

	var layers []string
	for l := range groups {
		layers = append(layers, l)
	}
	sort.Strings(layers)
	layerIdentOf := buildUniqueIdents(layers)

	var b strings.Builder
	b.WriteString("flowchart TB\n")
	if projectName != "" {
		b.WriteString(fmt.Sprintf("  %%%% %s\n", escapeMermaid(projectName)))
	}

	for _, layer := range layers {
		sgID := "sg_" + layerIdentOf[layer]
		b.WriteString(fmt.Sprintf("  subgraph %s[\"%s\"]\n", sgID, escapeMermaid(strings.ToUpper(layer))))
		for _, e := range groups[layer] {
			nid := "n_" + identOf[e.ID]
			label := fmt.Sprintf("%s (%s)", e.Name, e.Kind)
			if len(e.Addresses) > 0 {
				label += " - " + e.Addresses[0]
			}
			b.WriteString(fmt.Sprintf("    %s[\"%s\"]\n", nid, escapeMermaid(label)))
		}
		b.WriteString("  end\n")
	}

	b.WriteString("\n")
	for _, edge := range g.Edges {
		if _, ok := g.Entities[edge.From]; !ok {
			continue
		}
		if _, ok := g.Entities[edge.To]; !ok {
			continue
		}
		if g.Entities[edge.To].Kind == model.KindRunbook {
			continue
		}
		from := "n_" + identOf[edge.From]
		to := "n_" + identOf[edge.To]
		lbl := string(edge.Kind)
		if edge.Label != "" {
			lbl = fmt.Sprintf("%s: %s", edge.Kind, edge.Label)
		}
		if edge.Kind == model.EdgeDefinedIn || edge.Kind == model.EdgeBacksUpTo || edge.EffectiveCriticality() == model.EdgeCriticalitySoft {
			b.WriteString(fmt.Sprintf("  %s -. \"%s\" .-> %s\n", from, escapeMermaid(lbl), to))
		} else {
			b.WriteString(fmt.Sprintf("  %s -- \"%s\" --> %s\n", from, escapeMermaid(lbl), to))
		}
	}
	return b.String()
}

func escapeMermaid(s string) string {
	s = strings.ReplaceAll(s, `"`, `'`)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
