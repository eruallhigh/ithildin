package exporter

import (
	_ "embed"
	"encoding/json"
	"html"
	"sort"
	"strings"

	"github.com/mikel/ithildin/internal/graph"
	"github.com/mikel/ithildin/internal/model"
)

type htmlPayload struct {
	Project    string                         `json:"project"`
	Summary    graph.GraphSummary             `json:"summary"`
	Entities   []*model.Entity                `json:"entities"`
	Edges      []model.Edge                   `json:"edges"`
	Drift      []model.DriftFinding           `json:"drift"`
	SPOFs      map[string]model.SPOFEntry     `json:"spofs"`
	Impacts    map[string]*model.ImpactReport `json:"impacts"`
	Guardrails []model.Guardrail              `json:"guardrails"`
	Runbooks   map[string]model.Runbook       `json:"runbooks"`
}

// ExportHTML emits a self-contained, zero-CDN interactive topology map driven purely by the merged graph.
func ExportHTML(g *graph.MergedGraph, projectName string) string {
	if projectName == "" {
		projectName = "Architecture"
	}

	entities := g.SortedEntities()
	impacts := make(map[string]*model.ImpactReport, len(entities))
	spofMap := make(map[string]model.SPOFEntry)
	for _, e := range entities {
		rep, err := g.AnalyzeImpact(e.ID, "failure")
		if err != nil {
			continue
		}
		impacts[e.ID] = rep
		switch e.Kind {
		case model.KindCodeUnit, model.KindRunbook, model.KindMonitor, model.KindBackup:
			continue
		}
		var outages, critOutages []string
		degraded := 0
		for _, item := range rep.Direct {
			if item.Severity == model.ImpactOutage {
				outages = append(outages, item.EntityID)
				if item.Criticality == model.CriticalityCritical {
					critOutages = append(critOutages, item.EntityID)
				}
			} else if item.Severity == model.ImpactDegraded {
				degraded++
			}
		}
		for _, item := range rep.Transitive {
			if item.Severity == model.ImpactOutage {
				outages = append(outages, item.EntityID)
				if item.Criticality == model.CriticalityCritical {
					critOutages = append(critOutages, item.EntityID)
				}
			} else if item.Severity == model.ImpactDegraded {
				degraded++
			}
		}
		if len(outages) > 0 {
			sort.Strings(outages)
			sort.Strings(critOutages)
			spofMap[e.ID] = model.SPOFEntry{
				EntityID:         e.ID,
				Name:             e.Name,
				Kind:             e.Kind,
				Layer:            e.Layer,
				CriticalOutages:  len(critOutages),
				TotalOutages:     len(outages),
				DegradedCount:    degraded,
				AffectedCritical: critOutages,
				AffectedOutages:  outages,
				Criticality:      e.Criticality,
			}
		}
	}

	summary := g.SummaryWithSPOFs(spofMap)

	payload := htmlPayload{
		Project:    projectName,
		Summary:    summary,
		Entities:   entities,
		Edges:      g.Edges,
		Drift:      g.Drift,
		SPOFs:      spofMap,
		Impacts:    impacts,
		Guardrails: g.Guardrails,
		Runbooks:   g.Runbooks,
	}
	jsonBytes, _ := json.Marshal(payload)
	// Prevent accidental </script> breakout inside embedded JSON.
	safeJSON := strings.ReplaceAll(string(jsonBytes), "</", "<\\/")

	var b strings.Builder
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(htmlTemplate, "{{TITLE}}", html.EscapeString(projectName)), "{{DATA_JSON}}", safeJSON))
	return b.String()
}

//go:embed template.html
var htmlTemplate string
