package planimpact

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/model"
)

// NormalizeRepoURI converts rawPath into a clean slash-separated repo-relative URI.
// It never returns a leading "/" or "../" prefix; out-of-tree absolute paths collapse to filepath.Base.
func NormalizeRepoURI(baseDir, rawPath string) string {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" || rawPath == "-" {
		return ""
	}
	if strings.TrimSpace(baseDir) != "" {
		absBase, err1 := filepath.Abs(baseDir)
		absTarget, err2 := filepath.Abs(rawPath)
		if err1 == nil && err2 == nil {
			if rel, err := filepath.Rel(absBase, absTarget); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
				return filepath.ToSlash(rel)
			}
		}
	}
	p := filepath.ToSlash(filepath.Clean(rawPath))
	if p == "." {
		return ""
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "../") || p == ".." {
		return filepath.Base(p)
	}
	return p
}

// FormatText renders a concise terminal summary of a plan-impact or k8s-impact report.
func FormatText(r *Report) string {
	title := r.Title
	if title == "" {
		title = "Plan Impact"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s (overall severity: %s, mode: %s)\n", title, r.Decision, r.OverallSeverity, r.SourceMode)
	fmt.Fprintf(&b, "Changes: %d create, %d update, %d replace, %d delete (%d analyzed, %d unmapped",
		r.Summary.Creates, r.Summary.Updates, r.Summary.Replaces, r.Summary.Deletes,
		r.Summary.Analyzed, r.Summary.Unmapped)
	if r.Summary.BenignUpdates > 0 {
		fmt.Fprintf(&b, ", %d benign", r.Summary.BenignUpdates)
	}
	b.WriteString(")\n")
	if r.Summary.TotalOutages > 0 || r.Summary.TotalDegraded > 0 {
		fmt.Fprintf(&b, "Blast Radius: %d outage(s) (%d critical), %d degraded\n",
			r.Summary.TotalOutages, r.Summary.CriticalOutages, r.Summary.TotalDegraded)
	}
	for _, ch := range r.Changes {
		actionLabel := ch.PlanAction
		if ch.ReplaceOrder != "" {
			actionLabel = ch.PlanAction + "/" + ch.ReplaceOrder
		}
		fmt.Fprintf(&b, "\n  [%s] %s (%s -> %s) — %s (severity: %s)\n",
			ch.Decision, ch.Address, actionLabel, ch.MappedAction, ch.EntityID, ch.Severity)
		for _, o := range ch.Outages {
			fmt.Fprintf(&b, "    - [OUTAGE] %s (%s): %s\n", o.EntityID, o.Kind, o.Reason)
		}
		for _, d := range ch.Degraded {
			fmt.Fprintf(&b, "    - [DEGRADED] %s (%s): %s\n", d.EntityID, d.Kind, d.Reason)
		}
		for _, q := range ch.QuorumEffects {
			fmt.Fprintf(&b, "    - [QUORUM %s] %s: %d/%d surviving (need %d)\n", q.Status, q.ClusterID, q.Surviving, q.Total, q.Required)
		}
		for _, g := range ch.Guardrails {
			fmt.Fprintf(&b, "    - [%s] %s: %s\n", g.Outcome, g.GuardrailID, g.Message)
		}
		for _, rb := range ch.Runbooks {
			fmt.Fprintf(&b, "    - Runbook %s (%s): %s\n", rb.ID, rb.Name, strings.Join(rb.Commands, " && "))
		}
	}
	return b.String()
}

// FormatMarkdown renders a GitHub PR comment-ready Markdown report with a sticky comment marker
// and an inline Mermaid blast-radius diagram whenever outages/degradations/blocks are present.
func FormatMarkdown(r *Report) string {
	marker := r.Marker
	if marker == "" {
		marker = StickyCommentMarker
	}
	title := r.Title
	if title == "" {
		title = "ithildin Plan Impact"
	}

	var b strings.Builder
	b.WriteString(marker + "\n")

	badge := "✅ PASS"
	switch r.Decision {
	case "BLOCK":
		badge = "🛑 BLOCK"
	case "WARN":
		badge = "⚠️ WARN"
	}

	fmt.Fprintf(&b, "## %s — %s (`%s`)\n\n", title, badge, r.OverallSeverity)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| **Decision** | **%s** |\n", r.Decision)
	fmt.Fprintf(&b, "| **Overall Severity** | `%s` |\n", r.OverallSeverity)
	fmt.Fprintf(&b, "| **Planned Changes** | %d create, %d update, %d replace, %d delete |\n",
		r.Summary.Creates, r.Summary.Updates, r.Summary.Replaces, r.Summary.Deletes)
	fmt.Fprintf(&b, "| **Blast Radius** | **%d** outage(s) (%d critical), **%d** degraded |\n",
		r.Summary.TotalOutages, r.Summary.CriticalOutages, r.Summary.TotalDegraded)
	fmt.Fprintf(&b, "| **Topology Mode** | `%s` (%d analyzed, %d unmapped) |\n\n",
		r.SourceMode, r.Summary.Analyzed, r.Summary.Unmapped)

	if r.Summary.TotalOutages > 0 || r.Summary.TotalDegraded > 0 || r.Summary.Blocked > 0 {
		if mmd := RenderMermaidImpact(r, 16); mmd != "" {
			b.WriteString("### Blast-Radius Graph\n\n```mermaid\n")
			b.WriteString(mmd)
			b.WriteString("```\n\n")
		}
	}

	if len(r.Changes) == 0 {
		b.WriteString("_No modifying or destructive changes matched tracked topology entities._\n")
		return b.String()
	}

	b.WriteString("### Analyzed Resource Changes\n\n")
	b.WriteString("| Decision | Action | Resource | Entity | Severity | Outages | Degraded |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, ch := range r.Changes {
		actionCol := ch.PlanAction
		if ch.ReplaceOrder != "" {
			actionCol = ch.PlanAction + " (" + ch.ReplaceOrder + ")"
		} else if ch.Benign {
			actionCol = ch.PlanAction + " (benign)"
		}
		fmt.Fprintf(&b, "| **%s** | `%s` | `%s` | `%s` | `%s` | %d | %d |\n",
			ch.Decision, mdEsc(actionCol), mdEsc(ch.Address), mdEsc(ch.EntityID), ch.Severity, len(ch.Outages), len(ch.Degraded))
	}
	b.WriteString("\n")

	for _, ch := range r.Changes {
		if ch.Decision == "PASS" && len(ch.Outages) == 0 && len(ch.Degraded) == 0 && len(ch.Guardrails) == 0 {
			continue
		}
		fmt.Fprintf(&b, "<details>\n<summary><strong>[%s]</strong> <code>%s</code> (%s) — %s (%d outages, %d degraded)</summary>\n\n",
			ch.Decision, mdEsc(ch.Address), ch.PlanAction, ch.Severity, len(ch.Outages), len(ch.Degraded))
		if len(ch.Outages) > 0 {
			b.WriteString("**Outages:**\n")
			for _, o := range ch.Outages {
				crit := ""
				if o.Criticality != "" {
					crit = fmt.Sprintf(" [%s]", o.Criticality)
				}
				fmt.Fprintf(&b, "- `%s` (%s)%s — %s\n", mdEsc(o.EntityID), o.Kind, crit, mdEsc(o.Reason))
			}
			b.WriteString("\n")
		}
		if len(ch.Degraded) > 0 {
			b.WriteString("**Degraded:**\n")
			for _, d := range ch.Degraded {
				fmt.Fprintf(&b, "- `%s` (%s) — %s\n", mdEsc(d.EntityID), d.Kind, mdEsc(d.Reason))
			}
			b.WriteString("\n")
		}
		if len(ch.QuorumEffects) > 0 {
			b.WriteString("**Quorum Effects:**\n")
			for _, q := range ch.QuorumEffects {
				fmt.Fprintf(&b, "- `%s`: **%s** (%d/%d votes surviving, need %d)\n", mdEsc(q.ClusterID), q.Status, q.Surviving, q.Total, q.Required)
			}
			b.WriteString("\n")
		}
		if len(ch.Guardrails) > 0 {
			b.WriteString("**Guardrails:**\n")
			for _, g := range ch.Guardrails {
				fmt.Fprintf(&b, "- **[%s]** `%s`: %s\n", g.Outcome, mdEsc(g.GuardrailID), mdEsc(g.Message))
			}
			b.WriteString("\n")
		}
		if len(ch.Runbooks) > 0 {
			b.WriteString("**Runbooks:**\n")
			for _, rb := range ch.Runbooks {
				fmt.Fprintf(&b, "- `%s` (%s): `%s`\n", mdEsc(rb.ID), mdEsc(rb.Name), mdEsc(strings.Join(rb.Commands, " && ")))
			}
			b.WriteString("\n")
		}
		b.WriteString("</details>\n\n")
	}

	return b.String()
}

// RenderMermaidImpact emits a compact Mermaid flowchart LR showing changed resources
// and their downstream outages/degradations, capped at maxNodes for readability.
func RenderMermaidImpact(r *Report, maxNodes int) string {
	if maxNodes <= 0 {
		maxNodes = 16
	}
	nodeIDs := make(map[string]string)
	nodeLabels := make(map[string]string)
	nodeClasses := make(map[string]string)
	order := make([]string, 0)

	addNode := func(key, label, cls string) (string, bool) {
		if id, ok := nodeIDs[key]; ok {
			// Escalate class if more severe.
			if classRank(cls) > classRank(nodeClasses[id]) {
				nodeClasses[id] = cls
			}
			return id, true
		}
		if len(order) >= maxNodes {
			return "", false
		}
		id := fmt.Sprintf("n%d", len(order))
		nodeIDs[key] = id
		nodeLabels[id] = mermaidEsc(label)
		nodeClasses[id] = cls
		order = append(order, id)
		return id, true
	}

	type edge struct{ from, to string }
	seenEdge := make(map[edge]bool)
	var edges []edge

	for _, ch := range r.Changes {
		if ch.Benign || (ch.Decision == "PASS" && len(ch.Outages) == 0 && len(ch.Degraded) == 0) {
			continue
		}
		srcCls := "changed"
		if ch.Decision == "BLOCK" {
			srcCls = "blocked"
		}
		srcLabel := fmt.Sprintf("%s (%s)", ch.Address, ch.PlanAction)
		srcID, ok := addNode(ch.EntityID, srcLabel, srcCls)
		if !ok {
			continue
		}

		// Register nodes in depth order so closer causal ancestors stay within maxNodes.
		type rankedItem struct {
			item model.ImpactItem
			cls  string
			tag  string
		}
		var allItems []rankedItem
		for _, o := range ch.Outages {
			if o.EntityID != ch.EntityID {
				allItems = append(allItems, rankedItem{item: o, cls: "outage", tag: "OUTAGE"})
			}
		}
		for _, d := range ch.Degraded {
			if d.EntityID != ch.EntityID {
				allItems = append(allItems, rankedItem{item: d, cls: "degraded", tag: "DEGRADED"})
			}
		}
		sort.SliceStable(allItems, func(i, j int) bool {
			if allItems[i].item.Depth != allItems[j].item.Depth {
				return allItems[i].item.Depth < allItems[j].item.Depth
			}
			return allItems[i].item.EntityID < allItems[j].item.EntityID
		})
		for _, ri := range allItems {
			addNode(ri.item.EntityID, fmt.Sprintf("%s (%s)", ri.item.EntityID, ri.tag), ri.cls)
		}
		for _, ri := range allItems {
			dstID, ok := nodeIDs[ri.item.EntityID]
			if !ok {
				continue
			}
			parentID := srcID
			if ri.item.CauseID != "" {
				if cid, exists := nodeIDs[ri.item.CauseID]; exists && cid != dstID {
					parentID = cid
				}
			}
			if parentID == dstID {
				continue
			}
			e := edge{parentID, dstID}
			if !seenEdge[e] {
				seenEdge[e] = true
				edges = append(edges, e)
			}
		}
	}

	if len(order) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for _, id := range order {
		fmt.Fprintf(&b, "  %s[\"%s\"]\n", id, nodeLabels[id])
	}
	for _, e := range edges {
		fmt.Fprintf(&b, "  %s --> %s\n", e.from, e.to)
	}
	b.WriteString("  classDef blocked fill:#b91c1c,stroke:#7f1d1d,color:#fff\n")
	b.WriteString("  classDef changed fill:#d97706,stroke:#92400e,color:#fff\n")
	b.WriteString("  classDef outage fill:#dc2626,stroke:#991b1b,color:#fff\n")
	b.WriteString("  classDef degraded fill:#eab308,stroke:#a16207,color:#000\n")

	byClass := make(map[string][]string)
	for _, id := range order {
		cls := nodeClasses[id]
		byClass[cls] = append(byClass[cls], id)
	}
	for _, cls := range []string{"blocked", "changed", "outage", "degraded"} {
		if ids := byClass[cls]; len(ids) > 0 {
			sort.Strings(ids)
			fmt.Fprintf(&b, "  class %s %s\n", strings.Join(ids, ","), cls)
		}
	}
	return b.String()
}

// FormatGitHubAnnotations emits GitHub Actions workflow commands for WARN and BLOCK changes.
func FormatGitHubAnnotations(r *Report) string {
	var b strings.Builder
	for _, ch := range r.Changes {
		if ch.Decision != "BLOCK" && ch.Decision != "WARN" {
			continue
		}
		level := "warning"
		if ch.Decision == "BLOCK" {
			level = "error"
		}
		msg := fmt.Sprintf("%s (%s) -> severity %s: %d outage(s), %d degraded",
			ch.Address, ch.PlanAction, ch.Severity, len(ch.Outages), len(ch.Degraded))
		if len(ch.Guardrails) > 0 {
			msg += " — " + ch.Guardrails[0].Message
		}
		msg = strings.ReplaceAll(msg, "\n", " ")
		file := NormalizeRepoURI("", ch.File)
		if file != "" && ch.Line > 0 {
			fmt.Fprintf(&b, "::%s file=%s,line=%d,title=ithildin %s (%s)::%s\n", level, file, ch.Line, ch.Decision, ch.Severity, msg)
		} else if file != "" {
			fmt.Fprintf(&b, "::%s file=%s,title=ithildin %s (%s)::%s\n", level, file, ch.Decision, ch.Severity, msg)
		} else {
			fmt.Fprintf(&b, "::%s title=ithildin %s (%s)::%s\n", level, ch.Decision, ch.Severity, msg)
		}
	}
	return b.String()
}

// FormatSARIF renders a SARIF 2.1.0 JSON report suitable for GitHub Code Scanning.
func FormatSARIF(r *Report) ([]byte, error) {
	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifLoc struct {
		PhysicalLocation map[string]any      `json:"physicalLocation"`
		LogicalLocations []map[string]string `json:"logicalLocations,omitempty"`
	}
	type sarifResult struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   sarifMsg   `json:"message"`
		Locations []sarifLoc `json:"locations,omitempty"`
	}
	type sarifRule struct {
		ID               string   `json:"id"`
		ShortDescription sarifMsg `json:"shortDescription"`
	}

	defaultURI := "tfplan.json"
	if strings.HasPrefix(r.SourceMode, "k8s") {
		defaultURI = "manifests.yaml"
	}

	results := make([]sarifResult, 0)
	for _, ch := range r.Changes {
		if ch.Decision == "PASS" && ch.Severity == model.ImpactSafe {
			continue
		}
		level := "note"
		ruleID := "ithildin/blast-radius-degraded"
		if ch.Decision == "BLOCK" || ch.Severity == model.ImpactCritical {
			level = "error"
			ruleID = "ithildin/blast-radius-critical"
		} else if ch.Decision == "WARN" || ch.Severity == model.ImpactOutage {
			level = "warning"
			ruleID = "ithildin/blast-radius-outage"
		}
		uri := NormalizeRepoURI("", ch.File)
		if uri == "" || uri == "." {
			uri = defaultURI
		}
		startLine := ch.Line
		if startLine < 1 {
			startLine = 1
		}
		msg := fmt.Sprintf("%s (%s) on %s has %s impact (%d outage(s), %d degraded)",
			ch.Address, ch.PlanAction, ch.EntityID, ch.Severity, len(ch.Outages), len(ch.Degraded))
		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMsg{Text: msg},
			Locations: []sarifLoc{{
				PhysicalLocation: map[string]any{
					"artifactLocation": map[string]string{"uri": uri},
					"region":           map[string]int{"startLine": startLine},
				},
				LogicalLocations: []map[string]string{{"name": ch.Address, "fullyQualifiedName": ch.EntityID}},
			}},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "ithildin",
					"informationUri": "https://github.com/eruallhigh/ithildin",
					"rules": []sarifRule{
						{ID: "ithildin/blast-radius-critical", ShortDescription: sarifMsg{Text: "Critical blast-radius outage or blocked guardrail"}},
						{ID: "ithildin/blast-radius-outage", ShortDescription: sarifMsg{Text: "Downstream service outage detected"}},
						{ID: "ithildin/blast-radius-degraded", ShortDescription: sarifMsg{Text: "Downstream service degradation detected"}},
					},
				},
			},
			"results": results,
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func classRank(cls string) int {
	switch cls {
	case "blocked":
		return 4
	case "outage":
		return 3
	case "changed":
		return 2
	case "degraded":
		return 1
	default:
		return 0
	}
}

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func mermaidEsc(s string) string {
	s = strings.ReplaceAll(s, `"`, `'`)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "<", "(")
	s = strings.ReplaceAll(s, ">", ")")
	return s
}
