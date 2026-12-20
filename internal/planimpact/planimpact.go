package planimpact

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/collector"
	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

// StickyCommentMarker is embedded in Markdown output so CI workflows can update
// a single PR comment in place rather than posting duplicates.
const StickyCommentMarker = "<!-- ithildin-plan-impact -->"

// Report summarizes the cross-layer blast radius of a Terraform/OpenTofu plan.
type Report struct {
	Decision        string               `json:"decision"`         // PASS, WARN, BLOCK
	OverallSeverity model.ImpactSeverity `json:"overall_severity"` // SAFE, DEGRADED, OUTAGE, CRITICAL
	SourceMode      string               `json:"source_mode"`      // project, plan-only
	Summary         Summary              `json:"summary"`
	Changes         []ResourceImpact     `json:"changes,omitempty"`
	Unmapped        []UnmappedChange     `json:"unmapped,omitempty"`
}

// Summary holds aggregate counts for the plan.
type Summary struct {
	Creates         int `json:"creates"`
	Updates         int `json:"updates"`
	Replaces        int `json:"replaces"`
	Deletes         int `json:"deletes"`
	NoOps           int `json:"no_ops"`
	Analyzed        int `json:"analyzed"`
	Unmapped        int `json:"unmapped"`
	Blocked         int `json:"blocked"`
	Warned          int `json:"warned"`
	TotalOutages    int `json:"total_outages"`
	CriticalOutages int `json:"critical_outages"`
	TotalDegraded   int `json:"total_degraded"`
}

// ResourceImpact holds the blast-radius and guardrail evaluation for a single planned resource change.
type ResourceImpact struct {
	Address       string                      `json:"address"`
	ResourceType  string                      `json:"resource_type"`
	PlanAction    string                      `json:"plan_action"` // create, update, replace, delete
	MappedAction  string                      `json:"mapped_action,omitempty"`
	EntityID      string                      `json:"entity_id"`
	EntityName    string                      `json:"entity_name,omitempty"`
	Decision      string                      `json:"decision"`
	Severity      model.ImpactSeverity        `json:"severity"`
	Outages       []model.ImpactItem          `json:"outages,omitempty"`
	Degraded      []model.ImpactItem          `json:"degraded,omitempty"`
	QuorumEffects []model.QuorumEffect        `json:"quorum_effects,omitempty"`
	Guardrails    []model.GuardrailEvaluation `json:"guardrails,omitempty"`
	Runbooks      []model.Runbook             `json:"runbooks,omitempty"`
}

// UnmappedChange records a planned resource change that did not match any topology entity.
type UnmappedChange struct {
	Address      string `json:"address"`
	ResourceType string `json:"resource_type"`
	PlanAction   string `json:"plan_action"`
}

type tfPlanDocument struct {
	FormatVersion   string             `json:"format_version"`
	PriorState      json.RawMessage    `json:"prior_state"`
	Configuration   *tfConfiguration   `json:"configuration"`
	ResourceChanges []tfResourceChange `json:"resource_changes"`
}

type tfConfiguration struct {
	RootModule *tfConfigModule `json:"root_module"`
}

type tfConfigModule struct {
	Resources   []tfConfigResource      `json:"resources"`
	ModuleCalls map[string]tfModuleCall `json:"module_calls"`
}

type tfModuleCall struct {
	Module *tfConfigModule `json:"module"`
}

type tfConfigResource struct {
	Address     string         `json:"address"`
	Mode        string         `json:"mode"`
	Type        string         `json:"type"`
	Name        string         `json:"name"`
	Expressions map[string]any `json:"expressions"`
	DependsOn   []string       `json:"depends_on"`
}

type tfResourceChange struct {
	Address       string `json:"address"`
	ModuleAddress string `json:"module_address"`
	Mode          string `json:"mode"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	Index         any    `json:"index"`
	Change        struct {
		Actions []string `json:"actions"`
	} `json:"change"`
}

// AnalyzeTerraformPlan evaluates the blast radius and guardrails for every destructive or
// modifying resource change in a `terraform show -json <tfplan>` / `tofu show -json <tfplan>` payload.
// If baseGraph is nil, an in-memory graph is synthesized from the plan's own prior_state.
func AnalyzeTerraformPlan(baseGraph *graph.MergedGraph, planJSON []byte) (*Report, error) {
	var doc tfPlanDocument
	if err := json.Unmarshal(planJSON, &doc); err != nil {
		return nil, fmt.Errorf("parse terraform plan JSON: %w", err)
	}
	if doc.FormatVersion == "" && doc.ResourceChanges == nil && len(doc.PriorState) == 0 {
		return nil, fmt.Errorf("input does not look like a Terraform/OpenTofu plan JSON (missing format_version and resource_changes)")
	}

	g, sourceMode, err := buildAnalysisGraph(baseGraph, doc.PriorState, doc.Configuration)
	if err != nil {
		return nil, err
	}

	// Build lookup index from terraform_address -> entity ID.
	addrIndex := make(map[string]string, len(g.Entities))
	for _, ent := range g.SortedEntities() {
		if ent.Attributes != nil {
			if addr, ok := ent.Attributes["terraform_address"].(string); ok && addr != "" {
				addrIndex[addr] = ent.ID
			}
		}
	}

	report := &Report{
		Decision:        "PASS",
		OverallSeverity: model.ImpactSafe,
		SourceMode:      sourceMode,
	}

	outageSet := make(map[string]model.Criticality)
	degradedSet := make(map[string]bool)

	for _, rc := range doc.ResourceChanges {
		if rc.Mode != "" && rc.Mode != "managed" {
			continue
		}
		planAction := classifyPlanActions(rc.Change.Actions)
		switch planAction {
		case "no-op":
			report.Summary.NoOps++
			continue
		case "create":
			report.Summary.Creates++
			continue
		case "update":
			report.Summary.Updates++
		case "replace":
			report.Summary.Replaces++
		case "delete":
			report.Summary.Deletes++
		default:
			continue
		}

		entID := resolveEntityID(g, addrIndex, rc)
		if entID == "" {
			report.Summary.Unmapped++
			report.Unmapped = append(report.Unmapped, UnmappedChange{
				Address:      rc.Address,
				ResourceType: rc.Type,
				PlanAction:   planAction,
			})
			continue
		}

		mappedAction := "modify"
		if planAction == "delete" || planAction == "replace" {
			mappedAction = "delete"
		}

		imp, err := g.AnalyzeImpact(entID, mappedAction)
		if err != nil {
			return nil, fmt.Errorf("impact %s (%s): %w", rc.Address, entID, err)
		}
		pf, err := g.EvaluatePreflight(entID, mappedAction)
		if err != nil {
			return nil, fmt.Errorf("preflight %s (%s): %w", rc.Address, entID, err)
		}

		var outages, degraded []model.ImpactItem
		if imp != nil {
			for _, item := range append(append([]model.ImpactItem(nil), imp.Direct...), imp.Transitive...) {
				switch item.Severity {
				case model.ImpactOutage:
					outages = append(outages, item)
					if prev, exists := outageSet[item.EntityID]; !exists || item.Criticality == model.CriticalityCritical {
						outageSet[item.EntityID] = item.Criticality
						_ = prev
					}
				case model.ImpactDegraded:
					degraded = append(degraded, item)
					degradedSet[item.EntityID] = true
				}
			}
		}

		ent := g.Entities[entID]
		entName := entID
		if ent != nil && ent.Name != "" {
			entName = ent.Name
		}

		sev := pf.Impact
		var quorumEffects []model.QuorumEffect
		if imp != nil {
			sev = imp.OverallSeverity
			quorumEffects = imp.QuorumEffects
		}

		ri := ResourceImpact{
			Address:       rc.Address,
			ResourceType:  rc.Type,
			PlanAction:    planAction,
			MappedAction:  mappedAction,
			EntityID:      entID,
			EntityName:    entName,
			Decision:      pf.Decision,
			Severity:      sev,
			Outages:       outages,
			Degraded:      degraded,
			QuorumEffects: quorumEffects,
			Guardrails:    pf.Guardrails,
			Runbooks:      pf.Runbooks,
		}
		report.Changes = append(report.Changes, ri)
		report.Summary.Analyzed++

		if pf.Decision == "BLOCK" {
			report.Summary.Blocked++
		} else if pf.Decision == "WARN" {
			report.Summary.Warned++
		}
		if decisionRank(pf.Decision) > decisionRank(report.Decision) {
			report.Decision = pf.Decision
		}
		if severityRank(sev) > severityRank(report.OverallSeverity) {
			report.OverallSeverity = sev
		}
	}

	for id, crit := range outageSet {
		report.Summary.TotalOutages++
		if crit == model.CriticalityCritical {
			report.Summary.CriticalOutages++
		}
		delete(degradedSet, id)
	}
	report.Summary.TotalDegraded = len(degradedSet)

	sort.Slice(report.Changes, func(i, j int) bool {
		if di, dj := decisionRank(report.Changes[i].Decision), decisionRank(report.Changes[j].Decision); di != dj {
			return di > dj
		}
		if si, sj := severityRank(report.Changes[i].Severity), severityRank(report.Changes[j].Severity); si != sj {
			return si > sj
		}
		return report.Changes[i].Address < report.Changes[j].Address
	})
	sort.Slice(report.Unmapped, func(i, j int) bool {
		return report.Unmapped[i].Address < report.Unmapped[j].Address
	})

	return report, nil
}

func buildAnalysisGraph(baseGraph *graph.MergedGraph, priorStateRaw json.RawMessage, cfg *tfConfiguration) (*graph.MergedGraph, string, error) {
	var priorFrag *model.GraphFragment
	if len(priorStateRaw) > 0 && string(priorStateRaw) != "null" {
		frag, err := collector.ParseTerraformStateBytes("terraform-plan", [][]byte{priorStateRaw})
		if err != nil {
			return nil, "", fmt.Errorf("parse plan prior_state: %w", err)
		}
		priorFrag = frag
	}

	if priorFrag != nil && cfg != nil && cfg.RootModule != nil {
		augmentFragmentWithConfigRefs(priorFrag, cfg.RootModule)
	}

	if baseGraph == nil {
		obs := &model.ObservedState{}
		if priorFrag != nil {
			obs.Fragments = []model.GraphFragment{*priorFrag}
		}
		g := graph.Reconcile(&model.IntentDocument{APIVersion: model.SchemaVersion}, obs)
		return g, "plan-only", nil
	}

	if priorFrag == nil || len(priorFrag.Entities) == 0 {
		return baseGraph, "project", nil
	}

	// Augment a shallow copy of the project's merged graph with any prior_state entities/edges
	// not already present, preserving all declared guardrails, runbooks, and default policy.
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Guardrails: baseGraph.Guardrails,
	}
	rbKeys := make([]string, 0, len(baseGraph.Runbooks))
	for id := range baseGraph.Runbooks {
		rbKeys = append(rbKeys, id)
	}
	sort.Strings(rbKeys)
	for _, id := range rbKeys {
		intent.Runbooks = append(intent.Runbooks, baseGraph.Runbooks[id])
	}
	for _, ent := range baseGraph.SortedEntities() {
		intent.Entities = append(intent.Entities, *ent)
	}
	intent.Edges = append(intent.Edges, baseGraph.Edges...)

	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{*priorFrag},
	}
	augmented := graph.Reconcile(intent, obs)
	augmented.DefaultOnImpact = baseGraph.DefaultOnImpact
	augmented.ObservedAt = baseGraph.ObservedAt
	return augmented, "project", nil
}

// augmentFragmentWithConfigRefs extracts implicit dependencies from Terraform plan
// `configuration.root_module.resources[].expressions.*.references` and explicit `depends_on`,
// wiring depends_on / routes_to edges onto matching entities in priorFrag.
func augmentFragmentWithConfigRefs(frag *model.GraphFragment, root *tfConfigModule) {
	if frag == nil || root == nil || len(frag.Entities) == 0 {
		return
	}
	// Map base resource address (without [index]) and exact address -> entity IDs.
	addrToIDs := make(map[string][]string)
	entityKind := make(map[string]model.EntityKind, len(frag.Entities))
	for _, ent := range frag.Entities {
		entityKind[ent.ID] = ent.Kind
		if ent.Attributes == nil {
			continue
		}
		addr, _ := ent.Attributes["terraform_address"].(string)
		if addr == "" {
			continue
		}
		addrToIDs[addr] = append(addrToIDs[addr], ent.ID)
		if idx := strings.IndexByte(addr, '['); idx > 0 {
			base := addr[:idx]
			addrToIDs[base] = append(addrToIDs[base], ent.ID)
		}
	}

	type edgeKey struct {
		from string
		to   string
		kind model.EdgeKind
	}
	seen := make(map[edgeKey]bool, len(frag.Edges))
	for _, e := range frag.Edges {
		seen[edgeKey{e.From, e.To, e.Kind}] = true
	}

	var walk func(prefix string, mod *tfConfigModule)
	walk = func(prefix string, mod *tfConfigModule) {
		if mod == nil {
			return
		}
		for _, r := range mod.Resources {
			if r.Mode != "" && r.Mode != "managed" {
				continue
			}
			fullAddr := r.Address
			if fullAddr == "" && r.Type != "" && r.Name != "" {
				fullAddr = r.Type + "." + r.Name
			}
			if prefix != "" && !strings.HasPrefix(fullAddr, prefix+".") {
				fullAddr = prefix + "." + fullAddr
			}
			srcIDs := addrToIDs[fullAddr]
			if len(srcIDs) == 0 {
				continue
			}

			var refs []string
			refs = append(refs, r.DependsOn...)
			collectExprRefs(r.Expressions, &refs)

			for _, ref := range refs {
				refAddr := normalizeTFRef(prefix, ref)
				if refAddr == "" || refAddr == fullAddr {
					continue
				}
				dstIDs := addrToIDs[refAddr]
				for _, srcID := range srcIDs {
					kind := model.EdgeDependsOn
					if entityKind[srcID] == model.KindRoute {
						kind = model.EdgeRoutesTo
					}
					for _, dstID := range dstIDs {
						if srcID == dstID {
							continue
						}
						k := edgeKey{srcID, dstID, kind}
						if seen[k] {
							continue
						}
						seen[k] = true
						frag.Edges = append(frag.Edges, model.Edge{From: srcID, To: dstID, Kind: kind})
					}
				}
			}
		}
		callNames := make([]string, 0, len(mod.ModuleCalls))
		for name := range mod.ModuleCalls {
			callNames = append(callNames, name)
		}
		sort.Strings(callNames)
		for _, name := range callNames {
			call := mod.ModuleCalls[name]
			if call.Module == nil {
				continue
			}
			nextPrefix := "module." + name
			if prefix != "" {
				nextPrefix = prefix + ".module." + name
			}
			walk(nextPrefix, call.Module)
		}
	}
	walk("", root)

	sort.Slice(frag.Edges, func(i, j int) bool {
		if frag.Edges[i].From != frag.Edges[j].From {
			return frag.Edges[i].From < frag.Edges[j].From
		}
		if frag.Edges[i].To != frag.Edges[j].To {
			return frag.Edges[i].To < frag.Edges[j].To
		}
		return frag.Edges[i].Kind < frag.Edges[j].Kind
	})
}

func collectExprRefs(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		if rawRefs, ok := t["references"].([]any); ok {
			for _, item := range rawRefs {
				if s, ok := item.(string); ok && s != "" {
					*out = append(*out, s)
				}
			}
		}
		for k, val := range t {
			if k == "references" {
				continue
			}
			collectExprRefs(val, out)
		}
	case []any:
		for _, item := range t {
			collectExprRefs(item, out)
		}
	}
}

// normalizeTFRef reduces a Terraform expression reference such as
// "aws_db_instance.main.endpoint" or "aws_instance.app[0].private_ip" to its resource address.
func normalizeTFRef(modulePrefix, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	parts := strings.Split(ref, ".")
	if len(parts) < 2 {
		return ""
	}
	switch parts[0] {
	case "var", "local", "data", "path", "terraform", "each", "count", "self":
		return ""
	}
	// Preserve module.<name> prefixes if present, then take <type>.<name> (stripping any [idx] or trailing attributes).
	i := 0
	var out []string
	for i+1 < len(parts) && parts[i] == "module" {
		out = append(out, "module", parts[i+1])
		i += 2
	}
	if i+1 >= len(parts) {
		return ""
	}
	rtype := parts[i]
	rname := parts[i+1]
	if idx := strings.IndexByte(rname, '['); idx > 0 {
		rname = rname[:idx]
	}
	if rtype == "" || rname == "" {
		return ""
	}
	out = append(out, rtype, rname)
	addr := strings.Join(out, ".")
	if modulePrefix != "" && !strings.HasPrefix(addr, "module.") {
		addr = modulePrefix + "." + addr
	}
	return addr
}

func classifyPlanActions(actions []string) string {
	if len(actions) == 0 {
		return "no-op"
	}
	hasCreate, hasDelete, hasUpdate := false, false, false
	for _, a := range actions {
		switch a {
		case "create":
			hasCreate = true
		case "delete":
			hasDelete = true
		case "update":
			hasUpdate = true
		}
	}
	switch {
	case hasCreate && hasDelete:
		return "replace"
	case hasDelete:
		return "delete"
	case hasUpdate:
		return "update"
	case hasCreate:
		return "create"
	default:
		return "no-op"
	}
}

func resolveEntityID(g *graph.MergedGraph, addrIndex map[string]string, rc tfResourceChange) string {
	if id, ok := addrIndex[rc.Address]; ok {
		return id
	}
	if id, ok := collector.TerraformEntityID(rc.Type, rc.Name, rc.Index, rc.Index != nil); ok {
		if _, exists := g.Entities[id]; exists {
			return id
		}
	}
	if id, ok := collector.TerraformEntityID(rc.Type, rc.Name, nil, false); ok {
		if _, exists := g.Entities[id]; exists {
			return id
		}
	}
	return ""
}

func decisionRank(d string) int {
	switch d {
	case "BLOCK":
		return 3
	case "WARN":
		return 2
	case "PASS":
		return 1
	default:
		return 0
	}
}

func severityRank(s model.ImpactSeverity) int {
	switch s {
	case model.ImpactCritical:
		return 4
	case model.ImpactOutage:
		return 3
	case model.ImpactDegraded:
		return 2
	case model.ImpactSafe:
		return 1
	default:
		return 0
	}
}

// ShouldFail returns true if the report decision violates failOn ("none", "warn", "block").
func ShouldFail(r *Report, failOn string) bool {
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none", "":
		return false
	case "warn":
		return r.Decision == "WARN" || r.Decision == "BLOCK"
	case "block":
		return r.Decision == "BLOCK"
	default:
		return r.Decision == "BLOCK"
	}
}

// FormatText renders a concise terminal summary of a plan-impact report.
func FormatText(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Plan Impact: %s (overall severity: %s, mode: %s)\n", r.Decision, r.OverallSeverity, r.SourceMode)
	fmt.Fprintf(&b, "Changes: %d create, %d update, %d replace, %d delete (%d analyzed, %d unmapped)\n",
		r.Summary.Creates, r.Summary.Updates, r.Summary.Replaces, r.Summary.Deletes,
		r.Summary.Analyzed, r.Summary.Unmapped)
	if r.Summary.TotalOutages > 0 || r.Summary.TotalDegraded > 0 {
		fmt.Fprintf(&b, "Blast Radius: %d outage(s) (%d critical), %d degraded\n",
			r.Summary.TotalOutages, r.Summary.CriticalOutages, r.Summary.TotalDegraded)
	}
	for _, ch := range r.Changes {
		fmt.Fprintf(&b, "\n  [%s] %s (%s -> %s) — %s (severity: %s)\n",
			ch.Decision, ch.Address, ch.PlanAction, ch.MappedAction, ch.EntityID, ch.Severity)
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

// FormatMarkdown renders a GitHub PR comment-ready Markdown report with a sticky comment marker.
func FormatMarkdown(r *Report) string {
	var b strings.Builder
	b.WriteString(StickyCommentMarker + "\n")

	badge := "✅ PASS"
	switch r.Decision {
	case "BLOCK":
		badge = "🛑 BLOCK"
	case "WARN":
		badge = "⚠️ WARN"
	}

	fmt.Fprintf(&b, "## ithildin Plan Impact — %s (`%s`)\n\n", badge, r.OverallSeverity)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| **Decision** | **%s** |\n", r.Decision)
	fmt.Fprintf(&b, "| **Overall Severity** | `%s` |\n", r.OverallSeverity)
	fmt.Fprintf(&b, "| **Planned Changes** | %d create, %d update, %d replace, %d delete |\n",
		r.Summary.Creates, r.Summary.Updates, r.Summary.Replaces, r.Summary.Deletes)
	fmt.Fprintf(&b, "| **Blast Radius** | **%d** outage(s) (%d critical), **%d** degraded |\n",
		r.Summary.TotalOutages, r.Summary.CriticalOutages, r.Summary.TotalDegraded)
	fmt.Fprintf(&b, "| **Topology Mode** | `%s` (%d analyzed, %d unmapped) |\n\n",
		r.SourceMode, r.Summary.Analyzed, r.Summary.Unmapped)

	if len(r.Changes) == 0 {
		b.WriteString("_No modifying or destructive changes matched tracked topology entities._\n")
		return b.String()
	}

	b.WriteString("### Analyzed Resource Changes\n\n")
	b.WriteString("| Decision | Action | Resource | Entity | Severity | Outages | Degraded |\n")
	b.WriteString("|---|---|---|---|---|---|---|\n")
	for _, ch := range r.Changes {
		fmt.Fprintf(&b, "| **%s** | `%s` | `%s` | `%s` | `%s` | %d | %d |\n",
			ch.Decision, ch.PlanAction, mdEsc(ch.Address), mdEsc(ch.EntityID), ch.Severity, len(ch.Outages), len(ch.Degraded))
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

func mdEsc(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
