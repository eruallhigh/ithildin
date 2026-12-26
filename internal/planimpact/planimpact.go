package planimpact

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/collector"
	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

// StickyCommentMarker is embedded in Markdown output so CI workflows can update
// a single PR comment in place rather than posting duplicates.
const StickyCommentMarker = "<!-- ithildin-plan-impact -->"

// Report summarizes the cross-layer blast radius of one or more Terraform/OpenTofu plans or K8s manifest diffs.
type Report struct {
	Decision        string               `json:"decision"`         // PASS, WARN, BLOCK
	OverallSeverity model.ImpactSeverity `json:"overall_severity"` // SAFE, DEGRADED, OUTAGE, CRITICAL
	SourceMode      string               `json:"source_mode"`      // project, plan-only, k8s-diff, k8s+project
	Summary         Summary              `json:"summary"`
	Changes         []ResourceImpact     `json:"changes,omitempty"`
	Unmapped        []UnmappedChange     `json:"unmapped,omitempty"`
	Marker          string               `json:"-"` // Optional sticky comment marker override (default StickyCommentMarker)
	Title           string               `json:"-"` // Optional report title override
}

// Summary holds aggregate counts for the plan.
type Summary struct {
	Creates         int `json:"creates"`
	Updates         int `json:"updates"`
	Replaces        int `json:"replaces"`
	Deletes         int `json:"deletes"`
	NoOps           int `json:"no_ops"`
	BenignUpdates   int `json:"benign_updates,omitempty"`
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
	PlanAction    string                      `json:"plan_action"` // create, update, replace, delete, modify
	ReplaceOrder  string                      `json:"replace_order,omitempty"`
	MappedAction  string                      `json:"mapped_action,omitempty"`
	ChangedFields []string                    `json:"changed_fields,omitempty"`
	Benign        bool                        `json:"benign,omitempty"`
	Transit       bool                        `json:"transit,omitempty"`
	EntityID      string                      `json:"entity_id"`
	EntityName    string                      `json:"entity_name,omitempty"`
	File          string                      `json:"file,omitempty"`
	Line          int                         `json:"line,omitempty"`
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
	Outputs     map[string]tfConfigOut  `json:"outputs"`
	Locals      map[string]tfConfigOut  `json:"locals"`
	ModuleCalls map[string]tfModuleCall `json:"module_calls"`
}

type tfConfigOut struct {
	Expression map[string]any `json:"expression"`
}

type tfModuleCall struct {
	Expressions map[string]any  `json:"expressions"`
	Module      *tfConfigModule `json:"module"`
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
	ActionReason  string `json:"action_reason"`
	Change        struct {
		Actions      []string       `json:"actions"`
		Before       map[string]any `json:"before"`
		After        map[string]any `json:"after"`
		AfterUnknown map[string]any `json:"after_unknown"`
	} `json:"change"`
}

var benignUpdateKeys = map[string]bool{
	"tags":                true,
	"tags_all":            true,
	"labels":              true,
	"annotations":         true,
	"description":         true,
	"comment":             true,
	"timeouts":            true,
	"force_destroy":       true,
	"deletion_protection": true,
	"prevent_destroy":     true,
}

var disruptiveDBKeys = map[string]bool{
	"instance_class":    true,
	"tier":              true,
	"sku_name":          true,
	"availability_zone": true,
	"engine_version":    true,
}

var inverseAttachmentTypes = map[string]bool{
	"aws_security_group_rule":             true,
	"aws_vpc_security_group_ingress_rule": true,
	"aws_vpc_security_group_egress_rule":  true,
	"aws_iam_role_policy_attachment":      true,
	"aws_iam_role_policy":                 true,
	"aws_iam_policy_attachment":           true,
	"aws_iam_user_policy_attachment":      true,
	"aws_route":                           true,
	"aws_route_table_association":         true,
	"aws_main_route_table_association":    true,
	"aws_lb_target_group_attachment":      true,
	"aws_alb_target_group_attachment":     true,
}

// AnalyzeTerraformPlan evaluates a single `terraform show -json <tfplan>` payload.
func AnalyzeTerraformPlan(baseGraph *graph.MergedGraph, planJSON []byte) (*Report, error) {
	return AnalyzeTerraformPlans(baseGraph, [][]byte{planJSON})
}

// AnalyzeTerraformPlans evaluates the cross-layer blast radius and guardrails across one or more
// `terraform show -json <tfplan>` / `tofu show -json <tfplan>` payloads (e.g., monorepo multi-state PRs).
// If baseGraph is nil, an in-memory graph is synthesized from the plans' prior_state and configuration.
func AnalyzeTerraformPlans(baseGraph *graph.MergedGraph, planJSONs [][]byte) (*Report, error) {
	return AnalyzeTerraformPlansWithSource(baseGraph, planJSONs, "", "tfplan.json")
}

// AnalyzeTerraformPlansWithSource evaluates one or more Terraform plans and enriches findings
// with `.tf` file/line locations found under sourceDir (falling back to defaultPlanURI in SARIF).
func AnalyzeTerraformPlansWithSource(baseGraph *graph.MergedGraph, planJSONs [][]byte, sourceDir, defaultPlanURI string) (*Report, error) {
	if len(planJSONs) == 0 {
		return nil, fmt.Errorf("no terraform plan JSON payloads provided")
	}

	sourceIndex := indexTerraformSourceLocations(sourceDir)

	docs := make([]tfPlanDocument, 0, len(planJSONs))
	for i, raw := range planJSONs {
		var doc tfPlanDocument
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse terraform plan JSON #%d: %w", i+1, err)
		}
		if doc.FormatVersion == "" && doc.ResourceChanges == nil && len(doc.PriorState) == 0 {
			return nil, fmt.Errorf("input #%d does not look like a Terraform/OpenTofu plan JSON (missing format_version and resource_changes)", i+1)
		}
		docs = append(docs, doc)
	}

	g, sourceMode, transitSet, err := buildAnalysisGraph(baseGraph, docs)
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

	for _, doc := range docs {
		for _, rc := range doc.ResourceChanges {
			if rc.Mode != "" && rc.Mode != "managed" {
				continue
			}
			planAction, replaceOrder := classifyPlanActions(rc.Change.Actions)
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

			ent := g.Entities[entID]
			entName := entID
			if ent != nil && ent.Name != "" {
				entName = ent.Name
			}
			isTransit := transitSet[entID] || (ent != nil && ent.Attributes != nil && ent.Attributes["transit"] == true)
			changedFields := diffChangedFields(rc.Change.Before, rc.Change.After, rc.Change.AfterUnknown)

			// Detect benign metadata-only in-place updates (only when before/after are populated).
			loc := lookupSourceLoc(sourceIndex, sourceDir, rc.Address, defaultPlanURI)
			hasDiffMaps := len(rc.Change.Before) > 0 || len(rc.Change.After) > 0
			if planAction == "update" && hasDiffMaps && len(changedFields) > 0 && allBenignFields(changedFields) {
				report.Summary.BenignUpdates++
				report.Summary.Analyzed++
				report.Changes = append(report.Changes, ResourceImpact{
					Address:       rc.Address,
					ResourceType:  rc.Type,
					PlanAction:    planAction,
					MappedAction:  "no-impact",
					ChangedFields: changedFields,
					Benign:        true,
					Transit:       isTransit,
					EntityID:      entID,
					EntityName:    entName,
					File:          loc.file,
					Line:          loc.line,
					Decision:      "PASS",
					Severity:      model.ImpactSafe,
				})
				continue
			}

			mappedAction := chooseMappedAction(ent, g, planAction, replaceOrder, changedFields, rc.Change.Before, rc.Change.After)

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
				ReplaceOrder:  replaceOrder,
				MappedAction:  mappedAction,
				ChangedFields: changedFields,
				Transit:       isTransit,
				EntityID:      entID,
				EntityName:    entName,
				File:          loc.file,
				Line:          loc.line,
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

var disruptiveClusterKeys = map[string]bool{
	"vpc_config": true,
	"subnet_ids": true,
}

func chooseMappedAction(ent *model.Entity, g *graph.MergedGraph, planAction, replaceOrder string, changedFields []string, before, after map[string]any) string {
	switch planAction {
	case "delete":
		return "delete"
	case "replace":
		if replaceOrder == "create-before-destroy" && ent != nil {
			if ent.Kind != model.KindDatabase && ent.Kind != model.KindStorage {
				return "modify"
			}
		}
		return "delete"
	case "update":
		if ent != nil && ent.Kind == model.KindCluster && hasAnyKey(changedFields, disruptiveClusterKeys) {
			return "reboot"
		}
		if ent != nil && ent.Kind == model.KindDatabase && hasAnyKey(changedFields, disruptiveDBKeys) {
			if isMinorDBEnginePatchOnly(changedFields, before, after) && isDatabaseHA(ent, g) {
				return "modify"
			}
			if !isDatabaseHA(ent, g) || isMajorDBEngineChange(before, after) {
				return "reboot"
			}
		}
		return "modify"
	default:
		return "modify"
	}
}

func majorVersionToken(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '.'); i > 0 {
		return s[:i]
	}
	return s
}

func isMajorDBEngineChange(before, after map[string]any) bool {
	if before == nil || after == nil {
		return false
	}
	bm := majorVersionToken(before["engine_version"])
	am := majorVersionToken(after["engine_version"])
	return bm != "" && am != "" && bm != am
}

func isMinorDBEnginePatchOnly(changedFields []string, before, after map[string]any) bool {
	if len(changedFields) == 0 {
		return false
	}
	sawEngine := false
	for _, f := range changedFields {
		if f == "engine_version" {
			sawEngine = true
			continue
		}
		if disruptiveDBKeys[f] || !benignUpdateKeys[f] {
			return false
		}
	}
	if !sawEngine {
		return false
	}
	return !isMajorDBEngineChange(before, after)
}

type sourceLoc struct {
	file string
	line int
}

var (
	tfResourceDeclRe = regexp.MustCompile(`^\s*resource\s+"([^"]+)"\s+"([^"]+)"`)
	tfModuleDeclRe   = regexp.MustCompile(`^\s*module\s+"([^"]+)"`)
)

func indexTerraformSourceLocations(sourceDir string) map[string]sourceLoc {
	locs := make(map[string]sourceLoc)
	if strings.TrimSpace(sourceDir) == "" {
		return locs
	}
	info, err := os.Stat(sourceDir)
	if err != nil || !info.IsDir() {
		return locs
	}
	_ = filepath.WalkDir(sourceDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".terraform", ".ithildin", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".tf") {
			return nil
		}
		rel, err := filepath.Rel(sourceDir, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if m := tfResourceDeclRe.FindStringSubmatch(line); len(m) == 3 {
				key := m[1] + "." + m[2]
				if _, exists := locs[key]; !exists {
					locs[key] = sourceLoc{file: rel, line: lineNo}
				}
			} else if m := tfModuleDeclRe.FindStringSubmatch(line); len(m) == 2 {
				key := "module." + m[1]
				if _, exists := locs[key]; !exists {
					locs[key] = sourceLoc{file: rel, line: lineNo}
				}
			}
		}
		return nil
	})
	return locs
}

func lookupSourceLoc(index map[string]sourceLoc, sourceDir, addr, fallback string) sourceLoc {
	clean := addr
	if idx := strings.IndexByte(clean, '['); idx > 0 {
		clean = clean[:idx]
	}
	if loc, ok := index[clean]; ok {
		return loc
	}
	if strings.HasPrefix(clean, "module.") {
		parts := strings.Split(clean, ".")
		if len(parts) >= 2 {
			if loc, ok := index["module."+parts[1]]; ok {
				return loc
			}
		}
	}
	if norm := NormalizeRepoURI(sourceDir, fallback); norm != "" {
		return sourceLoc{file: norm, line: 1}
	}
	return sourceLoc{}
}

func isDatabaseHA(ent *model.Entity, g *graph.MergedGraph) bool {
	if ent == nil {
		return false
	}
	for _, t := range ent.Tags {
		if strings.EqualFold(t, "multi-az") {
			return true
		}
	}
	if ent.Attributes != nil {
		if v, ok := ent.Attributes["multi_az"].(bool); ok && v {
			return true
		}
	}
	if g != nil {
		for _, e := range g.Edges {
			if e.Kind == model.EdgeReplicatesTo && (e.From == ent.ID || e.To == ent.ID) {
				return true
			}
		}
	}
	return false
}

func diffChangedFields(before, after, afterUnknown map[string]any) []string {
	keys := make(map[string]bool)
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	for k, v := range afterUnknown {
		if b, ok := v.(bool); ok && b {
			keys[k] = true
		}
	}
	var changed []string
	for k := range keys {
		if u, ok := afterUnknown[k].(bool); ok && u {
			changed = append(changed, k)
			continue
		}
		bv, bOK := before[k]
		av, aOK := after[k]
		if bOK != aOK || !reflect.DeepEqual(bv, av) {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed
}

func allBenignFields(fields []string) bool {
	for _, f := range fields {
		if !benignUpdateKeys[f] {
			return false
		}
	}
	return len(fields) > 0
}

func hasAnyKey(fields []string, targets map[string]bool) bool {
	for _, f := range fields {
		if targets[f] {
			return true
		}
	}
	return false
}

type rawTFNode struct {
	address string
	baseKey string
	rType   string
	rName   string
	mode    string
	attrs   map[string]any
	deps    []string
}

func buildAnalysisGraph(baseGraph *graph.MergedGraph, docs []tfPlanDocument) (*graph.MergedGraph, string, map[string]bool, error) {
	var rawStates [][]byte
	for _, doc := range docs {
		if len(doc.PriorState) > 0 && string(doc.PriorState) != "null" {
			rawStates = append(rawStates, doc.PriorState)
		}
	}

	var priorFrag *model.GraphFragment
	if len(rawStates) > 0 {
		frag, err := collector.ParseTerraformStateBytes("terraform-plan", rawStates)
		if err != nil {
			return nil, "", nil, fmt.Errorf("parse plan prior_state: %w", err)
		}
		priorFrag = frag
	}

	if priorFrag == nil {
		priorFrag = &model.GraphFragment{Collector: "terraform-plan"}
	}

	// Collect all raw prior_state resources (managed + data) for transit & cross-state resolution.
	rawNodes, dataLookup := extractRawPriorState(rawStates)
	// Also index baseGraph entity IDs/ARNs/endpoints/hostnames for remote_state bridging.
	cloudValToEntID := make(map[string]string)
	registerEntCloudVals := func(ent model.Entity) {
		for _, a := range ent.Addresses {
			if na := strings.ToLower(strings.TrimSpace(a)); na != "" {
				cloudValToEntID[na] = ent.ID
			}
		}
		if ent.Attributes != nil {
			for _, k := range []string{"id", "arn", "endpoint", "dns_name", "fqdn"} {
				if s, ok := ent.Attributes[k].(string); ok && strings.TrimSpace(s) != "" {
					cloudValToEntID[strings.ToLower(strings.TrimSpace(s))] = ent.ID
				}
			}
		}
	}
	if baseGraph != nil {
		for _, ent := range baseGraph.SortedEntities() {
			registerEntCloudVals(*ent)
		}
	}
	for _, ent := range priorFrag.Entities {
		registerEntCloudVals(ent)
	}

	// Build raw dependency edges from prior_state + all docs' configuration module trees (with var/output resolution).
	rawEdges := make(map[string]map[string]bool) // srcAddr -> dstAddrs
	addRawEdge := func(src, dst string) {
		if src == "" || dst == "" || src == dst {
			return
		}
		if rawEdges[src] == nil {
			rawEdges[src] = make(map[string]bool)
		}
		rawEdges[src][dst] = true
	}

	// Map base address (without [index]) -> exact addresses.
	baseToExact := make(map[string][]string)
	nodeByAddr := make(map[string]rawTFNode)
	for _, n := range rawNodes {
		nodeByAddr[n.address] = n
		baseToExact[n.address] = append(baseToExact[n.address], n.address)
		if n.baseKey != "" && n.baseKey != n.address {
			baseToExact[n.baseKey] = append(baseToExact[n.baseKey], n.address)
		}
	}

	// Support prior_state-less / redacted Terraform plans by synthesizing entries from
	// resource_changes[].change.before (never copying secret fields).
	existingPriorIDs := make(map[string]bool, len(priorFrag.Entities))
	for _, ent := range priorFrag.Entities {
		existingPriorIDs[ent.ID] = true
	}
	for _, doc := range docs {
		for _, rc := range doc.ResourceChanges {
			if rc.Mode != "" && rc.Mode != "managed" {
				continue
			}
			if _, exists := nodeByAddr[rc.Address]; exists {
				continue
			}
			baseKey := rc.Type + "." + rc.Name
			if rc.ModuleAddress != "" {
				baseKey = rc.ModuleAddress + "." + baseKey
			}
			attrs := rc.Change.Before
			if len(attrs) == 0 {
				attrs = rc.Change.After
			}
			rawNodes = append(rawNodes, rawTFNode{
				address: rc.Address,
				baseKey: baseKey,
				rType:   rc.Type,
				rName:   rc.Name,
				mode:    "managed",
				attrs:   attrs,
			})
			nodeByAddr[rc.Address] = rawNodes[len(rawNodes)-1]
			baseToExact[rc.Address] = append(baseToExact[rc.Address], rc.Address)
			if baseKey != rc.Address {
				baseToExact[baseKey] = append(baseToExact[baseKey], rc.Address)
			}
			if entID, ok := collector.TerraformEntityID(rc.Type, rc.Name, rc.Index, rc.Index != nil); ok && !existingPriorIDs[entID] {
				existingPriorIDs[entID] = true
				dispName := rc.Name
				if attrs != nil {
					for _, k := range []string{"name", "identifier", "bucket", "function_name", "fqdn"} {
						if s, ok := attrs[k].(string); ok && strings.TrimSpace(s) != "" {
							dispName = strings.TrimSpace(s)
							break
						}
					}
				}
				safeAttrs := map[string]any{
					"terraform_type":    rc.Type,
					"terraform_address": rc.Address,
				}
				if attrs != nil {
					for _, k := range []string{"id", "arn", "region", "engine", "engine_version", "multi_az", "endpoint", "dns_name"} {
						if v, ok := attrs[k]; ok && v != nil {
							safeAttrs[k] = v
						}
					}
				}
				kindStr := entID
				if colon := strings.IndexByte(entID, ':'); colon > 0 {
					kindStr = entID[:colon]
				}
				crit := model.Criticality("")
				if model.EntityKind(kindStr) == model.KindDatabase || model.EntityKind(kindStr) == model.KindCluster {
					crit = model.CriticalityCritical
				}
				priorFrag.Entities = append(priorFrag.Entities, model.Entity{
					ID:          entID,
					Kind:        model.EntityKind(kindStr),
					Name:        dispName,
					Status:      model.StatusHealthy,
					Criticality: crit,
					Attributes:  safeAttrs,
				})
			}
		}
	}

	for _, n := range rawNodes {
		for _, d := range n.deps {
			targets := baseToExact[d]
			if len(targets) == 0 {
				targets = []string{d}
			}
			for _, t := range targets {
				addRawEdge(n.address, t)
			}
		}
	}

	for _, doc := range docs {
		if doc.Configuration != nil && doc.Configuration.RootModule != nil {
			modCtx := buildModuleContext(doc.Configuration.RootModule)
			extractResolvedConfigEdges(doc.Configuration.RootModule, "", modCtx, baseToExact, addRawEdge)
		}
	}

	// Apply inverse-attachment edges: when an attachment resource A references parent P,
	// add reverse edge P -> A so deleting/replacing A propagates to P and P's consumers.
	for _, n := range rawNodes {
		if n.mode != "managed" || !inverseAttachmentTypes[n.rType] {
			continue
		}
		// Snapshot targets of A.
		var targets []string
		for dst := range rawEdges[n.address] {
			targets = append(targets, dst)
		}
		sort.Strings(targets)
		for _, dst := range targets {
			if dstNode, ok := nodeByAddr[dst]; ok && dstNode.mode == "managed" && !inverseAttachmentTypes[dstNode.rType] {
				addRawEdge(dst, n.address)
			}
		}
	}

	// Build mapped entity lookup by terraform address (exact & baseKey).
	mappedByAddr := make(map[string][]string)
	entityKind := make(map[string]model.EntityKind, len(priorFrag.Entities))
	for _, ent := range priorFrag.Entities {
		entityKind[ent.ID] = ent.Kind
		if ent.Attributes == nil {
			continue
		}
		addr, _ := ent.Attributes["terraform_address"].(string)
		if addr == "" {
			continue
		}
		mappedByAddr[addr] = append(mappedByAddr[addr], ent.ID)
		if idx := strings.IndexByte(addr, '['); idx > 0 {
			base := addr[:idx]
			mappedByAddr[base] = append(mappedByAddr[base], ent.ID)
		}
	}

	// Special ALB listener -> target_group & target_group -> backend routing direction from raw edges.
	type edgeKey struct {
		from string
		to   string
		kind model.EdgeKind
	}
	seenEdges := make(map[edgeKey]bool, len(priorFrag.Edges))
	for _, e := range priorFrag.Edges {
		seenEdges[edgeKey{e.From, e.To, e.Kind}] = true
	}
	addFragEdge := func(from, to string, kind model.EdgeKind) {
		if from == "" || to == "" || from == to {
			return
		}
		k := edgeKey{from, to, kind}
		if !seenEdges[k] {
			seenEdges[k] = true
			priorFrag.Edges = append(priorFrag.Edges, model.Edge{From: from, To: to, Kind: kind})
		}
	}

	// Selective Transit Node Materialization:
	// An unmapped managed resource becomes a transit entity ONLY if at least one mapped
	// topology entity reaches it (directly or transitively) along rawEdges.
	// Orphan unmapped resources stay unmapped so standalone tests & noise suppression remain clean.
	reachFromMapped := make(map[string]bool)
	var queue []string
	for addr := range mappedByAddr {
		if !reachFromMapped[addr] {
			reachFromMapped[addr] = true
			queue = append(queue, addr)
		}
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for dst := range rawEdges[cur] {
			if !reachFromMapped[dst] {
				reachFromMapped[dst] = true
				queue = append(queue, dst)
			}
			for _, ex := range baseToExact[dst] {
				if !reachFromMapped[ex] {
					reachFromMapped[ex] = true
					queue = append(queue, ex)
				}
			}
		}
	}

	transitSet := make(map[string]bool)
	transitAddrToID := make(map[string]string)
	for _, n := range rawNodes {
		if n.mode != "managed" {
			continue
		}
		if len(mappedByAddr[n.address]) > 0 {
			continue
		}
		if !reachFromMapped[n.address] && !reachFromMapped[n.baseKey] {
			continue
		}
		tKind := model.KindCodeUnit
		tLayer := "platform"
		if strings.Contains(n.rType, "security_group") || strings.Contains(n.rType, "route") || strings.Contains(n.rType, "acl") || strings.Contains(n.rType, "subnet") {
			tKind = model.KindNetwork
			tLayer = "edge"
		}
		tID := fmt.Sprintf("%s:tf-transit:%s", tKind, sanitizeTransitID(n.address))
		transitSet[tID] = true
		transitAddrToID[n.address] = tID
		if n.baseKey != "" && transitAddrToID[n.baseKey] == "" {
			transitAddrToID[n.baseKey] = tID
		}
		entityKind[tID] = tKind
		priorFrag.Entities = append(priorFrag.Entities, model.Entity{
			ID:     tID,
			Kind:   tKind,
			Name:   n.address,
			Layer:  tLayer,
			Status: model.StatusHealthy,
			Attributes: map[string]any{
				"terraform_type":    n.rType,
				"terraform_address": n.address,
				"transit":           true,
			},
		})
	}

	resolveGraphIDs := func(addr string) []string {
		if ids := mappedByAddr[addr]; len(ids) > 0 {
			return ids
		}
		if tid, ok := transitAddrToID[addr]; ok {
			return []string{tid}
		}
		// Check data source / remote_state cross-state bridge.
		if vals, ok := dataLookup[addr]; ok {
			seen := make(map[string]bool)
			var out []string
			for _, v := range vals {
				if eid, found := cloudValToEntID[v]; found && !seen[eid] {
					seen[eid] = true
					out = append(out, eid)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
		return nil
	}

	// Materialize all resolved rawEdges into priorFrag edges.
	rawSrcs := make([]string, 0, len(rawEdges))
	for s := range rawEdges {
		rawSrcs = append(rawSrcs, s)
	}
	sort.Strings(rawSrcs)
	for _, srcAddr := range rawSrcs {
		srcIDs := resolveGraphIDs(srcAddr)
		if len(srcIDs) == 0 {
			continue
		}
		srcNode := nodeByAddr[srcAddr]
		for dstAddr := range rawEdges[srcAddr] {
			dstIDs := resolveGraphIDs(dstAddr)
			if len(dstIDs) == 0 {
				continue
			}
			for _, sID := range srcIDs {
				for _, dID := range dstIDs {
					if sID == dID {
						continue
					}
					kind := model.EdgeDependsOn
					if entityKind[sID] == model.KindRoute {
						kind = model.EdgeRoutesTo
					}
					// Reverse listener->target_group & target_group->LB into natural traffic flow?
					// Keep depends_on for failure propagation so replacing listener/TG breaks LB/Route!
					if (srcNode.rType == "aws_lb_listener" || srcNode.rType == "aws_alb_listener") && entityKind[dID] == model.KindVIP {
						kind = model.EdgeDependsOn
					}
					addFragEdge(sID, dID, kind)
				}
			}
		}
	}

	sort.Slice(priorFrag.Edges, func(i, j int) bool {
		if priorFrag.Edges[i].From != priorFrag.Edges[j].From {
			return priorFrag.Edges[i].From < priorFrag.Edges[j].From
		}
		if priorFrag.Edges[i].To != priorFrag.Edges[j].To {
			return priorFrag.Edges[i].To < priorFrag.Edges[j].To
		}
		return priorFrag.Edges[i].Kind < priorFrag.Edges[j].Kind
	})

	if baseGraph == nil {
		obs := &model.ObservedState{}
		if len(priorFrag.Entities) > 0 || len(priorFrag.Edges) > 0 {
			obs.Fragments = []model.GraphFragment{*priorFrag}
		}
		g := graph.Reconcile(&model.IntentDocument{APIVersion: model.SchemaVersion}, obs)
		return g, "plan-only", transitSet, nil
	}

	if len(priorFrag.Entities) == 0 && len(priorFrag.Edges) == 0 {
		return baseGraph, "project", transitSet, nil
	}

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
	return augmented, "project", transitSet, nil
}

func extractRawPriorState(rawStates [][]byte) ([]rawTFNode, map[string][]string) {
	var nodes []rawTFNode
	dataLookup := make(map[string][]string)

	type showMod struct {
		Address   string `json:"address"`
		Resources []struct {
			Address   string         `json:"address"`
			Mode      string         `json:"mode"`
			Type      string         `json:"type"`
			Name      string         `json:"name"`
			Values    map[string]any `json:"values"`
			DependsOn []string       `json:"depends_on"`
		} `json:"resources"`
		ChildModules []showMod `json:"child_modules"`
	}

	var walk func(m *showMod)
	walk = func(m *showMod) {
		if m == nil {
			return
		}
		for _, r := range m.Resources {
			baseKey := r.Type + "." + r.Name
			if m.Address != "" {
				baseKey = m.Address + "." + baseKey
			}
			addr := r.Address
			if addr == "" {
				addr = baseKey
			}
			mode := r.Mode
			if mode == "" {
				mode = "managed"
			}
			nodes = append(nodes, rawTFNode{
				address: addr,
				baseKey: baseKey,
				rType:   r.Type,
				rName:   r.Name,
				mode:    mode,
				attrs:   r.Values,
				deps:    r.DependsOn,
			})
			if mode == "data" {
				var vals []string
				collectDataCorrelationValues(r.Values, &vals)
				if len(vals) > 0 {
					dataLookup[addr] = append(dataLookup[addr], vals...)
					dataLookup[baseKey] = append(dataLookup[baseKey], vals...)
				}
			}
		}
		for i := range m.ChildModules {
			walk(&m.ChildModules[i])
		}
	}

	for _, raw := range rawStates {
		var st struct {
			Values struct {
				RootModule *showMod `json:"root_module"`
			} `json:"values"`
			Resources []struct {
				Module    string `json:"module"`
				Mode      string `json:"mode"`
				Type      string `json:"type"`
				Name      string `json:"name"`
				Instances []struct {
					IndexKey     any            `json:"index_key"`
					Attributes   map[string]any `json:"attributes"`
					Dependencies []string       `json:"dependencies"`
				} `json:"instances"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(raw, &st); err != nil {
			continue
		}
		if st.Values.RootModule != nil {
			walk(st.Values.RootModule)
			continue
		}
		// Fallback: parse v4 .tfstate top-level resources[].
		for _, r := range st.Resources {
			baseKey := r.Type + "." + r.Name
			if r.Module != "" {
				baseKey = r.Module + "." + baseKey
			}
			mode := r.Mode
			if mode == "" {
				mode = "managed"
			}
			for _, inst := range r.Instances {
				addr := baseKey
				if inst.IndexKey != nil {
					addr = fmt.Sprintf("%s[%v]", baseKey, inst.IndexKey)
				}
				nodes = append(nodes, rawTFNode{
					address: addr,
					baseKey: baseKey,
					rType:   r.Type,
					rName:   r.Name,
					mode:    mode,
					attrs:   inst.Attributes,
					deps:    inst.Dependencies,
				})
				if mode == "data" {
					var vals []string
					collectDataCorrelationValues(inst.Attributes, &vals)
					if len(vals) > 0 {
						dataLookup[addr] = append(dataLookup[addr], vals...)
						dataLookup[baseKey] = append(dataLookup[baseKey], vals...)
					}
				}
			}
		}
	}
	return nodes, dataLookup
}

func collectDataCorrelationValues(v any, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range []string{"id", "arn", "endpoint", "dns_name", "fqdn"} {
			if s, ok := t[k].(string); ok && strings.TrimSpace(s) != "" {
				*out = append(*out, strings.ToLower(strings.TrimSpace(s)))
			}
		}
		if outputs, ok := t["outputs"].(map[string]any); ok {
			for _, ov := range outputs {
				if s, ok := ov.(string); ok && strings.TrimSpace(s) != "" {
					*out = append(*out, strings.ToLower(strings.TrimSpace(s)))
				}
			}
		}
	}
}

type moduleContext struct {
	prefix    string
	parent    *moduleContext
	callExprs map[string]any
	outputs   map[string]map[string]any
	locals    map[string]map[string]any
	child     map[string]*moduleContext
}

func buildModuleContext(root *tfConfigModule) *moduleContext {
	var build func(prefix string, mod *tfConfigModule, parent *moduleContext, callExprs map[string]any) *moduleContext
	build = func(prefix string, mod *tfConfigModule, parent *moduleContext, callExprs map[string]any) *moduleContext {
		mc := &moduleContext{
			prefix:    prefix,
			parent:    parent,
			callExprs: callExprs,
			outputs:   make(map[string]map[string]any),
			locals:    make(map[string]map[string]any),
			child:     make(map[string]*moduleContext),
		}
		for outName, outDef := range mod.Outputs {
			mc.outputs[outName] = outDef.Expression
		}
		for locName, locDef := range mod.Locals {
			mc.locals[locName] = locDef.Expression
		}
		names := make([]string, 0, len(mod.ModuleCalls))
		for n := range mod.ModuleCalls {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			call := mod.ModuleCalls[n]
			if call.Module == nil {
				continue
			}
			nextPfx := "module." + n
			if prefix != "" {
				nextPfx = prefix + ".module." + n
			}
			mc.child[n] = build(nextPfx, call.Module, mc, call.Expressions)
		}
		return mc
	}
	return build("", root, nil, nil)
}

func resolveRefWithContext(mc *moduleContext, ref string) []string {
	return resolveRefDepth(mc, ref, 0)
}

func resolveRefDepth(mc *moduleContext, ref string, depth int) []string {
	if depth > 12 {
		return nil
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	parts := strings.Split(ref, ".")
	if len(parts) < 2 {
		return nil
	}
	switch parts[0] {
	case "var":
		varName := parts[1]
		if mc != nil && mc.parent != nil && mc.callExprs != nil {
			if expr, ok := mc.callExprs[varName]; ok {
				var rawRefs []string
				collectExprRefs(expr, &rawRefs)
				var out []string
				for _, rr := range rawRefs {
					out = append(out, resolveRefDepth(mc.parent, rr, depth+1)...)
				}
				return out
			}
		}
		return nil
	case "local":
		localName := parts[1]
		if mc != nil && mc.locals != nil {
			if expr, ok := mc.locals[localName]; ok {
				var rawRefs []string
				collectExprRefs(expr, &rawRefs)
				var out []string
				for _, rr := range rawRefs {
					out = append(out, resolveRefDepth(mc, rr, depth+1)...)
				}
				return out
			}
		}
		return nil
	case "data":
		if len(parts) < 3 {
			return nil
		}
		dataName := parts[2]
		if idx := strings.IndexByte(dataName, '['); idx > 0 {
			dataName = dataName[:idx]
		}
		addr := "data." + parts[1] + "." + dataName
		if mc != nil && mc.prefix != "" {
			addr = mc.prefix + "." + addr
		}
		return []string{addr}
	case "module":
		if len(parts) >= 3 && mc != nil {
			childName := parts[1]
			if idx := strings.IndexByte(childName, '['); idx > 0 {
				childName = childName[:idx]
			}
			outName := parts[2]
			if ch, ok := mc.child[childName]; ok {
				if outExpr, hasOut := ch.outputs[outName]; hasOut {
					var rawRefs []string
					collectExprRefs(outExpr, &rawRefs)
					var out []string
					for _, rr := range rawRefs {
						out = append(out, resolveRefDepth(ch, rr, depth+1)...)
					}
					if len(out) > 0 {
						return out
					}
				}
			}
		}
		pfx := ""
		if mc != nil {
			pfx = mc.prefix
		}
		if res := normalizeTFRef(pfx, ref); res != "" {
			return []string{res}
		}
		return nil
	default:
		pfx := ""
		if mc != nil {
			pfx = mc.prefix
		}
		if res := normalizeTFRef(pfx, ref); res != "" {
			return []string{res}
		}
		return nil
	}
}

func extractResolvedConfigEdges(mod *tfConfigModule, prefix string, mc *moduleContext, baseToExact map[string][]string, addRawEdge func(src, dst string)) {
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
		srcAddrs := baseToExact[fullAddr]
		if len(srcAddrs) == 0 {
			srcAddrs = []string{fullAddr}
		}

		var rawRefs []string
		rawRefs = append(rawRefs, r.DependsOn...)
		collectExprRefs(r.Expressions, &rawRefs)

		for _, rr := range rawRefs {
			for _, refAddr := range resolveRefWithContext(mc, rr) {
				if refAddr == "" || refAddr == fullAddr {
					continue
				}
				dstAddrs := baseToExact[refAddr]
				if len(dstAddrs) == 0 {
					dstAddrs = []string{refAddr}
				}
				for _, s := range srcAddrs {
					for _, d := range dstAddrs {
						addRawEdge(s, d)
					}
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
		var childMC *moduleContext
		if mc != nil {
			childMC = mc.child[name]
		}
		extractResolvedConfigEdges(call.Module, nextPrefix, childMC, baseToExact, addRawEdge)
	}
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

func classifyPlanActions(actions []string) (string, string) {
	if len(actions) == 0 {
		return "no-op", ""
	}
	hasCreate, hasDelete, hasUpdate := false, false, false
	createIdx, deleteIdx := -1, -1
	for i, a := range actions {
		switch a {
		case "create":
			hasCreate = true
			if createIdx == -1 {
				createIdx = i
			}
		case "delete":
			hasDelete = true
			if deleteIdx == -1 {
				deleteIdx = i
			}
		case "update":
			hasUpdate = true
		}
	}
	switch {
	case hasCreate && hasDelete:
		order := "destroy-first"
		if createIdx < deleteIdx {
			order = "create-before-destroy"
		}
		return "replace", order
	case hasDelete:
		return "delete", ""
	case hasUpdate:
		return "update", ""
	case hasCreate:
		return "create", ""
	default:
		return "no-op", ""
	}
}

func resolveEntityID(g *graph.MergedGraph, addrIndex map[string]string, rc tfResourceChange) string {
	if id, ok := addrIndex[rc.Address]; ok {
		return g.ResolveID(id)
	}
	if id, ok := collector.TerraformEntityID(rc.Type, rc.Name, rc.Index, rc.Index != nil); ok {
		rid := g.ResolveID(id)
		if _, exists := g.Entities[rid]; exists {
			return rid
		}
	}
	if id, ok := collector.TerraformEntityID(rc.Type, rc.Name, nil, false); ok {
		rid := g.ResolveID(id)
		if _, exists := g.Entities[rid]; exists {
			return rid
		}
	}
	return ""
}

func sanitizeTransitID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == ':' || r == '/' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-._:/")
	if out == "" {
		return "unnamed"
	}
	return out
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
