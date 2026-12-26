package graph

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// EvaluatePreflight evaluates all guardrails matching (targetID, action) against the merged graph.
func (g *MergedGraph) EvaluatePreflight(targetID, action string) (*model.PreflightReport, error) {
	targetID = g.ResolveID(targetID)
	target, ok := g.Entities[targetID]
	if !ok {
		return nil, fmt.Errorf("entity %q not found", targetID)
	}
	impact, err := g.AnalyzeImpact(targetID, action)
	if err != nil {
		return nil, err
	}

	decision := "PASS"
	guardrails := impact.Guardrails
	for _, ev := range guardrails {
		if ev.Outcome == "BLOCK" {
			decision = "BLOCK"
			break
		}
		if ev.Outcome == "WARN" && decision == "PASS" {
			decision = "WARN"
		}
	}

	// Apply default high-impact policy when no explicit guardrail matched this (entity, action).
	if len(guardrails) == 0 {
		defOutcome := ""
		if g.DefaultOnImpact != nil {
			defOutcome = g.DefaultOnImpact[impact.OverallSeverity]
		} else {
			switch impact.OverallSeverity {
			case model.ImpactCritical:
				defOutcome = "BLOCK"
			case model.ImpactOutage:
				defOutcome = "WARN"
			}
		}
		if defOutcome == "WARN" || defOutcome == "BLOCK" {
			decision = defOutcome
			guardrails = append(guardrails, model.GuardrailEvaluation{
				GuardrailID: "default:unprotected-impact",
				Name:        "Default high-impact policy",
				Severity:    strings.ToLower(defOutcome),
				Outcome:     defOutcome,
				Message:     fmt.Sprintf("No explicit guardrail matched %q on %s, but predicted impact is %s. Add an explicit guardrail or configure policy.default_on_impact.", action, target.ID, impact.OverallSeverity),
			})
		}
	}

	return &model.PreflightReport{
		TargetID:   target.ID,
		Action:     action,
		Decision:   decision,
		Guardrails: guardrails,
		Runbooks:   impact.Runbooks,
		Impact:     impact.OverallSeverity,
	}, nil
}

func (g *MergedGraph) evaluateGuardrailsWithImpact(target *model.Entity, action string, impact *model.ImpactReport) ([]model.GuardrailEvaluation, []model.Runbook) {
	var evals []model.GuardrailEvaluation
	rbSeen := make(map[string]bool)
	var runbooks []model.Runbook

	addRunbook := func(id string) {
		if id == "" || rbSeen[id] {
			return
		}
		if rb, ok := g.Runbooks[id]; ok {
			runbooks = append(runbooks, rb)
			rbSeen[id] = true
		}
	}

	// Build full cascaded failure set so checks like peer_healthy see transitive outages.
	failedSet := map[string]bool{target.ID: true}
	var outageIDs []string
	for _, item := range impact.Direct {
		if item.Severity == model.ImpactOutage {
			if !failedSet[item.EntityID] {
				failedSet[item.EntityID] = true
				outageIDs = append(outageIDs, item.EntityID)
			}
		}
	}
	for _, item := range impact.Transitive {
		if item.Severity == model.ImpactOutage {
			if !failedSet[item.EntityID] {
				failedSet[item.EntityID] = true
				outageIDs = append(outageIDs, item.EntityID)
			}
		}
	}
	sort.Strings(outageIDs)

	evalOne := func(gr model.Guardrail, subject *model.Entity, viaBlastRadius bool) model.GuardrailEvaluation {
		msg := gr.Message
		if viaBlastRadius {
			msg = fmt.Sprintf("[via blast radius: %s] %s", subject.ID, gr.Message)
		}
		ev := model.GuardrailEvaluation{
			GuardrailID: gr.ID,
			Name:        gr.Name,
			Severity:    gr.Severity,
			Outcome:     "PASS",
			Message:     msg,
			RunbookID:   gr.RunbookID,
		}
		addRunbook(gr.RunbookID)

		if gr.Severity == "block" {
			ev.Outcome = "BLOCK"
		} else {
			ev.Outcome = "WARN"
		}

		// Run structured checks.
		anyBlock := false
		anyWarn := false
		allAutoPass := len(gr.Checks) > 0
		for _, chk := range gr.Checks {
			res := g.evaluateCheck(chk, subject, impact, failedSet)
			ev.Checks = append(ev.Checks, res)
			switch res.Status {
			case "BLOCK":
				anyBlock = true
				allAutoPass = false
			case "WARN":
				anyWarn = true
				allAutoPass = false
			case "MANUAL":
				allAutoPass = false
			}
		}

		if len(gr.Checks) > 0 {
			if anyBlock {
				ev.Outcome = "BLOCK"
			} else if anyWarn {
				if gr.Severity == "block" {
					ev.Outcome = "BLOCK"
				} else {
					ev.Outcome = "WARN"
				}
			} else if allAutoPass {
				if impact.OverallSeverity == model.ImpactOutage || impact.OverallSeverity == model.ImpactCritical {
					ev.Outcome = "WARN"
				} else {
					ev.Outcome = "PASS"
				}
			}
		}
		return ev
	}

	matchedGR := make(map[string]bool)
	for _, gr := range g.Guardrails {
		if !guardrailMatchesEntity(gr, target) || !guardrailMatchesAction(gr, action) {
			continue
		}
		matchedGR[gr.ID] = true
		evals = append(evals, evalOne(gr, target, false))
	}

	// Propagate guardrails attached to entities suffering OUTAGE in this action's blast radius.
	for _, affID := range outageIDs {
		affEnt, ok := g.Entities[affID]
		if !ok {
			continue
		}
		for _, gr := range g.Guardrails {
			if matchedGR[gr.ID] {
				continue
			}
			if !guardrailMatchesEntity(gr, affEnt) {
				continue
			}
			if !guardrailMatchesAction(gr, action) && !guardrailMatchesAction(gr, "shutdown") {
				continue
			}
			matchedGR[gr.ID] = true
			evals = append(evals, evalOne(gr, affEnt, true))
		}
	}

	// Also attach runbooks directly linked via governed_by edges.
	for _, e := range g.outgoing[target.ID] {
		if e.Kind == model.EdgeGovernedBy {
			addRunbook(e.To)
		}
	}

	sort.Slice(evals, func(i, j int) bool {
		return evals[i].GuardrailID < evals[j].GuardrailID
	})
	sort.Slice(runbooks, func(i, j int) bool {
		return runbooks[i].ID < runbooks[j].ID
	})
	return evals, runbooks
}

func (g *MergedGraph) evaluateCheck(chk model.PreflightCheck, target *model.Entity, impact *model.ImpactReport, failedSet map[string]bool) model.CheckResult {
	switch chk.Type {
	case "cluster_quorum_survives":
		chkTarget := g.ResolveID(chk.Target)
		for _, q := range impact.QuorumEffects {
			if chkTarget != "" && q.ClusterID != chkTarget {
				continue
			}
			if q.Status == model.ImpactOutage {
				return model.CheckResult{
					Type:    chk.Type,
					Target:  q.ClusterID,
					Status:  "BLOCK",
					Message: fmt.Sprintf("cluster %s would LOSE quorum (%d/%d surviving, need %d)", q.ClusterID, q.Surviving, q.Total, q.Required),
				}
			}
		}
		return model.CheckResult{
			Type:    chk.Type,
			Target:  chk.Target,
			Status:  "PASS",
			Message: "all affected clusters retain quorum",
		}

	case "peer_healthy":
		peerTarget := target.ID
		if chk.Target != "" {
			peerTarget = g.ResolveID(chk.Target)
		}
		if peer, ok := g.survivingReplicationPeer(peerTarget, failedSet); ok {
			return model.CheckResult{
				Type:    chk.Type,
				Target:  peerTarget,
				Status:  "PASS",
				Message: fmt.Sprintf("healthy replication peer %s is available", peer),
			}
		}
		return model.CheckResult{
			Type:    chk.Type,
			Target:  peerTarget,
			Status:  "BLOCK",
			Message: fmt.Sprintf("no healthy replication peer available for %s", peerTarget),
		}

	case "no_active_drift":
		chkTarget := g.ResolveID(chk.Target)
		var relevant []model.DriftFinding
		for _, d := range g.Drift {
			if d.EntityID == target.ID || (chkTarget != "" && d.EntityID == chkTarget) {
				if d.Kind == model.DriftDegraded || d.Kind == model.DriftMissing {
					relevant = append(relevant, d)
				}
			}
		}
		if len(relevant) > 0 {
			return model.CheckResult{
				Type:    chk.Type,
				Target:  target.ID,
				Status:  "WARN",
				Message: fmt.Sprintf("%d active drift/degradation finding(s) on %s", len(relevant), target.ID),
			}
		}
		return model.CheckResult{
			Type:    chk.Type,
			Target:  target.ID,
			Status:  "PASS",
			Message: "no active missing/degraded drift on target",
		}

	case "fresh_observation":
		maxAge := g.MaxObservedAge
		if maxAge <= 0 {
			maxAge = DefaultMaxObservedAge
		}
		if strings.TrimSpace(chk.MaxAge) != "" {
			if d, err := ParseDurationExt(chk.MaxAge); err == nil && d > 0 {
				maxAge = d
			} else {
				return model.CheckResult{
					Type:    chk.Type,
					Status:  "WARN",
					Message: fmt.Sprintf("invalid max_age %q on fresh_observation check", chk.MaxAge),
				}
			}
		}
		if !g.HasObs || g.ObservedAt == "" {
			return model.CheckResult{
				Type:    chk.Type,
				Status:  "WARN",
				Message: "no valid observed_at timestamp; run 'ithildin discover' before proceeding",
			}
		}
		t, err := time.Parse(time.RFC3339, g.ObservedAt)
		if err != nil {
			return model.CheckResult{
				Type:    chk.Type,
				Status:  "WARN",
				Message: fmt.Sprintf("unparseable observed_at %q; run 'ithildin discover'", g.ObservedAt),
			}
		}
		age := g.now().Sub(t)
		if age > maxAge {
			return model.CheckResult{
				Type:    chk.Type,
				Status:  "WARN",
				Message: fmt.Sprintf("observed state is stale (%s old, max %s); run 'ithildin discover'", formatCompactAge(age), formatCompactAge(maxAge)),
			}
		}
		return model.CheckResult{
			Type:    chk.Type,
			Status:  "PASS",
			Message: fmt.Sprintf("observed state is fresh (%s old, max %s)", formatCompactAge(age), formatCompactAge(maxAge)),
		}

	case "custom_cmd":
		msg := chk.Message
		if msg == "" {
			msg = "Run read-only verification command before proceeding"
		}
		return model.CheckResult{
			Type:    chk.Type,
			Target:  chk.Target,
			Status:  "MANUAL",
			Message: msg,
			Command: chk.Command,
		}

	default:
		return model.CheckResult{
			Type:    chk.Type,
			Target:  chk.Target,
			Status:  "MANUAL",
			Message: fmt.Sprintf("unknown check type %q; verify manually", chk.Type),
		}
	}
}

func guardrailMatchesEntity(gr model.Guardrail, ent *model.Entity) bool {
	sel := gr.AppliesTo
	if len(sel.EntityIDs) == 0 && len(sel.Kinds) == 0 && len(sel.Tags) == 0 {
		return false
	}
	for _, id := range sel.EntityIDs {
		if id == ent.ID {
			return true
		}
		for _, alias := range ent.Aliases {
			if id == alias {
				return true
			}
		}
	}
	for _, k := range sel.Kinds {
		if k == ent.Kind {
			return true
		}
	}
	for _, t := range sel.Tags {
		if hasTag(ent, strings.ToLower(t)) {
			return true
		}
	}
	return false
}

var actionAliases = map[string][]string{
	"maintenance":  {"reboot", "shutdown", "drain", "modify"},
	"maint":        {"reboot", "shutdown", "drain", "modify"},
	"restart":      {"reboot", "shutdown"},
	"poweroff":     {"shutdown", "reboot"},
	"halt":         {"shutdown", "reboot"},
	"evacuate":     {"drain"},
	"cordon":       {"drain"},
	"destroy":      {"delete"},
	"rm":           {"delete"},
	"remove":       {"delete"},
	"decommission": {"delete"},
	"edit":         {"modify"},
	"update":       {"modify"},
	"upgrade":      {"modify"},
	"patch":        {"modify"},
}

func guardrailMatchesAction(gr model.Guardrail, action string) bool {
	a := strings.ToLower(strings.TrimSpace(action))
	expanded := map[string]bool{a: true}
	for _, alias := range actionAliases[a] {
		expanded[alias] = true
	}
	for _, act := range gr.Actions {
		la := strings.ToLower(strings.TrimSpace(act))
		if la == "*" || expanded[la] {
			return true
		}
	}
	return false
}
