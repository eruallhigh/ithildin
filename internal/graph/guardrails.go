package graph

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mikel/ithildin/internal/model"
)

// EvaluatePreflight evaluates all guardrails matching (targetID, action) against the merged graph.
func (g *MergedGraph) EvaluatePreflight(targetID, action string) (*model.PreflightReport, error) {
	target, ok := g.Entities[targetID]
	if !ok {
		return nil, fmt.Errorf("entity %q not found", targetID)
	}
	impact, err := g.AnalyzeImpact(targetID, action)
	if err != nil {
		return nil, err
	}

	decision := "PASS"
	for _, ev := range impact.Guardrails {
		if ev.Outcome == "BLOCK" {
			decision = "BLOCK"
			break
		}
		if ev.Outcome == "WARN" && decision == "PASS" {
			decision = "WARN"
		}
	}

	return &model.PreflightReport{
		TargetID:   target.ID,
		Action:     action,
		Decision:   decision,
		Guardrails: impact.Guardrails,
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

	for _, gr := range g.Guardrails {
		if !guardrailMatchesEntity(gr, target) || !guardrailMatchesAction(gr, action) {
			continue
		}

		ev := model.GuardrailEvaluation{
			GuardrailID: gr.ID,
			Name:        gr.Name,
			Severity:    gr.Severity,
			Outcome:     "PASS",
			Message:     gr.Message,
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
			res := g.evaluateCheck(chk, target, impact)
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
				if gr.Severity == "warn" && (impact.OverallSeverity == model.ImpactOutage || impact.OverallSeverity == model.ImpactCritical) {
					ev.Outcome = "WARN"
				} else {
					ev.Outcome = "PASS"
				}
			}
		}

		evals = append(evals, ev)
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

func (g *MergedGraph) evaluateCheck(chk model.PreflightCheck, target *model.Entity, impact *model.ImpactReport) model.CheckResult {
	switch chk.Type {
	case "cluster_quorum_survives":
		for _, q := range impact.QuorumEffects {
			if chk.Target != "" && q.ClusterID != chk.Target {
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
			peerTarget = chk.Target
		}
		failed := map[string]bool{target.ID: true}
		if peer, ok := g.survivingReplicationPeer(peerTarget, failed); ok {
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
		var relevant []model.DriftFinding
		for _, d := range g.Drift {
			if d.EntityID == target.ID || (chk.Target != "" && d.EntityID == chk.Target) {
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
