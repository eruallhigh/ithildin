package k8simpact

import (
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
	"github.com/eruallhigh/ithildin/internal/planimpact"
)

// StickyCommentMarker is embedded in Markdown PR comments emitted by k8s-impact.
const StickyCommentMarker = "<!-- ithildin-k8s-impact -->"

// AnalyzeManifestDiff compares a base and head Kubernetes ManifestSet and produces a
// blast-radius report (reusing planimpact.Report, Mermaid diagrams, SARIF, and annotations).
func AnalyzeManifestDiff(baseGraph *graph.MergedGraph, baseSet, headSet *ManifestSet) (*planimpact.Report, error) {
	return AnalyzeManifestDiffInDir(baseGraph, baseSet, headSet, "")
}

// AnalyzeManifestDiffInDir compares base and head manifests and normalizes file paths relative to repoDir.
func AnalyzeManifestDiffInDir(baseGraph *graph.MergedGraph, baseSet, headSet *ManifestSet, repoDir string) (*planimpact.Report, error) {
	if baseSet == nil || headSet == nil {
		return nil, fmt.Errorf("both base and head manifest sets are required")
	}

	g, sourceMode := buildCombinedGraph(baseGraph, baseSet, headSet)

	report := &planimpact.Report{
		Decision:        "PASS",
		OverallSeverity: model.ImpactSafe,
		SourceMode:      sourceMode,
		Marker:          StickyCommentMarker,
		Title:           "ithildin Kubernetes Impact",
	}

	outageSet := make(map[string]model.Criticality)
	degradedSet := make(map[string]bool)
	flaggedWorkloads := make(map[string]bool)
	countedWorkloadUpdate := make(map[string]bool)
	bumpWLUpdate := func(id string) {
		if !countedWorkloadUpdate[id] {
			countedWorkloadUpdate[id] = true
			report.Summary.Updates++
		}
	}

	record := func(ri planimpact.ResourceImpact) {
		if ri.File != "" {
			ri.File = planimpact.NormalizeRepoURI(repoDir, ri.File)
		}
		report.Changes = append(report.Changes, ri)
		report.Summary.Analyzed++
		for _, o := range ri.Outages {
			if prev, ok := outageSet[o.EntityID]; !ok || o.Criticality == model.CriticalityCritical {
				outageSet[o.EntityID] = o.Criticality
				_ = prev
			}
		}
		for _, d := range ri.Degraded {
			degradedSet[d.EntityID] = true
		}
		if ri.Decision == "BLOCK" {
			report.Summary.Blocked++
		} else if ri.Decision == "WARN" {
			report.Summary.Warned++
		}
		if rankDecision(ri.Decision) > rankDecision(report.Decision) {
			report.Decision = ri.Decision
		}
		if rankSeverity(ri.Severity) > rankSeverity(report.OverallSeverity) {
			report.OverallSeverity = ri.Severity
		}
	}

	headGraph := graph.Reconcile(&model.IntentDocument{APIVersion: model.SchemaVersion}, &model.ObservedState{
		Fragments: []model.GraphFragment{*headSet.ToFragment("k8s-head")},
	})

	// Helper to run impact + preflight on an entity ID.
	evalImpact := func(addr, rtype, planAction, mappedAction, entID string, reasonItems []model.ImpactItem, forceSev model.ImpactSeverity) planimpact.ResourceImpact {
		var outages, degraded []model.ImpactItem
		var quorumEffects []model.QuorumEffect
		var guardrails []model.GuardrailEvaluation
		var runbooks []model.Runbook
		decision := "PASS"
		sev := forceSev

		if imp, err := g.AnalyzeImpact(entID, mappedAction); err == nil && imp != nil {
			for _, it := range append(append([]model.ImpactItem(nil), imp.Direct...), imp.Transitive...) {
				if it.Severity == model.ImpactOutage {
					outages = append(outages, it)
				} else if it.Severity == model.ImpactDegraded {
					degraded = append(degraded, it)
				}
			}
			quorumEffects = imp.QuorumEffects
			if rankSeverity(imp.OverallSeverity) > rankSeverity(sev) {
				sev = imp.OverallSeverity
			}
		}
		if pf, err := g.EvaluatePreflight(entID, mappedAction); err == nil && pf != nil {
			decision = pf.Decision
			guardrails = pf.Guardrails
			runbooks = pf.Runbooks
		}
		for _, extra := range reasonItems {
			if extra.Severity == model.ImpactOutage {
				outages = append([]model.ImpactItem{extra}, outages...)
			} else {
				degraded = append([]model.ImpactItem{extra}, degraded...)
			}
		}
		if sev == model.ImpactCritical {
			decision = "BLOCK"
		} else if sev == model.ImpactOutage && decision == "PASS" {
			decision = "WARN"
		} else if sev == model.ImpactDegraded && decision == "PASS" && mappedAction != "modify" {
			decision = "WARN"
		}
		name := entID
		if ent := g.Entities[entID]; ent != nil && ent.Name != "" {
			name = ent.Name
		}
		return planimpact.ResourceImpact{
			Address:       addr,
			ResourceType:  rtype,
			PlanAction:    planAction,
			MappedAction:  mappedAction,
			EntityID:      entID,
			EntityName:    name,
			File:          lookupMetaFile(baseSet, headSet, entID),
			Line:          lookupMetaLine(baseSet, headSet, entID),
			Decision:      decision,
			Severity:      sev,
			Outages:       dedupImpactItems(outages),
			Degraded:      dedupImpactItems(degraded),
			QuorumEffects: quorumEffects,
			Guardrails:    guardrails,
			Runbooks:      runbooks,
		}
	}

	// 1. Check deleted ConfigMaps & Secrets (only flag if still referenced in headSet!).
	for id, cm := range baseSet.Configs {
		if _, ok := headSet.Configs[id]; ok {
			continue
		}
		report.Summary.Deletes++
		refs := findHeadConfigUsers(headSet, cm.Namespace, cm.Name, false)
		if len(refs) == 0 {
			record(planimpact.ResourceImpact{Address: "ConfigMap/" + cm.Namespace + "/" + cm.Name, ResourceType: "ConfigMap", PlanAction: "delete", MappedAction: "no-impact", Benign: true, EntityID: id, Decision: "PASS", Severity: model.ImpactSafe})
			continue
		}
		var extras []model.ImpactItem
		for _, wl := range refs {
			flaggedWorkloads[wl.EntityID] = true
			extras = append(extras, model.ImpactItem{EntityID: wl.EntityID, Name: wl.Name, Kind: model.KindWorkload, Criticality: model.CriticalityHigh, Severity: model.ImpactOutage, Reason: fmt.Sprintf("mounts deleted ConfigMap %s/%s", cm.Namespace, cm.Name), Depth: 1})
		}
		record(evalImpact("ConfigMap/"+cm.Namespace+"/"+cm.Name, "ConfigMap", "delete", "delete", id, extras, model.ImpactOutage))
	}
	for id, sec := range baseSet.Secrets {
		if _, ok := headSet.Secrets[id]; ok {
			continue
		}
		report.Summary.Deletes++
		refs := findHeadConfigUsers(headSet, sec.Namespace, sec.Name, true)
		if len(refs) == 0 {
			record(planimpact.ResourceImpact{Address: "Secret/" + sec.Namespace + "/" + sec.Name, ResourceType: "Secret", PlanAction: "delete", MappedAction: "no-impact", Benign: true, EntityID: id, Decision: "PASS", Severity: model.ImpactSafe})
			continue
		}
		var extras []model.ImpactItem
		for _, wl := range refs {
			flaggedWorkloads[wl.EntityID] = true
			extras = append(extras, model.ImpactItem{EntityID: wl.EntityID, Name: wl.Name, Kind: model.KindWorkload, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage, Reason: fmt.Sprintf("references deleted Secret %s/%s", sec.Namespace, sec.Name), Depth: 1})
		}
		record(evalImpact("Secret/"+sec.Namespace+"/"+sec.Name, "Secret", "delete", "delete", id, extras, model.ImpactCritical))
	}

	// 2. Check deleted PVCs, Services, Workloads, Routes.
	for id, pvc := range baseSet.PVCs {
		if _, ok := headSet.PVCs[id]; !ok {
			report.Summary.Deletes++
			for _, wl := range headSet.Workloads {
				if wl.Namespace != pvc.Namespace {
					continue
				}
				for _, pn := range wl.PVCNames {
					if pn == pvc.Name {
						flaggedWorkloads[wl.EntityID] = true
					}
				}
			}
			record(evalImpact("PersistentVolumeClaim/"+pvc.Namespace+"/"+pvc.Name, "PersistentVolumeClaim", "delete", "delete", id, nil, model.ImpactOutage))
		}
	}
	for id, svc := range baseSet.Services {
		if _, ok := headSet.Services[id]; !ok {
			report.Summary.Deletes++
			record(evalImpact("Service/"+svc.Namespace+"/"+svc.Name, "Service", "delete", "delete", id, nil, model.ImpactOutage))
		}
	}
	for id, wl := range baseSet.Workloads {
		if _, ok := headSet.Workloads[id]; !ok {
			report.Summary.Deletes++
			record(evalImpact(wl.Kind+"/"+wl.Namespace+"/"+wl.Name, wl.Kind, "delete", "delete", id, nil, model.ImpactOutage))
		}
	}
	for id, rt := range baseSet.Routes {
		if _, ok := headSet.Routes[id]; !ok {
			report.Summary.Deletes++
			record(evalImpact(rt.Kind+"/"+rt.Namespace+"/"+rt.Name, rt.Kind, "delete", "delete", id, nil, model.ImpactOutage))
		}
	}

	// 3. Check Workloads in headSet: scaled to 0, HA drop, immutable StatefulSet changes, missing ConfigMap/Secret/key refs.
	for id, headWL := range headSet.Workloads {
		baseWL, existed := baseSet.Workloads[id]
		if !existed {
			report.Summary.Creates++
		}
		addr := headWL.Kind + "/" + headWL.Namespace + "/" + headWL.Name

		// Check missing non-optional Secret/ConfigMap or missing specific key in headSet.
		// Do NOT false-positive on externally provisioned Secrets/ConfigMaps (e.g. Vault/ExternalSecrets/SealedSecrets)
		// that aren't present in baseSet or headSet. Section 1 already catches deleted base resources.
		for _, ref := range headWL.SecretRefs {
			if ref.Optional {
				continue
			}
			secID := fmt.Sprintf("code:k8s-secret:%s/%s", sanitizeID(headWL.Namespace), sanitizeID(ref.TargetName))
			sec, ok := headSet.Secrets[secID]
			if !ok {
				if _, baseHad := baseSet.Secrets[secID]; baseHad {
					continue // Already reported in Section 1 as deleted Secret.
				}
				if existed && !workloadReferenced(baseWL.SecretRefs, ref.TargetName) && hasManagedRefInBase(baseWL.Namespace, baseWL.SecretRefs, baseSet.Secrets, "code:k8s-secret:") {
					reason := fmt.Sprintf("required Secret %s/%s does not exist in head manifests", headWL.Namespace, ref.TargetName)
					extra := model.ImpactItem{EntityID: headWL.EntityID, Name: headWL.Name, Kind: model.KindWorkload, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage, Reason: reason, Depth: 1}
					flaggedWorkloads[id] = true
					bumpWLUpdate(id)
					record(evalImpact(addr, headWL.Kind, "update", "delete", id, []model.ImpactItem{extra}, model.ImpactCritical))
				}
			} else if ref.Key != "" && len(sec.Keys) > 0 && !sec.Keys[ref.Key] {
				reason := fmt.Sprintf("missing key %q in Secret %s/%s", ref.Key, headWL.Namespace, ref.TargetName)
				extra := model.ImpactItem{EntityID: headWL.EntityID, Name: headWL.Name, Kind: model.KindWorkload, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage, Reason: reason, Depth: 1}
				flaggedWorkloads[id] = true
				bumpWLUpdate(id)
				record(evalImpact(addr, headWL.Kind, "update", "delete", id, []model.ImpactItem{extra}, model.ImpactCritical))
			}
		}
		for _, ref := range headWL.ConfigRefs {
			if ref.Optional {
				continue
			}
			cmID := fmt.Sprintf("code:k8s-cm:%s/%s", sanitizeID(headWL.Namespace), sanitizeID(ref.TargetName))
			cm, ok := headSet.Configs[cmID]
			if !ok {
				if _, baseHad := baseSet.Configs[cmID]; baseHad {
					continue // Already reported in Section 1 as deleted ConfigMap.
				}
				if existed && len(baseSet.Configs)+len(headSet.Configs) > 0 && !workloadReferenced(baseWL.ConfigRefs, ref.TargetName) && hasManagedRefInBase(baseWL.Namespace, baseWL.ConfigRefs, baseSet.Configs, "code:k8s-cm:") {
					reason := fmt.Sprintf("required ConfigMap %s/%s does not exist in head manifests", headWL.Namespace, ref.TargetName)
					extra := model.ImpactItem{EntityID: headWL.EntityID, Name: headWL.Name, Kind: model.KindWorkload, Criticality: model.CriticalityHigh, Severity: model.ImpactOutage, Reason: reason, Depth: 1}
					flaggedWorkloads[id] = true
					bumpWLUpdate(id)
					record(evalImpact(addr, headWL.Kind, "update", "delete", id, []model.ImpactItem{extra}, model.ImpactOutage))
				}
			} else if ref.Key != "" && len(cm.Keys) > 0 && !cm.Keys[ref.Key] {
				reason := fmt.Sprintf("missing key %q in ConfigMap %s/%s", ref.Key, headWL.Namespace, ref.TargetName)
				extra := model.ImpactItem{EntityID: headWL.EntityID, Name: headWL.Name, Kind: model.KindWorkload, Criticality: model.CriticalityHigh, Severity: model.ImpactOutage, Reason: reason, Depth: 1}
				flaggedWorkloads[id] = true
				bumpWLUpdate(id)
				record(evalImpact(addr, headWL.Kind, "update", "delete", id, []model.ImpactItem{extra}, model.ImpactOutage))
			}
		}

		if !existed {
			continue
		}

		// Scaled to 0.
		if baseWL.Replicas > 0 && headWL.Replicas == 0 {
			flaggedWorkloads[id] = true
			bumpWLUpdate(id)
			record(evalImpact(addr, headWL.Kind, "update", "delete", id, []model.ImpactItem{{
				EntityID: id, Name: headWL.Name, Kind: model.KindWorkload, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage, Reason: "scaled replicas to 0", Depth: 1,
			}}, model.ImpactOutage))
			continue
		}

		// HA drop (>=2 -> 1).
		if baseWL.Replicas >= 2 && headWL.Replicas == 1 {
			flaggedWorkloads[id] = true
			bumpWLUpdate(id)
			ri := evalImpact(addr, headWL.Kind, "update", "modify", id, []model.ImpactItem{{
				EntityID: id, Name: headWL.Name, Kind: model.KindWorkload, Severity: model.ImpactDegraded, Reason: fmt.Sprintf("replicas reduced from %d to 1 (lost HA redundancy)", baseWL.Replicas), Depth: 1,
			}}, model.ImpactDegraded)
			if ri.Decision == "PASS" {
				ri.Decision = "WARN"
			}
			record(ri)
		}

		// Immutable StatefulSet field changes.
		if headWL.Kind == "StatefulSet" && baseWL.Kind == "StatefulSet" {
			var immut []string
			if baseWL.ServiceName != headWL.ServiceName {
				immut = append(immut, "serviceName")
			}
			if !reflect.DeepEqual(baseWL.Selector, headWL.Selector) {
				immut = append(immut, "selector")
			}
			if !reflect.DeepEqual(baseWL.VolumeClaimTemplates, headWL.VolumeClaimTemplates) {
				immut = append(immut, "volumeClaimTemplates")
			}
			if len(immut) > 0 {
				flaggedWorkloads[id] = true
				report.Summary.Replaces++
				record(evalImpact(addr, headWL.Kind, "replace", "delete", id, []model.ImpactItem{{
					EntityID: id, Name: headWL.Name, Kind: model.KindWorkload, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage, Reason: "immutable StatefulSet field(s) changed: " + strings.Join(immut, ", "), Depth: 1,
				}}, model.ImpactCritical))
			}
		}
	}

	// 4. Check Services in headSet: broken selector matching 0 workloads.
	for id, headSVC := range headSet.Services {
		baseSVC, existed := baseSet.Services[id]
		if !existed {
			report.Summary.Creates++
		}
		if len(headSVC.Selector) == 0 {
			continue
		}
		matchedWLs := matchingWorkloads(headSet, headSVC.Namespace, headSVC.Selector)
		headMatches := len(matchedWLs)
		if headMatches == 0 {
			baseMatches := 0
			if existed && len(baseSVC.Selector) > 0 {
				baseMatches = countMatchingWorkloads(baseSet, baseSVC.Namespace, baseSVC.Selector)
			}
			if baseMatches > 0 || isServiceRouted(headSet, headSVC.Namespace, headSVC.Name) {
				report.Summary.Updates++
				addr := "Service/" + headSVC.Namespace + "/" + headSVC.Name
				extra := model.ImpactItem{
					EntityID:    id,
					Name:        headSVC.Name,
					Kind:        model.KindVIP,
					Criticality: model.CriticalityCritical,
					Severity:    model.ImpactOutage,
					Reason:      fmt.Sprintf("selector matches 0 workloads in head (was %d)", baseMatches),
					Depth:       1,
				}
				ri := evalImpact(addr, "Service", "update", "delete", id, []model.ImpactItem{extra}, model.ImpactOutage)
				// Also pull upstream routes from headGraph in case Service was newly routed.
				if hImp, err := headGraph.AnalyzeImpact(id, "delete"); err == nil && hImp != nil {
					for _, it := range append(append([]model.ImpactItem(nil), hImp.Direct...), hImp.Transitive...) {
						if it.Severity == model.ImpactOutage {
							ri.Outages = append(ri.Outages, it)
						}
					}
					ri.Outages = dedupImpactItems(ri.Outages)
				}
				record(ri)
			}
			continue
		}

		// Check Service.targetPort <-> Workload.containerPort mismatch when workloads declare ports.
		if anyWorkloadDeclaresPorts(matchedWLs) {
			for _, sp := range headSVC.Ports {
				if sp.TargetPort == "" {
					continue
				}
				if !workloadsExposeTargetPort(matchedWLs, sp.TargetPort) {
					for _, wl := range matchedWLs {
						flaggedWorkloads[wl.EntityID] = true
					}
					report.Summary.Updates++
					addr := "Service/" + headSVC.Namespace + "/" + headSVC.Name
					extra := model.ImpactItem{
						EntityID:    id,
						Name:        headSVC.Name,
						Kind:        model.KindVIP,
						Criticality: model.CriticalityCritical,
						Severity:    model.ImpactOutage,
						Reason:      fmt.Sprintf("targetPort %q does not match any containerPort on matched workload(s)", sp.TargetPort),
						Depth:       1,
					}
					ri := evalImpact(addr, "Service", "update", "delete", id, []model.ImpactItem{extra}, model.ImpactOutage)
					record(ri)
					break
				}
			}
		}
	}

	// 5. Check PodDisruptionBudget deletions and zero-disruption lockouts.
	for pdbID, basePDB := range baseSet.PDBsByID {
		if _, stillExists := headSet.PDBsByID[pdbID]; stillExists {
			continue
		}
		for _, wl := range matchingWorkloads(headSet, basePDB.Namespace, basePDB.Selector) {
			if wl.Replicas >= 2 && !wl.HasPDB {
				report.Summary.Deletes++
				addr := "PodDisruptionBudget/" + basePDB.Namespace + "/" + basePDB.Name
				record(planimpact.ResourceImpact{
					Address:      addr,
					ResourceType: "PodDisruptionBudget",
					PlanAction:   "delete",
					MappedAction: "modify",
					EntityID:     wl.EntityID,
					EntityName:   wl.Name,
					File:         basePDB.File,
					Line:         basePDB.Line,
					Decision:     "WARN",
					Severity:     model.ImpactDegraded,
					Degraded: []model.ImpactItem{{
						EntityID: wl.EntityID,
						Name:     wl.Name,
						Kind:     model.KindWorkload,
						Severity: model.ImpactDegraded,
						Reason:   fmt.Sprintf("deleted PodDisruptionBudget %s/%s protecting %d-replica workload", basePDB.Namespace, basePDB.Name, wl.Replicas),
						Depth:    1,
					}},
				})
				break
			}
		}
	}
	for pdbID, headPDB := range headSet.PDBsByID {
		basePDB, existed := baseSet.PDBsByID[pdbID]
		locked := headPDB.MaxUnavailable == "0" || headPDB.MaxUnavailable == "0%"
		matched := matchingWorkloads(headSet, headPDB.Namespace, headPDB.Selector)
		newlyLockedByReplicas := false
		if !locked && headPDB.MinAvailable != "" {
			if minNum, err := strconv.Atoi(headPDB.MinAvailable); err == nil {
				for _, wl := range matched {
					if wl.Replicas >= 1 && minNum >= wl.Replicas {
						locked = true
						if bwl, bOK := baseSet.Workloads[wl.EntityID]; bOK && bwl.Replicas > minNum {
							newlyLockedByReplicas = true
						}
						break
					}
				}
			}
		}
		if !locked || len(matched) == 0 {
			continue
		}
		pdbChanged := !existed ||
			basePDB.MinAvailable != headPDB.MinAvailable ||
			basePDB.MaxUnavailable != headPDB.MaxUnavailable ||
			!reflect.DeepEqual(basePDB.Selector, headPDB.Selector)
		if !pdbChanged && !newlyLockedByReplicas {
			continue
		}
		action := "update"
		if !existed {
			action = "create"
			report.Summary.Creates++
		} else {
			report.Summary.Updates++
		}
		wl := matched[0]
		flaggedWorkloads[wl.EntityID] = true
		addr := "PodDisruptionBudget/" + headPDB.Namespace + "/" + headPDB.Name
		record(planimpact.ResourceImpact{
			Address:      addr,
			ResourceType: "PodDisruptionBudget",
			PlanAction:   action,
			MappedAction: "modify",
			EntityID:     wl.EntityID,
			EntityName:   wl.Name,
			File:         headPDB.File,
			Line:         headPDB.Line,
			Decision:     "WARN",
			Severity:     model.ImpactDegraded,
			Degraded: []model.ImpactItem{{
				EntityID: wl.EntityID,
				Name:     wl.Name,
				Kind:     model.KindWorkload,
				Severity: model.ImpactDegraded,
				Reason:   "PDB blocks node drains and voluntary rollouts (zero allowed disruptions)",
				Depth:    1,
			}},
		})
	}

	// Emit benign image-only updates ONLY for workloads that were not flagged by any outage/degradation above.
	for id, headWL := range headSet.Workloads {
		if flaggedWorkloads[id] {
			continue
		}
		baseWL, existed := baseSet.Workloads[id]
		if !existed {
			continue
		}
		if !reflect.DeepEqual(baseWL.Images, headWL.Images) && reflect.DeepEqual(baseWL.Labels, headWL.Labels) && headWL.Replicas >= 2 {
			bumpWLUpdate(id)
			report.Summary.BenignUpdates++
			record(planimpact.ResourceImpact{
				Address:      headWL.Kind + "/" + headWL.Namespace + "/" + headWL.Name,
				ResourceType: headWL.Kind,
				PlanAction:   "update",
				MappedAction: "no-impact",
				Benign:       true,
				EntityID:     id,
				EntityName:   headWL.Name,
				File:         headWL.File,
				Line:         headWL.Line,
				Decision:     "PASS",
				Severity:     model.ImpactSafe,
			})
		}
	}

	// 6. Check Ingress / HTTPRoute backend & port mismatches in headSet.
	headSvcByNSName := make(map[string]*ServiceSpec)
	for _, svc := range headSet.Services {
		headSvcByNSName[svc.Namespace+"/"+svc.Name] = svc
	}
	for id, rt := range headSet.Routes {
		if _, existed := baseSet.Routes[id]; !existed {
			report.Summary.Creates++
		}
		addr := rt.Kind + "/" + rt.Namespace + "/" + rt.Name
		for _, be := range rt.Backends {
			svc, ok := headSvcByNSName[be.ServiceNamespace+"/"+be.ServiceName]
			if !ok {
				report.Summary.Updates++
				record(evalImpact(addr, rt.Kind, "update", "delete", id, []model.ImpactItem{{
					EntityID: id, Name: rt.Name, Kind: model.KindRoute, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage,
					Reason: fmt.Sprintf("backend Service %s/%s not found in head manifests", be.ServiceNamespace, be.ServiceName), Depth: 1,
				}}, model.ImpactOutage))
				continue
			}
			if !serviceExposesPort(svc, be.PortName, be.PortNumber) {
				want := be.PortName
				if want == "" && be.PortNumber > 0 {
					want = fmt.Sprintf("%d", be.PortNumber)
				}
				report.Summary.Updates++
				record(evalImpact(addr, rt.Kind, "update", "delete", id, []model.ImpactItem{{
					EntityID: id, Name: rt.Name, Kind: model.KindRoute, Criticality: model.CriticalityCritical, Severity: model.ImpactOutage,
					Reason: fmt.Sprintf("backend Service %s/%s does not expose port %q", svc.Namespace, svc.Name, want), Depth: 1,
				}}, model.ImpactOutage))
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
		if di, dj := rankDecision(report.Changes[i].Decision), rankDecision(report.Changes[j].Decision); di != dj {
			return di > dj
		}
		if si, sj := rankSeverity(report.Changes[i].Severity), rankSeverity(report.Changes[j].Severity); si != sj {
			return si > sj
		}
		return report.Changes[i].Address < report.Changes[j].Address
	})

	return report, nil
}

func buildCombinedGraph(baseGraph *graph.MergedGraph, baseSet, headSet *ManifestSet) (*graph.MergedGraph, string) {
	obs := &model.ObservedState{
		Fragments: []model.GraphFragment{
			*baseSet.ToFragment("k8s-base"),
			*headSet.ToFragment("k8s-head"),
		},
	}
	if baseGraph == nil {
		return graph.Reconcile(&model.IntentDocument{APIVersion: model.SchemaVersion}, obs), "k8s-diff"
	}
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Guardrails: baseGraph.Guardrails,
	}
	for _, rb := range baseGraph.Runbooks {
		intent.Runbooks = append(intent.Runbooks, rb)
	}
	for _, ent := range baseGraph.SortedEntities() {
		intent.Entities = append(intent.Entities, *ent)
	}
	intent.Edges = append(intent.Edges, baseGraph.Edges...)
	g := graph.Reconcile(intent, obs)
	g.DefaultOnImpact = baseGraph.DefaultOnImpact
	g.ObservedAt = baseGraph.ObservedAt
	return g, "k8s+project"
}

func workloadReferenced(refs []RefUse, target string) bool {
	for _, r := range refs {
		if r.TargetName == target {
			return true
		}
	}
	return false
}

func hasManagedRefInBase(ns string, refs []RefUse, store map[string]*KeyStoreSpec, prefix string) bool {
	for _, r := range refs {
		id := fmt.Sprintf("%s%s/%s", prefix, sanitizeID(ns), sanitizeID(r.TargetName))
		if _, ok := store[id]; ok {
			return true
		}
	}
	return false
}

func findHeadConfigUsers(headSet *ManifestSet, ns, name string, isSecret bool) []*WorkloadSpec {
	var out []*WorkloadSpec
	for _, wl := range headSet.Workloads {
		if wl.Namespace != ns {
			continue
		}
		refs := wl.ConfigRefs
		if isSecret {
			refs = wl.SecretRefs
		}
		for _, r := range refs {
			if !r.Optional && r.TargetName == name {
				out = append(out, wl)
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntityID < out[j].EntityID })
	return out
}

func matchingWorkloads(ms *ManifestSet, ns string, selector map[string]string) []*WorkloadSpec {
	var out []*WorkloadSpec
	for _, wl := range ms.Workloads {
		if wl.Namespace == ns && selectorMatches(selector, wl.Labels) {
			out = append(out, wl)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EntityID < out[j].EntityID })
	return out
}

func countMatchingWorkloads(ms *ManifestSet, ns string, selector map[string]string) int {
	return len(matchingWorkloads(ms, ns, selector))
}

func anyWorkloadDeclaresPorts(wls []*WorkloadSpec) bool {
	for _, wl := range wls {
		if len(wl.ContainerPorts) > 0 || len(wl.NamedPorts) > 0 {
			return true
		}
	}
	return false
}

func workloadsExposeTargetPort(wls []*WorkloadSpec, targetPort string) bool {
	if num, err := strconv.Atoi(targetPort); err == nil {
		for _, wl := range wls {
			for _, cp := range wl.ContainerPorts {
				if cp == num {
					return true
				}
			}
		}
		return false
	}
	for _, wl := range wls {
		if _, ok := wl.NamedPorts[targetPort]; ok {
			return true
		}
	}
	return false
}

func lookupMeta(ms *ManifestSet, id string) (string, int) {
	if ms == nil {
		return "", 0
	}
	if x, ok := ms.Workloads[id]; ok {
		return x.File, x.Line
	}
	if x, ok := ms.Services[id]; ok {
		return x.File, x.Line
	}
	if x, ok := ms.Routes[id]; ok {
		return x.File, x.Line
	}
	if x, ok := ms.PVCs[id]; ok {
		return x.File, x.Line
	}
	if x, ok := ms.Configs[id]; ok {
		return x.File, x.Line
	}
	if x, ok := ms.Secrets[id]; ok {
		return x.File, x.Line
	}
	return "", 0
}

func lookupMetaFile(baseSet, headSet *ManifestSet, id string) string {
	if f, _ := lookupMeta(headSet, id); f != "" {
		return f
	}
	f, _ := lookupMeta(baseSet, id)
	return f
}

func lookupMetaLine(baseSet, headSet *ManifestSet, id string) int {
	if f, l := lookupMeta(headSet, id); f != "" && l > 0 {
		return l
	}
	_, l := lookupMeta(baseSet, id)
	return l
}

func isServiceRouted(ms *ManifestSet, ns, name string) bool {
	for _, rt := range ms.Routes {
		for _, be := range rt.Backends {
			if be.ServiceNamespace == ns && be.ServiceName == name {
				return true
			}
		}
	}
	return false
}

func serviceExposesPort(svc *ServiceSpec, wantName string, wantNum int) bool {
	if wantName == "" && wantNum == 0 {
		return true
	}
	for _, p := range svc.Ports {
		if wantName != "" && p.Name == wantName {
			return true
		}
		if wantNum > 0 && p.Port == wantNum {
			return true
		}
	}
	return false
}

func dedupImpactItems(items []model.ImpactItem) []model.ImpactItem {
	seen := make(map[string]bool, len(items))
	var out []model.ImpactItem
	for _, it := range items {
		k := it.EntityID + "|" + string(it.Severity)
		if !seen[k] {
			seen[k] = true
			out = append(out, it)
		}
	}
	return out
}

func rankDecision(d string) int {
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

func rankSeverity(s model.ImpactSeverity) int {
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
