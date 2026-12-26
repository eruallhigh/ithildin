package k8simpact

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/eruallhigh/ithildin/internal/model"
)

var sanitizeIDRe = regexp.MustCompile(`[^a-z0-9._:/-]+`)

// ManifestSet holds parsed Kubernetes manifests indexed by canonical ithildin entity ID.
type ManifestSet struct {
	Source    string
	Workloads map[string]*WorkloadSpec
	Services  map[string]*ServiceSpec
	Routes    map[string]*RouteSpec
	PVCs      map[string]*ResourceMeta
	Configs   map[string]*KeyStoreSpec // ConfigMaps (key names only)
	Secrets   map[string]*KeyStoreSpec // Secrets (key names only — NEVER secret values)
	PDBs      []PDBSpec
	PDBsByID  map[string]PDBSpec
	Warnings  []string
}

type ResourceMeta struct {
	EntityID  string
	Kind      string
	Namespace string
	Name      string
	File      string
	Line      int
}

type RefUse struct {
	TargetName string
	Key        string
	Optional   bool
}

type WorkloadSpec struct {
	ResourceMeta
	Replicas             int
	HasExplicitReplicas  bool
	Labels               map[string]string
	ServiceName          string // StatefulSet immutable field
	Selector             map[string]string
	VolumeClaimTemplates []string
	ContainerPorts       []int
	NamedPorts           map[string]int
	ConfigRefs           []RefUse
	SecretRefs           []RefUse
	PVCNames             []string
	Images               []string
	HasPDB               bool
	MinAvailable         string
	MaxUnavailable       string
}

type ServicePort struct {
	Name       string
	Port       int
	TargetPort string
}

type ServiceSpec struct {
	ResourceMeta
	Type     string
	Selector map[string]string
	Ports    []ServicePort
}

type RouteBackend struct {
	ServiceNamespace string
	ServiceName      string
	PortName         string
	PortNumber       int
}

type RouteSpec struct {
	ResourceMeta
	Hosts    []string
	Backends []RouteBackend
}

type KeyStoreSpec struct {
	ResourceMeta
	Keys map[string]bool // Only key names; never values.
}

type PDBSpec struct {
	ID             string
	Namespace      string
	Name           string
	File           string
	Line           int
	Selector       map[string]string
	MinAvailable   string
	MaxUnavailable string
}

func newManifestSet(source string) *ManifestSet {
	return &ManifestSet{
		Source:    source,
		Workloads: make(map[string]*WorkloadSpec),
		Services:  make(map[string]*ServiceSpec),
		Routes:    make(map[string]*RouteSpec),
		PVCs:      make(map[string]*ResourceMeta),
		Configs:   make(map[string]*KeyStoreSpec),
		Secrets:   make(map[string]*KeyStoreSpec),
		PDBsByID:  make(map[string]PDBSpec),
	}
}

// ParseManifestPath parses a single YAML file or recursively walks a directory of K8s manifests.
func ParseManifestPath(path string) (*ManifestSet, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat manifest path %s: %w", path, err)
	}
	ms := newManifestSet(path)
	if !info.IsDir() {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read manifest %s: %w", path, err)
		}
		ms.ingestYAML(filepath.ToSlash(path), raw)
		ms.finalize()
		return ms, nil
	}

	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			ms.Warnings = append(ms.Warnings, fmt.Sprintf("walk %s: %v", p, walkErr))
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".ithildin", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		base := strings.ToLower(d.Name())
		if base == "chart.yaml" || base == "values.yaml" || base == "kustomization.yaml" || base == "kustomization.yml" {
			return nil
		}
		if !strings.HasSuffix(base, ".yaml") && !strings.HasSuffix(base, ".yml") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			ms.Warnings = append(ms.Warnings, fmt.Sprintf("read %s: %v", p, err))
			return nil
		}
		ms.ingestYAML(filepath.ToSlash(p), raw)
		return nil
	})
	if err != nil {
		return nil, err
	}
	ms.finalize()
	return ms, nil
}

// ParseManifestBytes parses multi-document Kubernetes YAML from raw bytes.
func ParseManifestBytes(source string, raw []byte) (*ManifestSet, error) {
	ms := newManifestSet(source)
	ms.ingestYAML(source, raw)
	ms.finalize()
	return ms, nil
}

// ParseManifestGitRef reads YAML manifests at a git commit/ref without modifying the working tree.
func ParseManifestGitRef(repoDir, gitRef, subPath string) (*ManifestSet, error) {
	if strings.HasPrefix(gitRef, "-") {
		return nil, fmt.Errorf("invalid git ref %q", gitRef)
	}
	args := []string{"-C", repoDir, "ls-tree", "-r", "--name-only", gitRef}
	if subPath != "" && subPath != "." {
		args = append(args, "--", subPath)
	}
	out, err := exec.Command("git", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-tree %s: %w", gitRef, err)
	}
	ms := newManifestSet(gitRef + ":" + subPath)
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		file := strings.TrimSpace(line)
		if file == "" {
			continue
		}
		low := strings.ToLower(file)
		base := strings.ToLower(filepath.Base(file))
		if strings.Contains(low, ".ithildin/") || base == "chart.yaml" || base == "values.yaml" || base == "kustomization.yaml" || base == "kustomization.yml" {
			continue
		}
		if !strings.HasSuffix(low, ".yaml") && !strings.HasSuffix(low, ".yml") {
			continue
		}
		raw, err := exec.Command("git", "-C", repoDir, "show", gitRef+":"+file).Output()
		if err != nil {
			ms.Warnings = append(ms.Warnings, fmt.Sprintf("git show %s:%s: %v", gitRef, file, err))
			continue
		}
		ms.ingestYAML(file, raw)
	}
	ms.finalize()
	return ms, nil
}

func (ms *ManifestSet) ingestYAML(file string, raw []byte) {
	// Skip unrendered Helm template files containing Go template delimiters.
	if bytes.Contains(raw, []byte("{{")) && bytes.Contains(raw, []byte("}}")) {
		ms.Warnings = append(ms.Warnings, fmt.Sprintf("skipped unrendered template %s", file))
		return
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var rootNode yaml.Node
		err := dec.Decode(&rootNode)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			ms.Warnings = append(ms.Warnings, fmt.Sprintf("parse %s: %v", file, err))
			break
		}
		docLine := rootNode.Line
		if len(rootNode.Content) > 0 && rootNode.Content[0].Line > 0 {
			docLine = rootNode.Content[0].Line
		}
		var doc map[string]any
		if err := rootNode.Decode(&doc); err != nil {
			ms.Warnings = append(ms.Warnings, fmt.Sprintf("decode %s: %v", file, err))
			continue
		}
		if len(doc) == 0 {
			continue
		}
		ms.ingestObject(file, docLine, doc)
	}
}

func (ms *ManifestSet) ingestObject(file string, line int, obj map[string]any) {
	kind := strVal(obj["kind"])
	if kind == "" {
		return
	}
	if kind == "List" {
		if items, ok := obj["items"].([]any); ok {
			for _, it := range items {
				if m, ok := it.(map[string]any); ok {
					ms.ingestObject(file, line, m)
				}
			}
		}
		return
	}
	meta := asMap(obj["metadata"])
	name := strVal(meta["name"])
	if name == "" {
		return
	}
	ns := strVal(meta["namespace"])
	if ns == "" {
		ns = "default"
	}
	spec := asMap(obj["spec"])

	switch kind {
	case "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob":
		id := fmt.Sprintf("workload:%s/%s", sanitizeID(ns), sanitizeID(name))
		wl := &WorkloadSpec{
			ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
			Replicas:     1,
			Labels:       strMap(asMap(meta["labels"])),
			ServiceName:  strVal(spec["serviceName"]),
			Selector:     strMap(asMap(asMap(spec["selector"])["matchLabels"])),
		}
		if repRaw, exists := spec["replicas"]; exists && repRaw != nil {
			wl.HasExplicitReplicas = true
			wl.Replicas = intVal(repRaw, 1)
		}
		if vcts, ok := spec["volumeClaimTemplates"].([]any); ok {
			for _, raw := range vcts {
				if m := asMap(raw); m != nil {
					if vn := strVal(asMap(m["metadata"])["name"]); vn != "" {
						wl.VolumeClaimTemplates = append(wl.VolumeClaimTemplates, vn)
					}
				}
			}
			sort.Strings(wl.VolumeClaimTemplates)
		}
		tmpl := asMap(spec["template"])
		if kind == "CronJob" {
			tmpl = asMap(asMap(asMap(spec["jobTemplate"])["spec"])["template"])
		}
		tmplLabels := strMap(asMap(asMap(tmpl["metadata"])["labels"]))
		if len(tmplLabels) > 0 {
			wl.Labels = tmplLabels
		}
		podSpec := asMap(tmpl["spec"])
		ms.extractPodSpecRefs(podSpec, wl)
		ms.Workloads[id] = wl

	case "Service":
		id := fmt.Sprintf("vip:k8s-svc:%s/%s", sanitizeID(ns), sanitizeID(name))
		svc := &ServiceSpec{
			ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
			Type:         strVal(spec["type"]),
			Selector:     strMap(asMap(spec["selector"])),
		}
		if ports, ok := spec["ports"].([]any); ok {
			for _, p := range ports {
				pm := asMap(p)
				if pm == nil {
					continue
				}
				sp := ServicePort{
					Name: strVal(pm["name"]),
					Port: intVal(pm["port"], 0),
				}
				if tp := pm["targetPort"]; tp != nil {
					sp.TargetPort = fmt.Sprint(tp)
				}
				svc.Ports = append(svc.Ports, sp)
			}
		}
		ms.Services[id] = svc

	case "Ingress":
		hostBackends := make(map[string][]RouteBackend)
		var hostsOrder []string
		var fallbackBackends []RouteBackend
		if rules, ok := spec["rules"].([]any); ok {
			for _, r := range rules {
				rm := asMap(r)
				h := strings.TrimSpace(strings.ToLower(strVal(rm["host"])))
				var rBackends []RouteBackend
				if paths, ok := asMap(rm["http"])["paths"].([]any); ok {
					for _, p := range paths {
						svcRef := asMap(asMap(asMap(p)["backend"])["service"])
						if sn := strVal(svcRef["name"]); sn != "" {
							pm := asMap(svcRef["port"])
							rBackends = append(rBackends, RouteBackend{
								ServiceNamespace: ns,
								ServiceName:      sn,
								PortName:         strVal(pm["name"]),
								PortNumber:       intVal(pm["number"], 0),
							})
						}
					}
				}
				if h != "" && !strings.HasPrefix(h, "*") {
					if _, seen := hostBackends[h]; !seen {
						hostsOrder = append(hostsOrder, h)
					}
					hostBackends[h] = append(hostBackends[h], rBackends...)
				} else {
					fallbackBackends = append(fallbackBackends, rBackends...)
				}
			}
		}
		if defSvc := asMap(asMap(spec["defaultBackend"])["service"]); defSvc != nil {
			if sn := strVal(defSvc["name"]); sn != "" {
				pm := asMap(defSvc["port"])
				fallbackBackends = append(fallbackBackends, RouteBackend{
					ServiceNamespace: ns,
					ServiceName:      sn,
					PortName:         strVal(pm["name"]),
					PortNumber:       intVal(pm["number"], 0),
				})
			}
		}
		if len(hostsOrder) > 0 {
			for _, h := range hostsOrder {
				id := "route:" + sanitizeID(h)
				if existing, exists := ms.Routes[id]; exists {
					existing.Backends = append(existing.Backends, hostBackends[h]...)
				} else {
					ms.Routes[id] = &RouteSpec{
						ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
						Hosts:        []string{h},
						Backends:     hostBackends[h],
					}
				}
			}
		}
		if len(hostsOrder) == 0 || len(fallbackBackends) > 0 {
			id := fmt.Sprintf("route:k8s-ingress:%s/%s", sanitizeID(ns), sanitizeID(name))
			if existing, exists := ms.Routes[id]; exists {
				existing.Backends = append(existing.Backends, fallbackBackends...)
			} else {
				ms.Routes[id] = &RouteSpec{
					ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
					Backends:     fallbackBackends,
				}
			}
		}

	case "HTTPRoute":
		var validHosts []string
		if hs, ok := spec["hostnames"].([]any); ok {
			for _, h := range hs {
				s := strings.TrimSpace(strings.ToLower(strVal(h)))
				if s != "" && !strings.HasPrefix(s, "*") {
					validHosts = append(validHosts, s)
				}
			}
		}
		var backends []RouteBackend
		if rules, ok := spec["rules"].([]any); ok {
			for _, r := range rules {
				if brefs, ok := asMap(r)["backendRefs"].([]any); ok {
					for _, br := range brefs {
						bm := asMap(br)
						sn := strVal(bm["name"])
						if sn == "" {
							continue
						}
						bns := strVal(bm["namespace"])
						if bns == "" {
							bns = ns
						}
						backends = append(backends, RouteBackend{
							ServiceNamespace: bns,
							ServiceName:      sn,
							PortNumber:       intVal(bm["port"], 0),
						})
					}
				}
			}
		}
		if len(validHosts) > 0 {
			for _, h := range validHosts {
				id := "route:" + sanitizeID(h)
				if existing, exists := ms.Routes[id]; exists {
					existing.Backends = append(existing.Backends, backends...)
				} else {
					ms.Routes[id] = &RouteSpec{
						ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
						Hosts:        []string{h},
						Backends:     append([]RouteBackend(nil), backends...),
					}
				}
			}
		} else {
			id := fmt.Sprintf("route:k8s-httproute:%s/%s", sanitizeID(ns), sanitizeID(name))
			if existing, exists := ms.Routes[id]; exists {
				existing.Backends = append(existing.Backends, backends...)
			} else {
				ms.Routes[id] = &RouteSpec{
					ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
					Backends:     append([]RouteBackend(nil), backends...),
				}
			}
		}

	case "PersistentVolumeClaim":
		id := fmt.Sprintf("storage:pvc:%s/%s", sanitizeID(ns), sanitizeID(name))
		ms.PVCs[id] = &ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line}

	case "ConfigMap":
		id := fmt.Sprintf("code:k8s-cm:%s/%s", sanitizeID(ns), sanitizeID(name))
		keys := make(map[string]bool)
		for k := range asMap(obj["data"]) {
			keys[k] = true
		}
		for k := range asMap(obj["binaryData"]) {
			keys[k] = true
		}
		ms.Configs[id] = &KeyStoreSpec{
			ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
			Keys:         keys,
		}

	case "Secret":
		// NEVER store secret values — only key names.
		id := fmt.Sprintf("code:k8s-secret:%s/%s", sanitizeID(ns), sanitizeID(name))
		keys := make(map[string]bool)
		for k := range asMap(obj["data"]) {
			keys[k] = true
		}
		for k := range asMap(obj["stringData"]) {
			keys[k] = true
		}
		ms.Secrets[id] = &KeyStoreSpec{
			ResourceMeta: ResourceMeta{EntityID: id, Kind: kind, Namespace: ns, Name: name, File: file, Line: line},
			Keys:         keys,
		}

	case "PodDisruptionBudget":
		id := fmt.Sprintf("pdb:%s/%s", sanitizeID(ns), sanitizeID(name))
		pdb := PDBSpec{
			ID:        id,
			Namespace: ns,
			Name:      name,
			File:      file,
			Line:      line,
			Selector:  strMap(asMap(asMap(spec["selector"])["matchLabels"])),
		}
		if v := spec["minAvailable"]; v != nil {
			pdb.MinAvailable = fmt.Sprint(v)
		}
		if v := spec["maxUnavailable"]; v != nil {
			pdb.MaxUnavailable = fmt.Sprint(v)
		}
		ms.PDBs = append(ms.PDBs, pdb)
		ms.PDBsByID[id] = pdb
	}
}

func (ms *ManifestSet) extractPodSpecRefs(podSpec map[string]any, wl *WorkloadSpec) {
	if podSpec == nil {
		return
	}
	if vols, ok := podSpec["volumes"].([]any); ok {
		for _, v := range vols {
			vm := asMap(v)
			if vm == nil {
				continue
			}
			if pvc := asMap(vm["persistentVolumeClaim"]); pvc != nil {
				if cn := strVal(pvc["claimName"]); cn != "" {
					wl.PVCNames = append(wl.PVCNames, cn)
				}
			}
			if cm := asMap(vm["configMap"]); cm != nil {
				if cn := strVal(cm["name"]); cn != "" {
					opt, _ := cm["optional"].(bool)
					wl.ConfigRefs = append(wl.ConfigRefs, RefUse{TargetName: cn, Optional: opt})
				}
			}
			if sec := asMap(vm["secret"]); sec != nil {
				if sn := strVal(sec["secretName"]); sn != "" {
					opt, _ := sec["optional"].(bool)
					wl.SecretRefs = append(wl.SecretRefs, RefUse{TargetName: sn, Optional: opt})
				}
			}
		}
	}

	for _, cKey := range []string{"initContainers", "containers"} {
		containers, _ := podSpec[cKey].([]any)
		for _, c := range containers {
			cm := asMap(c)
			if cm == nil {
				continue
			}
			if img := strVal(cm["image"]); img != "" && cKey == "containers" {
				wl.Images = append(wl.Images, img)
			}
			if ports, ok := cm["ports"].([]any); ok {
				for _, p := range ports {
					pm := asMap(p)
					if cp := intVal(pm["containerPort"], 0); cp > 0 {
						wl.ContainerPorts = append(wl.ContainerPorts, cp)
						if pn := strVal(pm["name"]); pn != "" {
							if wl.NamedPorts == nil {
								wl.NamedPorts = make(map[string]int)
							}
							wl.NamedPorts[pn] = cp
						}
					}
				}
			}
			if envFrom, ok := cm["envFrom"].([]any); ok {
				for _, ef := range envFrom {
					efm := asMap(ef)
					if cmr := asMap(efm["configMapRef"]); cmr != nil {
						if cn := strVal(cmr["name"]); cn != "" {
							opt, _ := cmr["optional"].(bool)
							wl.ConfigRefs = append(wl.ConfigRefs, RefUse{TargetName: cn, Optional: opt})
						}
					}
					if sr := asMap(efm["secretRef"]); sr != nil {
						if sn := strVal(sr["name"]); sn != "" {
							opt, _ := sr["optional"].(bool)
							wl.SecretRefs = append(wl.SecretRefs, RefUse{TargetName: sn, Optional: opt})
						}
					}
				}
			}
			if env, ok := cm["env"].([]any); ok {
				for _, e := range env {
					vf := asMap(asMap(e)["valueFrom"])
					if cmk := asMap(vf["configMapKeyRef"]); cmk != nil {
						if cn := strVal(cmk["name"]); cn != "" {
							opt, _ := cmk["optional"].(bool)
							wl.ConfigRefs = append(wl.ConfigRefs, RefUse{TargetName: cn, Key: strVal(cmk["key"]), Optional: opt})
						}
					}
					if sk := asMap(vf["secretKeyRef"]); sk != nil {
						if sn := strVal(sk["name"]); sn != "" {
							opt, _ := sk["optional"].(bool)
							wl.SecretRefs = append(wl.SecretRefs, RefUse{TargetName: sn, Key: strVal(sk["key"]), Optional: opt})
						}
					}
				}
			}
		}
	}
}

func (ms *ManifestSet) finalize() {
	for _, pdb := range ms.PDBs {
		for _, wl := range ms.Workloads {
			if wl.Namespace != pdb.Namespace {
				continue
			}
			if selectorMatches(pdb.Selector, wl.Labels) {
				wl.HasPDB = true
				wl.MinAvailable = pdb.MinAvailable
				wl.MaxUnavailable = pdb.MaxUnavailable
			}
		}
	}
}

// ToFragment converts the parsed Kubernetes ManifestSet into a validated ithildin GraphFragment.
func (ms *ManifestSet) ToFragment(collectorName string) *model.GraphFragment {
	frag := &model.GraphFragment{Collector: collectorName}
	seenEnt := make(map[string]bool)
	addEnt := func(e model.Entity) {
		if !seenEnt[e.ID] {
			seenEnt[e.ID] = true
			frag.Entities = append(frag.Entities, e)
		}
	}
	seenEdge := make(map[string]bool)
	addEdge := func(e model.Edge) {
		k := e.From + "|" + string(e.Kind) + "|" + e.To
		if !seenEdge[k] {
			seenEdge[k] = true
			frag.Edges = append(frag.Edges, e)
		}
	}

	for _, cm := range ms.Configs {
		addEnt(model.Entity{
			ID:         cm.EntityID,
			Kind:       model.KindCodeUnit,
			Name:       "ConfigMap/" + cm.Namespace + "/" + cm.Name,
			Layer:      "platform",
			Status:     model.StatusHealthy,
			Attributes: map[string]any{"k8s_kind": "ConfigMap", "namespace": cm.Namespace, "key_count": len(cm.Keys)},
		})
	}
	for _, sec := range ms.Secrets {
		addEnt(model.Entity{
			ID:         sec.EntityID,
			Kind:       model.KindCodeUnit,
			Name:       "Secret/" + sec.Namespace + "/" + sec.Name,
			Layer:      "platform",
			Status:     model.StatusHealthy,
			Attributes: map[string]any{"k8s_kind": "Secret", "namespace": sec.Namespace, "key_count": len(sec.Keys)},
		})
	}
	for _, pvc := range ms.PVCs {
		addEnt(model.Entity{
			ID:         pvc.EntityID,
			Kind:       model.KindStorage,
			Name:       pvc.Namespace + "/" + pvc.Name,
			Layer:      "data",
			Status:     model.StatusHealthy,
			Attributes: map[string]any{"k8s_kind": "PersistentVolumeClaim", "namespace": pvc.Namespace},
		})
	}

	for _, wl := range ms.Workloads {
		attrs := map[string]any{
			"k8s_kind":  wl.Kind,
			"namespace": wl.Namespace,
			"replicas":  wl.Replicas,
		}
		if wl.HasPDB {
			attrs["has_pdb"] = true
		}
		crit := model.CriticalityHigh
		if wl.Kind == "StatefulSet" {
			crit = model.CriticalityCritical
		}
		addEnt(model.Entity{
			ID:          wl.EntityID,
			Kind:        model.KindWorkload,
			Name:        wl.Namespace + "/" + wl.Name,
			Layer:       "platform",
			Status:      model.StatusHealthy,
			Criticality: crit,
			Attributes:  attrs,
		})
		for _, pvcName := range wl.PVCNames {
			pvcID := fmt.Sprintf("storage:pvc:%s/%s", sanitizeID(wl.Namespace), sanitizeID(pvcName))
			addEdge(model.Edge{From: wl.EntityID, To: pvcID, Kind: model.EdgeMounts, Criticality: model.EdgeCriticalityHard})
		}
		for _, ref := range wl.ConfigRefs {
			cmID := fmt.Sprintf("code:k8s-cm:%s/%s", sanitizeID(wl.Namespace), sanitizeID(ref.TargetName))
			ec := model.EdgeCriticalityHard
			if ref.Optional {
				ec = model.EdgeCriticalitySoft
			}
			addEdge(model.Edge{From: wl.EntityID, To: cmID, Kind: model.EdgeDependsOn, Criticality: ec})
		}
		for _, ref := range wl.SecretRefs {
			secID := fmt.Sprintf("code:k8s-secret:%s/%s", sanitizeID(wl.Namespace), sanitizeID(ref.TargetName))
			ec := model.EdgeCriticalityHard
			if ref.Optional {
				ec = model.EdgeCriticalitySoft
			}
			addEdge(model.Edge{From: wl.EntityID, To: secID, Kind: model.EdgeDependsOn, Criticality: ec})
		}
	}

	svcByNSName := make(map[string]*ServiceSpec, len(ms.Services))
	for _, svc := range ms.Services {
		svcByNSName[svc.Namespace+"/"+svc.Name] = svc
		addEnt(model.Entity{
			ID:         svc.EntityID,
			Kind:       model.KindVIP,
			Name:       svc.Namespace + "/" + svc.Name,
			Layer:      "edge",
			Status:     model.StatusHealthy,
			Attributes: map[string]any{"k8s_kind": "Service", "namespace": svc.Namespace},
		})
		if len(svc.Selector) > 0 {
			for _, wl := range ms.Workloads {
				if wl.Namespace == svc.Namespace && selectorMatches(svc.Selector, wl.Labels) {
					addEdge(model.Edge{From: svc.EntityID, To: wl.EntityID, Kind: model.EdgeRoutesTo, Criticality: model.EdgeCriticalityHard})
				}
			}
		}
	}

	for _, rt := range ms.Routes {
		name := rt.Namespace + "/" + rt.Name
		if len(rt.Hosts) > 0 {
			name = rt.Hosts[0]
		}
		addEnt(model.Entity{
			ID:          rt.EntityID,
			Kind:        model.KindRoute,
			Name:        name,
			Layer:       "edge",
			Status:      model.StatusHealthy,
			Criticality: model.CriticalityCritical,
			Attributes:  map[string]any{"k8s_kind": rt.Kind, "namespace": rt.Namespace},
		})
		for _, be := range rt.Backends {
			if svc, ok := svcByNSName[be.ServiceNamespace+"/"+be.ServiceName]; ok {
				addEdge(model.Edge{From: rt.EntityID, To: svc.EntityID, Kind: model.EdgeRoutesTo, Criticality: model.EdgeCriticalityHard})
			}
		}
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	sort.Slice(frag.Edges, func(i, j int) bool {
		if frag.Edges[i].From != frag.Edges[j].From {
			return frag.Edges[i].From < frag.Edges[j].From
		}
		if frag.Edges[i].To != frag.Edges[j].To {
			return frag.Edges[i].To < frag.Edges[j].To
		}
		return frag.Edges[i].Kind < frag.Edges[j].Kind
	})
	return frag
}

func selectorMatches(selector, labels map[string]string) bool {
	if len(selector) == 0 || len(labels) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func strMap(m map[string]any) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = fmt.Sprint(v)
	}
	return out
}

func intVal(v any, def int) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	default:
		return def
	}
}

func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = sanitizeIDRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._:/")
	if s == "" {
		return "unnamed"
	}
	return s
}
