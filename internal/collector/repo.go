package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/eruallhigh/ithildin/internal/model"
)

var (
	skipDirs = map[string]bool{
		".git":         true,
		".ithildin":    true,
		"node_modules": true,
		"vendor":       true,
		"build":        true,
		"bin":          true,
		"dist":         true,
		".cache":       true,
	}
	k8sWorkloadKinds = map[string]bool{
		"Deployment":       true,
		"StatefulSet":      true,
		"DaemonSet":        true,
		"CronJob":          true,
		"Cluster":          true,
		"Service":          true,
		"PersistentVolume": true,
	}
	sanitizeRe = regexp.MustCompile(`[^a-z0-9._:/-]+`)
)

// GitRepoCollector discovers code units, Kubernetes manifests, and Compose files from a local repository.
type GitRepoCollector struct {
	name    string
	rootDir string
}

// NewGitRepoCollector constructs a built-in git-repo collector.
func NewGitRepoCollector(name, rootDir string) *GitRepoCollector {
	return &GitRepoCollector{name: name, rootDir: rootDir}
}

func (c *GitRepoCollector) Name() string { return c.name }

func (c *GitRepoCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	subPath := "."
	if target != nil {
		if p, ok := target["path"].(string); ok && p != "" {
			subPath = p
		}
	}
	scanRoot := filepath.Join(c.rootDir, subPath)
	if filepath.IsAbs(subPath) {
		scanRoot = subPath
	}

	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}
	seen := make(map[string]bool)
	addEntity := func(e model.Entity) {
		if seen[e.ID] {
			return
		}
		seen[e.ID] = true
		frag.Entities = append(frag.Entities, e)
	}
	seenEdge := make(map[string]bool)
	addEdge := func(e model.Edge) {
		key := e.From + "|" + string(e.Kind) + "|" + e.To
		if seenEdge[key] {
			return
		}
		seenEdge[key] = true
		frag.Edges = append(frag.Edges, e)
	}

	err := filepath.WalkDir(scanRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			frag.Warnings = append(frag.Warnings, fmt.Sprintf("walk %s: %v", path, walkErr))
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(c.rootDir, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		base := d.Name()

		switch {
		case base == "go.mod":
			if mod := parseGoModName(path); mod != "" {
				addEntity(model.Entity{
					ID:          "code:go:" + sanitizeID(mod),
					Kind:        model.KindCodeUnit,
					Name:        mod,
					Layer:       "code",
					Status:      model.StatusHealthy,
					Description: "Go module defined in " + rel,
					Attributes:  map[string]any{"type": "go-module", "path": rel},
				})
			}
		case base == "package.json":
			if pkg := parsePackageJSONName(path); pkg != "" {
				addEntity(model.Entity{
					ID:          "code:node:" + sanitizeID(pkg),
					Kind:        model.KindCodeUnit,
					Name:        pkg,
					Layer:       "code",
					Status:      model.StatusHealthy,
					Description: "Node package defined in " + rel,
					Attributes:  map[string]any{"type": "node-package", "path": rel},
				})
			}
		case base == "pyproject.toml":
			if proj := parsePyProjectName(path); proj != "" {
				addEntity(model.Entity{
					ID:          "code:py:" + sanitizeID(proj),
					Kind:        model.KindCodeUnit,
					Name:        proj,
					Layer:       "code",
					Status:      model.StatusHealthy,
					Description: "Python project defined in " + rel,
					Attributes:  map[string]any{"type": "python-project", "path": rel},
				})
			}
		case isComposeFile(base):
			ents, edges := parseComposeFile(path, rel)
			for _, ent := range ents {
				addEntity(ent)
			}
			for _, edge := range edges {
				addEdge(edge)
			}
		case strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml"):
			for _, ent := range parseK8sYAML(path, rel) {
				addEntity(ent)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Auto-wire defined_in edges from Compose services and K8s manifests to matching language code_units.
	langByDir := make(map[string][]string)
	langByName := make(map[string][]string)
	for _, ent := range frag.Entities {
		if !strings.HasPrefix(ent.ID, "code:go:") && !strings.HasPrefix(ent.ID, "code:node:") && !strings.HasPrefix(ent.ID, "code:py:") {
			continue
		}
		if p, ok := ent.Attributes["path"].(string); ok && p != "" {
			dirKey := filepath.ToSlash(filepath.Clean(filepath.Dir(p)))
			langByDir[dirKey] = append(langByDir[dirKey], ent.ID)
		}
		baseName := strings.ToLower(strings.TrimSpace(ent.Name))
		if idx := strings.LastIndexByte(baseName, '/'); idx >= 0 && idx+1 < len(baseName) {
			baseName = baseName[idx+1:]
		}
		if baseName != "" {
			langByName[baseName] = append(langByName[baseName], ent.ID)
		}
	}
	for _, ent := range frag.Entities {
		switch {
		case strings.HasPrefix(ent.ID, "code:compose:"):
			matched := false
			if bc, ok := ent.Attributes["build_context"].(string); ok && bc != "" {
				for _, targetID := range langByDir[bc] {
					addEdge(model.Edge{From: ent.ID, To: targetID, Kind: model.EdgeDefinedIn})
					matched = true
				}
			}
			if !matched {
				if targets := langByName[strings.ToLower(strings.TrimSpace(ent.Name))]; len(targets) == 1 {
					addEdge(model.Edge{From: ent.ID, To: targets[0], Kind: model.EdgeDefinedIn})
				}
			}
		case strings.HasPrefix(ent.ID, "code:k8s:"):
			name := strings.ToLower(strings.TrimSpace(ent.Name))
			if idx := strings.LastIndexByte(name, '/'); idx >= 0 && idx+1 < len(name) {
				name = name[idx+1:]
			}
			if targets := langByName[name]; len(targets) == 1 {
				addEdge(model.Edge{From: ent.ID, To: targets[0], Kind: model.EdgeDefinedIn})
			}
		}
	}

	sort.Slice(frag.Entities, func(i, j int) bool {
		return frag.Entities[i].ID < frag.Entities[j].ID
	})
	sort.Slice(frag.Edges, func(i, j int) bool {
		if frag.Edges[i].From != frag.Edges[j].From {
			return frag.Edges[i].From < frag.Edges[j].From
		}
		if frag.Edges[i].Kind != frag.Edges[j].Kind {
			return frag.Edges[i].Kind < frag.Edges[j].Kind
		}
		return frag.Edges[i].To < frag.Edges[j].To
	})
	return frag, nil
}

func isComposeFile(name string) bool {
	l := strings.ToLower(name)
	return l == "docker-compose.yml" || l == "docker-compose.yaml" || l == "compose.yml" || l == "compose.yaml" ||
		(strings.HasPrefix(l, "docker-compose.") && (strings.HasSuffix(l, ".yml") || strings.HasSuffix(l, ".yaml")))
}

func parseGoModName(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "module ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "module "))
		}
	}
	return ""
}

func parsePackageJSONName(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var obj struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	return obj.Name
}

func parsePyProjectName(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	inProject := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			inProject = line == "[project]"
			continue
		}
		if inProject && strings.HasPrefix(line, "name") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				return strings.Trim(strings.TrimSpace(parts[1]), `"'`)
			}
		}
	}
	return ""
}

func parseComposeFile(path, rel string) ([]model.Entity, []model.Edge) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	var obj struct {
		Services map[string]struct {
			Image     string `yaml:"image"`
			Build     any    `yaml:"build"`
			DependsOn any    `yaml:"depends_on"`
			Ports     []any  `yaml:"ports"`
			Volumes   []any  `yaml:"volumes"`
		} `yaml:"services"`
		Volumes map[string]any `yaml:"volumes"`
	}
	if err := yaml.Unmarshal(raw, &obj); err != nil || len(obj.Services) == 0 {
		return nil, nil
	}

	var out []model.Entity
	var edges []model.Edge

	volNames := make([]string, 0, len(obj.Volumes))
	for v := range obj.Volumes {
		volNames = append(volNames, v)
	}
	sort.Strings(volNames)
	for _, vol := range volNames {
		out = append(out, model.Entity{
			ID:          "storage:compose:" + sanitizeID(vol),
			Kind:        model.KindStorage,
			Name:        vol,
			Layer:       "data",
			Status:      model.StatusHealthy,
			Description: "Docker Compose named volume defined in " + rel,
			Attributes:  map[string]any{"type": "compose-volume", "path": rel},
		})
	}

	svcNames := make([]string, 0, len(obj.Services))
	for name := range obj.Services {
		svcNames = append(svcNames, name)
	}
	sort.Strings(svcNames)

	for _, name := range svcNames {
		svc := obj.Services[name]
		svcID := "code:compose:" + sanitizeID(name)
		attrs := map[string]any{"type": "compose-service", "path": rel}
		if svc.Image != "" {
			attrs["image"] = svc.Image
		}
		if bc := parseComposeBuildContext(svc.Build, rel); bc != "" {
			attrs["build_context"] = bc
		}
		if ports := parseComposePorts(svc.Ports); len(ports) > 0 {
			attrs["ports"] = ports
		}
		out = append(out, model.Entity{
			ID:          svcID,
			Kind:        model.KindCodeUnit,
			Name:        name,
			Layer:       "code",
			Status:      model.StatusHealthy,
			Description: "Docker Compose service defined in " + rel,
			Attributes:  attrs,
		})

		for _, dep := range parseComposeDependsOn(svc.DependsOn) {
			if _, ok := obj.Services[dep]; ok && dep != name {
				edges = append(edges, model.Edge{
					From: svcID,
					To:   "code:compose:" + sanitizeID(dep),
					Kind: model.EdgeDependsOn,
				})
			}
		}

		for _, vol := range parseComposeVolumeMounts(svc.Volumes) {
			if _, ok := obj.Volumes[vol]; ok {
				edges = append(edges, model.Edge{
					From: svcID,
					To:   "storage:compose:" + sanitizeID(vol),
					Kind: model.EdgeMounts,
				})
			}
		}
	}
	return out, edges
}

func parseComposeBuildContext(v any, relComposePath string) string {
	var raw string
	switch t := v.(type) {
	case string:
		raw = strings.TrimSpace(t)
	case map[string]any:
		if ctxStr, ok := t["context"].(string); ok {
			raw = strings.TrimSpace(ctxStr)
		}
	}
	if raw == "" || strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "git@") {
		return ""
	}
	baseDir := filepath.Dir(relComposePath)
	joined := raw
	if !filepath.IsAbs(raw) {
		joined = filepath.Join(baseDir, raw)
	}
	return filepath.ToSlash(filepath.Clean(joined))
}

func parseComposeDependsOn(v any) []string {
	var deps []string
	switch t := v.(type) {
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && s != "" {
				deps = append(deps, s)
			}
		}
	case map[string]any:
		for k := range t {
			if k != "" {
				deps = append(deps, k)
			}
		}
	}
	sort.Strings(deps)
	return deps
}

func parseComposePorts(ports []any) []string {
	var out []string
	for _, p := range ports {
		switch t := p.(type) {
		case string:
			if t != "" {
				out = append(out, t)
			}
		case int:
			out = append(out, fmt.Sprintf("%d", t))
		case map[string]any:
			pub := fmt.Sprint(t["published"])
			tgt := fmt.Sprint(t["target"])
			if tgt != "" && tgt != "<nil>" {
				if pub != "" && pub != "<nil>" {
					out = append(out, pub+":"+tgt)
				} else {
					out = append(out, tgt)
				}
			}
		}
	}
	return out
}

func parseComposeVolumeMounts(vols []any) []string {
	var out []string
	for _, v := range vols {
		switch t := v.(type) {
		case string:
			parts := strings.SplitN(t, ":", 2)
			if len(parts) == 2 {
				src := strings.TrimSpace(parts[0])
				if src != "" && !strings.HasPrefix(src, ".") && !strings.HasPrefix(src, "/") && !strings.HasPrefix(src, "~") {
					out = append(out, src)
				}
			}
		case map[string]any:
			typ, _ := t["type"].(string)
			src, _ := t["source"].(string)
			if (typ == "" || typ == "volume") && src != "" && !strings.HasPrefix(src, ".") && !strings.HasPrefix(src, "/") && !strings.HasPrefix(src, "~") {
				out = append(out, src)
			}
		}
	}
	sort.Strings(out)
	return out
}

func parseK8sYAML(path, rel string) []model.Entity {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var out []model.Entity
	for {
		var obj struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Metadata   struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
		}
		err := dec.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			break
		}
		if obj.APIVersion == "" || obj.Metadata.Name == "" || !k8sWorkloadKinds[obj.Kind] {
			continue
		}
		ns := obj.Metadata.Namespace
		if ns == "" {
			ns = "default"
		}
		id := fmt.Sprintf("code:k8s:%s/%s/%s", sanitizeID(ns), sanitizeID(obj.Kind), sanitizeID(obj.Metadata.Name))
		out = append(out, model.Entity{
			ID:          id,
			Kind:        model.KindCodeUnit,
			Name:        fmt.Sprintf("%s/%s", obj.Kind, obj.Metadata.Name),
			Layer:       "code",
			Status:      model.StatusHealthy,
			Description: fmt.Sprintf("Kubernetes %s in %s (%s)", obj.Kind, ns, rel),
			Attributes: map[string]any{
				"type":      "k8s-manifest",
				"k8s_kind":  obj.Kind,
				"namespace": ns,
				"path":      rel,
			},
		})
	}
	return out
}

func sanitizeID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = sanitizeRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-._:/")
	if s == "" {
		return "unnamed"
	}
	return s
}
