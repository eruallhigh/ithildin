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
			for _, ent := range parseComposeFile(path, rel) {
				addEntity(ent)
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

	sort.Slice(frag.Entities, func(i, j int) bool {
		return frag.Entities[i].ID < frag.Entities[j].ID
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

func parseComposeFile(path, rel string) []model.Entity {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var obj struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &obj); err != nil || len(obj.Services) == 0 {
		return nil
	}
	var out []model.Entity
	for name, svc := range obj.Services {
		attrs := map[string]any{"type": "compose-service", "path": rel}
		if svc.Image != "" {
			attrs["image"] = svc.Image
		}
		out = append(out, model.Entity{
			ID:          "code:compose:" + sanitizeID(name),
			Kind:        model.KindCodeUnit,
			Name:        name,
			Layer:       "code",
			Status:      model.StatusHealthy,
			Description: "Docker Compose service defined in " + rel,
			Attributes:  attrs,
		})
	}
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
