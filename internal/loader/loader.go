package loader

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/eruallhigh/ithildin/internal/model"
)

const (
	// DirName is the hidden project configuration directory name.
	DirName = ".ithildin"
)

// ProjectData holds everything loaded from a repository's .ithildin/ directory.
type ProjectData struct {
	RootDir  string
	MetaDir  string
	Config   *model.Config
	Intent   *model.IntentDocument
	Observed *model.ObservedState
}

// FindProjectRoot locates the directory containing .ithildin/ starting at startDir and walking upward.
func FindProjectRoot(startDir string) (string, error) {
	abs, err := filepath.Abs(startDir)
	if err != nil {
		return "", err
	}
	cur := abs
	for {
		info, err := os.Stat(filepath.Join(cur, DirName))
		if err == nil && info.IsDir() {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no %s directory found starting from %s (run 'ithildin init')", DirName, abs)
		}
		cur = parent
	}
}

// LoadProject loads config, merged intent YAML files, and optional observed.json from rootDir.
func LoadProject(startDir string, walkUp bool) (*ProjectData, error) {
	var root string
	var err error
	if walkUp {
		root, err = FindProjectRoot(startDir)
		if err != nil {
			return nil, err
		}
	} else {
		root, err = filepath.Abs(startDir)
		if err != nil {
			return nil, err
		}
		info, statErr := os.Stat(filepath.Join(root, DirName))
		if statErr != nil || !info.IsDir() {
			return nil, fmt.Errorf("no %s directory found in %s (run 'ithildin init')", DirName, root)
		}
	}

	metaDir := filepath.Join(root, DirName)

	cfg, err := loadConfig(filepath.Join(metaDir, "config.yaml"), filepath.Base(root))
	if err != nil {
		return nil, err
	}

	intent, err := loadIntentDir(filepath.Join(metaDir, "intent"))
	if err != nil {
		return nil, err
	}

	observed, err := loadObserved(filepath.Join(metaDir, "state", "observed.json"))
	if err != nil {
		return nil, err
	}

	return &ProjectData{
		RootDir:  root,
		MetaDir:  metaDir,
		Config:   cfg,
		Intent:   intent,
		Observed: observed,
	}, nil
}

func loadConfig(path, defaultName string) (*model.Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &model.Config{
				APIVersion: model.SchemaVersion,
				Project:    model.ProjectMeta{Name: defaultName},
				Collectors: []model.CollectorConfig{
					{Name: "repo", Type: "git-repo", Enabled: true, Target: map[string]any{"path": "."}},
				},
			}, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg model.Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.APIVersion == "" {
		cfg.APIVersion = model.SchemaVersion
	}
	if cfg.Project.Name == "" {
		cfg.Project.Name = defaultName
	}
	return &cfg, nil
}

func loadIntentDir(intentDir string) (*model.IntentDocument, error) {
	merged := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
	}

	entries, err := os.ReadDir(intentDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return merged, nil
		}
		return nil, fmt.Errorf("read intent dir %s: %w", intentDir, err)
	}

	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, filepath.Join(intentDir, entry.Name()))
		}
	}
	sort.Strings(files)

	for _, file := range files {
		rel := filepath.Join(DirName, "intent", filepath.Base(file))
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("read intent file %s: %w", rel, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		for {
			var doc model.IntentDocument
			err := dec.Decode(&doc)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("parse intent file %s: %w", rel, err)
			}
			if doc.APIVersion != "" && doc.APIVersion != model.SchemaVersion {
				merged.APIVersion = doc.APIVersion
			}
			for i := range doc.Entities {
				doc.Entities[i].SourceFile = rel
				doc.Entities[i].Declared = true
				merged.Entities = append(merged.Entities, doc.Entities[i])
			}
			for i := range doc.Edges {
				doc.Edges[i].SourceFile = rel
				doc.Edges[i].Declared = true
				merged.Edges = append(merged.Edges, doc.Edges[i])
			}
			for i := range doc.Guardrails {
				doc.Guardrails[i].SourceFile = rel
				merged.Guardrails = append(merged.Guardrails, doc.Guardrails[i])
			}
			for i := range doc.Runbooks {
				doc.Runbooks[i].SourceFile = rel
				merged.Runbooks = append(merged.Runbooks, doc.Runbooks[i])
			}
		}
	}

	return merged, nil
}

func loadObserved(path string) (*model.ObservedState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read observed state %s: %w", path, err)
	}
	var state model.ObservedState
	if err := json.Unmarshal(data, &state); err == nil && (len(state.Fragments) > 0 || state.APIVersion != "") {
		return &state, nil
	}
	// Fallback: accept a single GraphFragment JSON file directly.
	var frag model.GraphFragment
	if err := json.Unmarshal(data, &frag); err != nil {
		return nil, fmt.Errorf("parse observed state %s: %w", path, err)
	}
	return &model.ObservedState{
		APIVersion:  model.SchemaVersion,
		CollectedAt: frag.CollectedAt,
		Fragments:   []model.GraphFragment{frag},
	}, nil
}

// SaveObserved writes observed fragments deterministically to .ithildin/state/observed.json.
func SaveObserved(metaDir string, state *model.ObservedState) error {
	stateDir := filepath.Join(metaDir, "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	if state.APIVersion == "" {
		state.APIVersion = model.SchemaVersion
	}
	sort.SliceStable(state.Fragments, func(i, j int) bool {
		return state.Fragments[i].Collector < state.Fragments[j].Collector
	})
	raw, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal observed state: %w", err)
	}
	raw = append(raw, '\n')
	outPath := filepath.Join(stateDir, "observed.json")
	if err := os.WriteFile(outPath, raw, 0o644); err != nil {
		return fmt.Errorf("write observed state %s: %w", outPath, err)
	}
	return nil
}

// InitProject scaffolds a starter .ithildin/ directory in targetDir without overwriting existing files.
func InitProject(targetDir, projectName string) error {
	return InitProjectWithOptions(targetDir, projectName, false)
}

// InitProjectWithOptions scaffolds .ithildin/ in targetDir; when skipStarterTopology is true,
// sample placeholder entities (topology.yaml) are omitted (used by `init --from-observed`).
func InitProjectWithOptions(targetDir, projectName string, skipStarterTopology bool) error {
	abs, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	if projectName == "" {
		projectName = filepath.Base(abs)
	}

	metaDir := filepath.Join(abs, DirName)
	for _, sub := range []string{"intent", "plugins", "state"} {
		if err := os.MkdirAll(filepath.Join(metaDir, sub), 0o755); err != nil {
			return err
		}
	}

	files := map[string]string{
		filepath.Join(metaDir, ".gitignore"): "state/\n",
		filepath.Join(metaDir, "config.yaml"): fmt.Sprintf(`apiVersion: %s
project:
  name: %s
  description: "Cross-layer infrastructure and software topology"
drift:
  ignore_unmanaged_kinds: [code_unit]
collectors:
  - name: repo
    type: git-repo
    enabled: true
    target:
      path: "."
  # Example external plugin (place executable ithildin-collector-<type> in .ithildin/plugins/ or $PATH):
  # - name: k8s-prod
  #   type: kubernetes
  #   enabled: false
  #   target:
  #     context: prod
`, model.SchemaVersion, projectName),
		filepath.Join(metaDir, "intent", "topology.yaml"): fmt.Sprintf(`apiVersion: %s
entities:
  - id: host:app-1
    kind: host
    name: "Primary App Host"
    layer: compute
    criticality: critical
    addresses: ["10.0.0.10"]
    description: "Replace with your real hosts, VMs, clusters, storage, routes, and code units."

  - id: workload:web
    kind: workload
    name: "Web Application"
    layer: platform
    criticality: high

  - id: route:web
    kind: route
    name: "web.example.internal"
    layer: edge
    addresses: ["https://web.example.internal"]

edges:
  - from: workload:web
    to: host:app-1
    kind: runs_on
    criticality: hard

  - from: route:web
    to: workload:web
    kind: routes_to
    criticality: hard
`, model.SchemaVersion),
		filepath.Join(metaDir, "intent", "guardrails.yaml"): fmt.Sprintf(`apiVersion: %s
runbooks:
  - id: rb:host-maintenance
    name: "Host Maintenance Checklist"
    description: "Verify backups and downstream service impact before rebooting a host."
    commands:
      - "ithildin impact host:app-1 --action reboot"
      - "ithildin drift"

guardrails:
  - id: gr:protect-critical-hosts
    name: "Require preflight check on critical hosts"
    severity: warn
    applies_to:
      kinds: [host]
      tags: []
    actions: [reboot, shutdown, delete]
    message: "Verify quorum, replication peers, and active drift before disrupting a host."
    runbook_id: rb:host-maintenance
    checks:
      - type: cluster_quorum_survives
      - type: no_active_drift
`, model.SchemaVersion),
	}

	if skipStarterTopology {
		delete(files, filepath.Join(metaDir, "intent", "topology.yaml"))
	}

	for path, content := range files {
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}

// AutoDetectCollectors scans targetDir for Terraform state files and repository manifests
// and returns a tailored list of enabled built-in collectors.
func AutoDetectCollectors(targetDir string) ([]model.CollectorConfig, []string) {
	abs, err := filepath.Abs(targetDir)
	if err != nil {
		abs = targetDir
	}
	skip := map[string]bool{
		".git": true, ".ithildin": true, ".terraform": true,
		"node_modules": true, "vendor": true, "bin": true, "dist": true, "build": true,
	}
	var tfStates []string
	hasRepoArtifacts := false

	_ = filepath.WalkDir(abs, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(abs, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		lower := strings.ToLower(d.Name())
		switch {
		case strings.HasSuffix(lower, ".tfstate"):
			tfStates = append(tfStates, rel)
		case lower == "go.mod" || lower == "package.json" || lower == "pyproject.toml" ||
			lower == "docker-compose.yml" || lower == "docker-compose.yaml" ||
			lower == "compose.yml" || lower == "compose.yaml" ||
			strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml"):
			hasRepoArtifacts = true
		}
		return nil
	})
	sort.Strings(tfStates)

	var collectors []model.CollectorConfig
	var notes []string
	if len(tfStates) > 0 {
		pathsAny := make([]any, 0, len(tfStates))
		for _, p := range tfStates {
			pathsAny = append(pathsAny, p)
		}
		collectors = append(collectors, model.CollectorConfig{
			Name:    "terraform",
			Type:    "terraform",
			Enabled: true,
			Target:  map[string]any{"paths": pathsAny},
		})
		notes = append(notes, fmt.Sprintf("terraform (%d state file(s): %s)", len(tfStates), strings.Join(tfStates, ", ")))
	}
	if hasRepoArtifacts || len(collectors) == 0 {
		collectors = append(collectors, model.CollectorConfig{
			Name:    "repo",
			Type:    "git-repo",
			Enabled: true,
			Target:  map[string]any{"path": "."},
		})
		notes = append(notes, "git-repo (code modules, Compose, K8s manifests)")
	}
	return collectors, notes
}

// InitProjectAuto scaffolds .ithildin/ with auto-detected collectors and no placeholder topology.yaml.
func InitProjectAuto(targetDir, projectName string) ([]string, error) {
	abs, err := filepath.Abs(targetDir)
	if err != nil {
		return nil, err
	}
	if projectName == "" {
		projectName = filepath.Base(abs)
	}
	if err := InitProjectWithOptions(abs, projectName, true); err != nil {
		return nil, err
	}
	collectors, notes := AutoDetectCollectors(abs)
	cfg := model.Config{
		APIVersion: model.SchemaVersion,
		Project: model.ProjectMeta{
			Name:        projectName,
			Description: "Cross-layer infrastructure and software topology",
		},
		Drift: model.DriftConfig{
			IgnoreUnmanagedKinds: []model.EntityKind{model.KindCodeUnit},
		},
		Collectors: collectors,
	}
	rawCfg, err := yaml.Marshal(&cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal auto config: %w", err)
	}
	cfgPath := filepath.Join(abs, DirName, "config.yaml")
	if err := os.WriteFile(cfgPath, rawCfg, 0o644); err != nil {
		return nil, fmt.Errorf("write %s: %w", cfgPath, err)
	}
	return notes, nil
}
