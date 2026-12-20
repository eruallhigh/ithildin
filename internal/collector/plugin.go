package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// Collector pulls live or repository state and emits a normalized GraphFragment.
type Collector interface {
	Name() string
	Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error)
}

// PluginRequest is sent on stdin to external ithildin-collector-<type> executables.
type PluginRequest struct {
	APIVersion string         `json:"apiVersion"`
	Name       string         `json:"name"`
	Type       string         `json:"type"`
	RootDir    string         `json:"root_dir"`
	Target     map[string]any `json:"target,omitempty"`
}

// ExternalPluginCollector invokes an executable plugin speaking JSON-over-stdio.
type ExternalPluginCollector struct {
	name       string
	pluginType string
	rootDir    string
	binaryPath string
	timeout    time.Duration
}

// RunOptions controls collector execution safety settings.
type RunOptions struct {
	AllowLocalPlugins bool
}

// ResolvePlugin locates ithildin-collector-<type> in .ithildin/plugins/ first, then $PATH.
func ResolvePlugin(rootDir, pluginType string) (string, error) {
	return ResolvePluginWithOptions(rootDir, pluginType, true)
}

// ResolvePluginWithOptions locates ithildin-collector-<type>, skipping repo-local .ithildin/plugins/
// when allowLocal is false (for safely running against untrusted repositories).
func ResolvePluginWithOptions(rootDir, pluginType string, allowLocal bool) (string, error) {
	binName := "ithildin-collector-" + pluginType
	if allowLocal {
		localPath := filepath.Join(rootDir, ".ithildin", "plugins", binName)
		if info, err := os.Stat(localPath); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return localPath, nil
		}
	}
	pathBin, err := exec.LookPath(binName)
	if err != nil {
		if allowLocal {
			return "", fmt.Errorf("collector plugin %q not found in .ithildin/plugins/ or $PATH", binName)
		}
		return "", fmt.Errorf("collector plugin %q not found in $PATH (local plugins disabled)", binName)
	}
	return pathBin, nil
}

// NewExternalPluginCollector creates a collector backed by an external executable.
func NewExternalPluginCollector(name, pluginType, rootDir, binaryPath string) *ExternalPluginCollector {
	return &ExternalPluginCollector{
		name:       name,
		pluginType: pluginType,
		rootDir:    rootDir,
		binaryPath: binaryPath,
		timeout:    60 * time.Second,
	}
}

func (p *ExternalPluginCollector) Name() string { return p.name }

func (p *ExternalPluginCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	cctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	req := PluginRequest{
		APIVersion: model.SchemaVersion,
		Name:       p.name,
		Type:       p.pluginType,
		RootDir:    p.rootDir,
		Target:     target,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal plugin request: %w", err)
	}

	cmd := exec.CommandContext(cctx, p.binaryPath)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("collector plugin %q failed: %w (stderr: %s)", p.name, err, stderr.String())
	}

	var frag model.GraphFragment
	if err := json.Unmarshal(stdout.Bytes(), &frag); err != nil {
		return nil, fmt.Errorf("collector plugin %q returned invalid JSON: %w", p.name, err)
	}
	if frag.Collector == "" {
		frag.Collector = p.name
	}
	if frag.CollectedAt == "" {
		frag.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if errs := model.ValidateFragment(&frag); len(errs) > 0 {
		return nil, fmt.Errorf("collector plugin %q returned invalid fragment: %s", p.name, errs[0].Error())
	}
	return &frag, nil
}

// RunAll executes all enabled collectors concurrently (or only filterName if non-empty)
// and returns a deterministic ObservedState.
func RunAll(ctx context.Context, cfg *model.Config, rootDir, filterName string) (*model.ObservedState, []error) {
	return RunAllWithOptions(ctx, cfg, rootDir, filterName, RunOptions{AllowLocalPlugins: true})
}

// RunAllWithOptions executes enabled collectors (or filterName) with explicit safety options.
func RunAllWithOptions(ctx context.Context, cfg *model.Config, rootDir, filterName string, opts RunOptions) (*model.ObservedState, []error) {
	type job struct {
		cfg model.CollectorConfig
		col Collector
	}
	var jobs []job
	var initErrs []error
	matched := false

	for _, cc := range cfg.Collectors {
		if filterName != "" && cc.Name != filterName {
			continue
		}
		if filterName == "" && !cc.Enabled {
			continue
		}
		matched = true
		switch cc.Type {
		case "git-repo":
			jobs = append(jobs, job{cfg: cc, col: NewGitRepoCollector(cc.Name, rootDir)})
		case "kubernetes":
			jobs = append(jobs, job{cfg: cc, col: NewKubernetesCollector(cc.Name, nil)})
		case "proxmox":
			jobs = append(jobs, job{cfg: cc, col: NewProxmoxCollector(cc.Name, nil)})
		case "libvirt":
			jobs = append(jobs, job{cfg: cc, col: NewLibvirtCollector(cc.Name, nil)})
		case "linux-host":
			jobs = append(jobs, job{cfg: cc, col: NewLinuxHostCollector(cc.Name, nil)})
		case "docker":
			jobs = append(jobs, job{cfg: cc, col: NewDockerCollector(cc.Name, nil)})
		case "terraform", "opentofu":
			jobs = append(jobs, job{cfg: cc, col: NewTerraformCollector(cc.Name, rootDir, nil)})
		default:
			binPath, err := ResolvePluginWithOptions(rootDir, cc.Type, opts.AllowLocalPlugins)
			if err != nil {
				initErrs = append(initErrs, fmt.Errorf("collector %q: %w", cc.Name, err))
				continue
			}
			jobs = append(jobs, job{cfg: cc, col: NewExternalPluginCollector(cc.Name, cc.Type, rootDir, binPath)})
		}
	}

	if filterName != "" && !matched {
		initErrs = append(initErrs, fmt.Errorf("collector %q not found in config", filterName))
	}

	var (
		mu        sync.Mutex
		wg        sync.WaitGroup
		fragments []model.GraphFragment
		errs      = append([]error(nil), initErrs...)
	)

	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			frag, err := j.col.Collect(ctx, j.cfg.Target)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("collector %q: %w", j.cfg.Name, err))
				return
			}
			// Ensure collector name matches config so merges replace deterministically.
			frag.Collector = j.cfg.Name
			fragments = append(fragments, *frag)
		}(j)
	}
	wg.Wait()

	sort.Slice(fragments, func(i, j int) bool {
		return fragments[i].Collector < fragments[j].Collector
	})

	state := &model.ObservedState{
		APIVersion:  model.SchemaVersion,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Fragments:   fragments,
	}
	return state, errs
}
