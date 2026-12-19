package exporter

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

// PublishResult summarizes the execution of one configured publisher.
type PublishResult struct {
	Name   string
	Output string
	Bytes  int
	HookOK bool
}

// RenderFormat renders a MergedGraph in any supported format string.
func RenderFormat(g *graph.MergedGraph, projectName, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "likec4", "c4":
		return ExportLikeC4(g, projectName), nil
	case "mermaid":
		return ExportMermaid(g, projectName), nil
	case "markdown", "md":
		return ExportMarkdown(g, projectName), nil
	case "html":
		return ExportHTML(g, projectName), nil
	case "agent-guide", "agent":
		return ExportAgentGuide(g, projectName), nil
	case "json":
		raw, err := json.MarshalIndent(map[string]any{
			"project":    projectName,
			"entities":   g.SortedEntities(),
			"edges":      g.Edges,
			"drift":      g.Drift,
			"spofs":      g.FindSPOFs(),
			"guardrails": g.Guardrails,
			"runbooks":   g.Runbooks,
		}, "", "  ")
		if err != nil {
			return "", err
		}
		return string(raw) + "\n", nil
	default:
		return "", fmt.Errorf("unknown export format %q (expected likec4, mermaid, markdown, html, agent-guide, or json)", format)
	}
}

// WriteFilePreserveMode writes content to path while preserving existing file permissions (important for NFS/shared folders).
func WriteFilePreserveMode(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
		// Write in place to preserve ownership/ACLs on existing files.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(content)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	return os.WriteFile(path, []byte(content), mode)
}

// Publish executes all enabled publishers configured in cfg.Publishers.
func Publish(ctx context.Context, cfg *model.Config, g *graph.MergedGraph, rootDir string, runHooks bool) ([]PublishResult, error) {
	if len(cfg.Publishers) == 0 {
		return nil, fmt.Errorf("no publishers configured in .ithildin/config.yaml")
	}

	var results []PublishResult
	for _, pub := range cfg.Publishers {
		if !pub.IsEnabled() {
			continue
		}
		if pub.Output == "" {
			return results, fmt.Errorf("publisher %q is missing output path", pub.Name)
		}
		content, err := RenderFormat(g, cfg.Project.Name, pub.Format)
		if err != nil {
			return results, fmt.Errorf("publisher %q: %w", pub.Name, err)
		}
		outPath := pub.Output
		if !filepath.IsAbs(outPath) {
			outPath = filepath.Join(rootDir, outPath)
		}
		if err := WriteFilePreserveMode(outPath, content); err != nil {
			return results, fmt.Errorf("publisher %q write %s: %w", pub.Name, outPath, err)
		}

		res := PublishResult{Name: pub.Name, Output: pub.Output, Bytes: len(content), HookOK: true}
		if runHooks && len(pub.PostHook) > 0 {
			cmd := exec.CommandContext(ctx, pub.PostHook[0], pub.PostHook[1:]...)
			cmd.Dir = rootDir
			if out, err := cmd.CombinedOutput(); err != nil {
				res.HookOK = false
				return results, fmt.Errorf("publisher %q post_hook failed: %w (%s)", pub.Name, err, strings.TrimSpace(string(out)))
			}
		}
		results = append(results, res)
	}
	return results, nil
}
