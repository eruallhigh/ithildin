package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/collector"
	"github.com/eruallhigh/ithildin/internal/exporter"
	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/hook"
	"github.com/eruallhigh/ithildin/internal/k8simpact"
	"github.com/eruallhigh/ithildin/internal/loader"
	"github.com/eruallhigh/ithildin/internal/mcp"
	"github.com/eruallhigh/ithildin/internal/model"
	"github.com/eruallhigh/ithildin/internal/planimpact"
)

// Version is set at build time via -ldflags.
var Version = "0.1.0-dev"

// Run executes the ithildin CLI and returns an exit code:
// 0 = success, 1 = error, 2 = drift detected, 3 = preflight blocked.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	dir := "."
	explicitDir := false
	var rest []string

	// Parse leading global --dir flag cleanly before subcommand.
	for i := 0; i < len(args); i++ {
		if (args[i] == "--dir" || args[i] == "-C") && i+1 < len(args) {
			dir = args[i+1]
			explicitDir = true
			i++
			continue
		}
		if strings.HasPrefix(args[i], "--dir=") {
			dir = strings.TrimPrefix(args[i], "--dir=")
			explicitDir = true
			continue
		}
		rest = append(rest, args[i])
	}

	if len(rest) == 0 {
		printUsage(stderr)
		return 1
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "ithildin %s\n", Version)
		return 0

	case "help", "--help", "-h":
		printUsage(stdout)
		return 0

	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		fs.SetOutput(stderr)
		name := fs.String("name", "", "project name")
		fromObserved := fs.Bool("from-observed", false, "also generate .ithildin/intent/discovered.yaml from existing observed.json")
		auto := fs.Bool("auto", false, "auto-detect collectors (Terraform state, Compose, K8s, code), run discover, and adopt into intent")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if *auto {
			notes, err := loader.InitProjectAuto(dir, *name)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Initialized .ithildin/ in %s (auto-detected: %s)\n", dir, strings.Join(notes, "; "))
			proj, err := loader.LoadProject(dir, false)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			state, errs := collector.RunAllWithOptions(context.Background(), proj.Config, proj.RootDir, "", collector.RunOptions{AllowLocalPlugins: false})
			for _, e := range errs {
				fmt.Fprintf(stderr, "warning: %v\n", e)
			}
			if err := loader.SaveObserved(proj.MetaDir, state); err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			res, err := loader.AdoptObserved(proj.MetaDir, proj.Intent, state, &proj.Config.Drift, "", false)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Discovered & adopted %d entities, %d edges -> %s\n", res.AddedEntities, res.AddedEdges, res.OutputPath)
			return 0
		}
		if err := loader.InitProjectWithOptions(dir, *name, *fromObserved); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Initialized .ithildin/ in %s\n", dir)
		if *fromObserved {
			proj, err := loader.LoadProject(dir, false)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			res, err := loader.AdoptObserved(proj.MetaDir, proj.Intent, proj.Observed, &proj.Config.Drift, "", false)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "Adopted %d entities, %d edges -> %s\n", res.AddedEntities, res.AddedEdges, res.OutputPath)
		}
		return 0

	case "adopt":
		fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
		fs.SetOutput(stderr)
		outFile := fs.String("o", "", "output intent YAML path (default .ithildin/intent/discovered.yaml; use '-' or '/dev/stdout' to preview)")
		force := fs.Bool("force", false, "overwrite output file if it already exists")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		proj, err := loader.LoadProject(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		res, err := loader.AdoptObserved(proj.MetaDir, proj.Intent, proj.Observed, &proj.Config.Drift, *outFile, *force)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *outFile == "-" || *outFile == "/dev/stdout" {
			_, _ = io.WriteString(stdout, res.Content)
			return 0
		}
		fmt.Fprintf(stdout, "Adopted %d entities, %d edges -> %s\n", res.AddedEntities, res.AddedEdges, res.OutputPath)
		return 0

	case "validate":
		proj, err := loader.LoadProject(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		errs := model.ValidateIntentWithObserved(proj.Intent, proj.Observed)
		if len(errs) > 0 {
			for _, e := range errs {
				fmt.Fprintf(stderr, "validation error: %s\n", e.Error())
			}
			return 1
		}
		fmt.Fprintf(stdout, "OK: %d entities, %d edges, %d guardrails, %d runbook(s) valid.\n",
			len(proj.Intent.Entities), len(proj.Intent.Edges), len(proj.Intent.Guardrails), len(proj.Intent.Runbooks))
		return 0

	case "discover":
		fs := flag.NewFlagSet("discover", flag.ContinueOnError)
		fs.SetOutput(stderr)
		colName := fs.String("collector", "", "run only a single named collector")
		noLocalPlugins := fs.Bool("no-local-plugins", os.Getenv("ITHILDIN_NO_LOCAL_PLUGINS") == "1", "refuse to execute plugins inside .ithildin/plugins/")
		deterministic := fs.Bool("deterministic", false, "use stable collected_at timestamps to avoid noisy git diffs")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		proj, err := loader.LoadProject(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		state, errs := collector.RunAllWithOptions(context.Background(), proj.Config, proj.RootDir, *colName, collector.RunOptions{
			AllowLocalPlugins: !*noLocalPlugins,
		})
		for _, e := range errs {
			fmt.Fprintf(stderr, "warning: %v\n", e)
		}
		if len(state.Fragments) == 0 && len(errs) > 0 {
			// Do not overwrite cached observed state when collector(s) failed or name was invalid.
			fmt.Fprintf(stderr, "error: discovery produced no new fragments; existing observed state preserved\n")
			return 1
		}
		if proj.Observed != nil && (*colName != "" || len(errs) > 0) {
			// Merge updated fragment(s) into existing observed state so unaffected/failed collectors are preserved.
			replaced := make(map[string]bool, len(state.Fragments))
			for _, f := range state.Fragments {
				replaced[f.Collector] = true
			}
			enabled := make(map[string]bool, len(proj.Config.Collectors))
			for _, cc := range proj.Config.Collectors {
				if cc.Enabled {
					enabled[cc.Name] = true
				}
			}
			for _, existing := range proj.Observed.Fragments {
				if replaced[existing.Collector] {
					continue
				}
				if *colName != "" {
					if existing.Collector != *colName {
						state.Fragments = append(state.Fragments, existing)
					}
				} else if enabled[existing.Collector] {
					state.Fragments = append(state.Fragments, existing)
				}
			}
		}
		if *deterministic {
			const fixedTS = "1970-01-01T00:00:00Z"
			state.CollectedAt = fixedTS
			for i := range state.Fragments {
				state.Fragments[i].CollectedAt = fixedTS
			}
		}
		if *deterministic {
			const fixedTS = "1970-01-01T00:00:00Z"
			state.CollectedAt = fixedTS
			for i := range state.Fragments {
				state.Fragments[i].CollectedAt = fixedTS
			}
		}
		if err := loader.SaveObserved(proj.MetaDir, state); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		totalEnt := 0
		for _, f := range state.Fragments {
			totalEnt += len(f.Entities)
		}
		fmt.Fprintf(stdout, "Collected %d fragment(s), %d entities -> .ithildin/state/observed.json\n", len(state.Fragments), totalEnt)
		if len(errs) > 0 {
			return 1
		}
		return 0

	case "summary":
		fs := flag.NewFlagSet("summary", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(cmdArgs); err != nil {
			return 1
		}
		proj, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		s := g.Summary()
		if *asJSON {
			return writeJSON(stdout, s)
		}
		fmt.Fprintf(stdout, "Project: %s\n", proj.Config.Project.Name)
		obsLabel := fmt.Sprintf("%v", s.HasObserved)
		if s.HasObserved && s.ObservedAge != "" {
			if s.ObservedStale {
				obsLabel = fmt.Sprintf("true (STALE: %s old, collected %s)", s.ObservedAge, s.ObservedAt)
			} else {
				obsLabel = fmt.Sprintf("true (age: %s)", s.ObservedAge)
			}
		}
		fmt.Fprintf(stdout, "Entities: %d | Edges: %d | Observed: %s\n", s.EntityCount, s.EdgeCount, obsLabel)
		fmt.Fprintf(stdout, "Drift findings: %d | SPOFs: %d | Guardrails: %d | Runbooks: %d\n",
			len(g.Drift), s.SPOFCount, s.GuardrailCount, s.RunbookCount)
		if len(s.Clusters) > 0 {
			fmt.Fprintf(stdout, "Clusters:\n")
			for _, c := range s.Clusters {
				fmt.Fprintf(stdout, "  - %s (%s): %d members (quorum %d/%d)\n", c.ID, c.Name, c.Members, c.Required, c.Total)
			}
		}
		if len(s.TopSPOFs) > 0 {
			fmt.Fprintf(stdout, "Top SPOFs: %s\n", strings.Join(s.TopSPOFs, ", "))
		}
		return 0

	case "query":
		fs := flag.NewFlagSet("query", flag.ContinueOnError)
		fs.SetOutput(stderr)
		kind := fs.String("kind", "", "filter by entity kind")
		layer := fs.String("layer", "", "filter by layer")
		tag := fs.String("tag", "", "filter by tag")
		status := fs.String("status", "", "filter by status")
		search := fs.String("search", "", "substring match")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if *search == "" && fs.NArg() > 0 {
			*search = strings.Join(fs.Args(), " ")
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		res := g.Search(graph.SearchOpts{Kind: *kind, Layer: *layer, Tag: *tag, Status: *status, Query: *search})
		if *asJSON {
			return writeJSON(stdout, res)
		}
		for _, e := range res {
			addr := ""
			if len(e.Addresses) > 0 {
				addr = " [" + strings.Join(e.Addresses, ", ") + "]"
			}
			fmt.Fprintf(stdout, "%-28s %-10s %-10s %s%s\n", e.ID, e.Kind, e.Status, e.Name, addr)
		}
		return 0

	case "show":
		fs := flag.NewFlagSet("show", flag.ContinueOnError)
		fs.SetOutput(stderr)
		depth := fs.Int("depth", 1, "neighborhood hop depth")
		direction := fs.String("direction", "both", "traversal direction (both|out|in)")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if fs.NArg() < 1 {
			fmt.Fprintf(stderr, "usage: ithildin show <entity-id> [--depth N] [--direction both|out|in] [--json]\n")
			return 1
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		view, err := g.GetNeighborhoodDirected(fs.Arg(0), *depth, *direction)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, view)
		}
		fmt.Fprintf(stdout, "%s (%s) — %s\n", view.Entity.ID, view.Entity.Kind, view.Entity.Name)
		fmt.Fprintf(stdout, "Status: %s | Criticality: %s | Layer: %s\n", view.Entity.Status, view.Entity.Criticality, view.Entity.Layer)
		if view.Entity.Description != "" {
			fmt.Fprintf(stdout, "Description: %s\n", view.Entity.Description)
		}
		if len(view.Entity.Addresses) > 0 {
			fmt.Fprintf(stdout, "Addresses: %s\n", strings.Join(view.Entity.Addresses, ", "))
		}
		if len(view.Entity.Tags) > 0 {
			fmt.Fprintf(stdout, "Tags: %s\n", strings.Join(view.Entity.Tags, ", "))
		}
		if len(view.Entity.Aliases) > 0 {
			fmt.Fprintf(stdout, "Aliases: %s\n", strings.Join(view.Entity.Aliases, ", "))
		}
		if view.Entity.Quorum != nil {
			fmt.Fprintf(stdout, "Quorum: %d/%d", view.Entity.Quorum.Required, view.Entity.Quorum.Total)
			if view.Entity.Quorum.Role != "" {
				fmt.Fprintf(stdout, " (%s)", view.Entity.Quorum.Role)
			}
			fmt.Fprintln(stdout)
		}
		if len(view.Entity.Attributes) > 0 {
			keys := make([]string, 0, len(view.Entity.Attributes))
			for k := range view.Entity.Attributes {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Fprintf(stdout, "Attributes:\n")
			for _, k := range keys {
				fmt.Fprintf(stdout, "  %s: %v\n", k, view.Entity.Attributes[k])
			}
		}
		if len(view.Edges) > 0 {
			fmt.Fprintf(stdout, "Edges (%d):\n", len(view.Edges))
			for _, e := range view.Edges {
				fmt.Fprintf(stdout, "  %s -[%s]-> %s\n", e.From, e.Kind, e.To)
			}
		}
		if len(view.Guardrails) > 0 {
			fmt.Fprintf(stdout, "Guardrails (%d):\n", len(view.Guardrails))
			for _, gr := range view.Guardrails {
				fmt.Fprintf(stdout, "  [%s] %s (%s): %s\n", strings.ToUpper(gr.Severity), gr.ID, strings.Join(gr.Actions, ","), gr.Message)
			}
		}
		if len(view.Runbooks) > 0 {
			fmt.Fprintf(stdout, "Runbooks (%d):\n", len(view.Runbooks))
			for _, rb := range view.Runbooks {
				fmt.Fprintf(stdout, "  %s (%s)", rb.ID, rb.Name)
				if len(rb.Commands) > 0 {
					fmt.Fprintf(stdout, ": %s", strings.Join(rb.Commands, " && "))
				}
				fmt.Fprintln(stdout)
			}
		}
		return 0

	case "trace":
		fs := flag.NewFlagSet("trace", flag.ContinueOnError)
		fs.SetOutput(stderr)
		maxDepth := fs.Int("max-depth", 8, "maximum hop depth")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if fs.NArg() < 2 {
			fmt.Fprintf(stderr, "usage: ithildin trace <from-id> <to-id> [--json]\n")
			return 1
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		paths, err := g.TracePaths(fs.Arg(0), fs.Arg(1), *maxDepth)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, map[string]any{"from": fs.Arg(0), "to": fs.Arg(1), "paths": paths})
		}
		if len(paths) == 0 {
			fmt.Fprintf(stdout, "No path found between %s and %s.\n", fs.Arg(0), fs.Arg(1))
			return 0
		}
		for i, p := range paths {
			fmt.Fprintf(stdout, "Path %d (%d hops):\n", i+1, len(p))
			for _, s := range p {
				fmt.Fprintf(stdout, "  %s -[%s/%s]-> %s\n", s.From, s.Kind, s.Direction, s.To)
			}
		}
		return 0

	case "impact":
		fs := flag.NewFlagSet("impact", flag.ContinueOnError)
		fs.SetOutput(stderr)
		action := fs.String("action", "failure", "action to simulate (failure|reboot|drain|shutdown|delete|modify)")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if fs.NArg() < 1 {
			fmt.Fprintf(stderr, "usage: ithildin impact <entity-id> [--action reboot] [--json]\n")
			return 1
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rep, err := g.AnalyzeImpact(fs.Arg(0), *action)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			return writeJSON(stdout, rep)
		}
		fmt.Fprintf(stdout, "Impact of %q on %s (%s): %s\n", rep.Action, rep.TargetID, rep.TargetName, rep.OverallSeverity)
		for _, q := range rep.QuorumEffects {
			fmt.Fprintf(stdout, "  Quorum [%s] %s: %d/%d surviving (need %d)\n", q.Status, q.ClusterID, q.Surviving, q.Total, q.Required)
		}
		if len(rep.Direct) > 0 {
			fmt.Fprintf(stdout, "Direct (%d):\n", len(rep.Direct))
			for _, it := range rep.Direct {
				fmt.Fprintf(stdout, "  [%s] %s — %s\n", it.Severity, it.EntityID, it.Reason)
			}
		}
		if len(rep.Transitive) > 0 {
			fmt.Fprintf(stdout, "Transitive (%d):\n", len(rep.Transitive))
			for _, it := range rep.Transitive {
				fmt.Fprintf(stdout, "  [%s] %s (hop %d) — %s\n", it.Severity, it.EntityID, it.Depth, it.Reason)
			}
		}
		if len(rep.Guardrails) > 0 {
			fmt.Fprintf(stdout, "Guardrails (%d):\n", len(rep.Guardrails))
			for _, gr := range rep.Guardrails {
				fmt.Fprintf(stdout, "  [%s] %s: %s\n", gr.Outcome, gr.GuardrailID, gr.Message)
			}
		}
		return 0

	case "spofs":
		fs := flag.NewFlagSet("spofs", flag.ContinueOnError)
		fs.SetOutput(stderr)
		all := fs.Bool("all", false, "include HA-absorbed peers, surviving cluster members, and 1:1 leaf routes")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(cmdArgs); err != nil {
			return 1
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rep := g.FindSPOFsWithOptions(graph.SPOFOptions{IncludeAll: *all})
		if *asJSON {
			return writeJSON(stdout, rep)
		}
		if rep.Count == 0 {
			fmt.Fprintf(stdout, "No single points of failure detected.\n")
			return 0
		}
		fmt.Fprintf(stdout, "Detected %d SPOF(s):\n", rep.Count)
		for _, e := range rep.Entries {
			fmt.Fprintf(stdout, "  %-24s crit=%d total=%d degraded=%d -> %s\n",
				e.EntityID, e.CriticalOutages, e.TotalOutages, e.DegradedCount, strings.Join(e.AffectedOutages, ", "))
		}
		return 0

	case "drift":
		fs := flag.NewFlagSet("drift", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(cmdArgs); err != nil {
			return 1
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			code := writeJSON(stdout, map[string]any{"count": len(g.Drift), "findings": g.Drift})
			if code != 0 {
				return code
			}
		} else if len(g.Drift) == 0 {
			fmt.Fprintf(stdout, "No drift detected.\n")
		} else {
			fmt.Fprintf(stdout, "Detected %d drift finding(s):\n", len(g.Drift))
			for _, d := range g.Drift {
				fmt.Fprintf(stdout, "  [%-12s] %-8s %-24s %s\n", d.Kind, d.Severity, d.EntityID, d.Message)
			}
		}
		if len(g.Drift) > 0 {
			return 2
		}
		return 0

	case "preflight":
		fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if fs.NArg() < 2 {
			fmt.Fprintf(stderr, "usage: ithildin preflight <action> <entity-id> [--json]\n")
			return 1
		}
		_, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rep, err := g.EvaluatePreflight(fs.Arg(1), fs.Arg(0))
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *asJSON {
			if code := writeJSON(stdout, rep); code != 0 {
				return code
			}
		} else {
			fmt.Fprintf(stdout, "Preflight %s on %s: %s (impact: %s)\n", rep.Action, rep.TargetID, rep.Decision, rep.Impact)
			for _, gr := range rep.Guardrails {
				fmt.Fprintf(stdout, "  [%s] %s: %s\n", gr.Outcome, gr.GuardrailID, gr.Message)
				for _, chk := range gr.Checks {
					fmt.Fprintf(stdout, "    - [%s] %s: %s\n", chk.Status, chk.Type, chk.Message)
				}
			}
			for _, rb := range rep.Runbooks {
				fmt.Fprintf(stdout, "  Runbook %s (%s): %s\n", rb.ID, rb.Name, strings.Join(rb.Commands, " && "))
			}
		}
		if rep.Decision == "BLOCK" {
			return 3
		}
		return 0

	case "export":
		fs := flag.NewFlagSet("export", flag.ContinueOnError)
		fs.SetOutput(stderr)
		outFile := fs.String("o", "", "write output to file instead of stdout")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if fs.NArg() < 1 {
			fmt.Fprintf(stderr, "usage: ithildin export <likec4|mermaid|markdown|html|agent-guide|json> [-o file]\n")
			return 1
		}
		format := strings.ToLower(fs.Arg(0))
		proj, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		output, err := exporter.RenderFormat(g, proj.Config.Project.Name, format)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if *outFile != "" {
			if err := exporter.WriteFilePreserveMode(*outFile, output); err != nil {
				fmt.Fprintf(stderr, "error: write %s: %v\n", *outFile, err)
				return 1
			}
			fmt.Fprintf(stdout, "Wrote %s (%d bytes)\n", *outFile, len(output))
			return 0
		}
		_, _ = io.WriteString(stdout, output)
		return 0

	case "publish":
		fs := flag.NewFlagSet("publish", flag.ContinueOnError)
		fs.SetOutput(stderr)
		noHooks := fs.Bool("no-hooks", os.Getenv("ITHILDIN_NO_HOOKS") == "1", "skip publisher post_hook commands")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		proj, g, err := loadAndReconcile(dir, !explicitDir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		results, err := exporter.Publish(context.Background(), proj.Config, g, proj.RootDir, !*noHooks)
		for _, r := range results {
			fmt.Fprintf(stdout, "Published %-20s -> %s (%d bytes)\n", r.Name, r.Output, r.Bytes)
		}
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0

	case "plan-impact":
		fs := flag.NewFlagSet("plan-impact", flag.ContinueOnError)
		fs.SetOutput(stderr)
		format := fs.String("format", "text", "output format: text, markdown, json, sarif")
		asJSON := fs.Bool("json", false, "output JSON (shorthand for --format json)")
		failOn := fs.String("fail-on", "block", "exit 3 when decision reaches: none, warn, block")
		strict := fs.Bool("strict", false, "fail on WARN as well as BLOCK (shorthand for --fail-on warn)")
		annotations := fs.Bool("annotations", false, "emit GitHub Actions workflow annotations on stderr")
		outPath := fs.String("o", "", "optional output file path (default stdout)")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		if fs.NArg() < 1 {
			fmt.Fprintf(stderr, "usage: ithildin plan-impact <tfplan1.json|-> [tfplan2.json ...] [--format text|markdown|json|sarif] [--annotations] [--fail-on none|warn|block] [-o file]\n")
			return 1
		}
		var rawPlans [][]byte
		firstPlan := ""
		for _, planPath := range fs.Args() {
			if firstPlan == "" && planPath != "-" {
				firstPlan = planPath
			}
			var rawPlan []byte
			var readErr error
			if planPath == "-" {
				rawPlan, readErr = io.ReadAll(stdin)
			} else {
				rawPlan, readErr = os.ReadFile(planPath)
			}
			if readErr != nil {
				fmt.Fprintf(stderr, "error: read plan %s: %v\n", planPath, readErr)
				return 1
			}
			rawPlans = append(rawPlans, rawPlan)
		}

		var baseGraph *graph.MergedGraph
		_, g, loadErr := loadAndReconcile(dir, !explicitDir)
		if loadErr == nil {
			baseGraph = g
		} else if !strings.Contains(loadErr.Error(), "no "+loader.DirName+" directory found") {
			fmt.Fprintf(stderr, "error: %v\n", loadErr)
			return 1
		}

		rep, err := planimpact.AnalyzeTerraformPlansWithSource(baseGraph, rawPlans, dir, firstPlan)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return emitImpactReport(rep, *format, *asJSON, *failOn, *strict, *annotations, *outPath, stdout, stderr)

	case "k8s-impact":
		fs := flag.NewFlagSet("k8s-impact", flag.ContinueOnError)
		fs.SetOutput(stderr)
		gitBase := fs.String("git-base", "", "compare manifests at git ref against working tree or '-' stdin")
		format := fs.String("format", "text", "output format: text, markdown, json, sarif")
		asJSON := fs.Bool("json", false, "output JSON (shorthand for --format json)")
		failOn := fs.String("fail-on", "block", "exit 3 when decision reaches: none, warn, block")
		strict := fs.Bool("strict", false, "fail on WARN as well as BLOCK (shorthand for --fail-on warn)")
		annotations := fs.Bool("annotations", false, "emit GitHub Actions workflow annotations on stderr")
		outPath := fs.String("o", "", "optional output file path (default stdout)")
		if err := fs.Parse(hoistFlags(fs, cmdArgs)); err != nil {
			return 1
		}
		parseArg := func(p string) (*k8simpact.ManifestSet, error) {
			if p == "-" {
				raw, err := io.ReadAll(stdin)
				if err != nil {
					return nil, err
				}
				return k8simpact.ParseManifestBytes("stdin.yaml", raw)
			}
			return k8simpact.ParseManifestPath(p)
		}
		var baseSet, headSet *k8simpact.ManifestSet
		var err error
		if *gitBase != "" {
			headPath := "."
			if fs.NArg() >= 1 {
				headPath = fs.Arg(0)
			}
			subPath := headPath
			if headPath == "-" {
				subPath = "."
			}
			baseSet, err = k8simpact.ParseManifestGitRef(dir, *gitBase, subPath)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			if headPath == "-" {
				headSet, err = parseArg("-")
			} else {
				fullHead := headPath
				if !strings.HasPrefix(headPath, "/") && dir != "." {
					fullHead = dir + "/" + headPath
				}
				headSet, err = k8simpact.ParseManifestPath(fullHead)
			}
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
		} else {
			if fs.NArg() < 2 {
				fmt.Fprintf(stderr, "usage: ithildin k8s-impact (<base-path|-> <head-path|-> | --git-base <ref> [path|-]) [--format text|markdown|json|sarif] [--annotations] [--fail-on none|warn|block] [-o file]\n")
				return 1
			}
			baseSet, err = parseArg(fs.Arg(0))
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			headSet, err = parseArg(fs.Arg(1))
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
		}

		var baseGraph *graph.MergedGraph
		_, g, loadErr := loadAndReconcile(dir, !explicitDir)
		if loadErr == nil {
			baseGraph = g
		} else if !strings.Contains(loadErr.Error(), "no "+loader.DirName+" directory found") {
			fmt.Fprintf(stderr, "error: %v\n", loadErr)
			return 1
		}

		rep, err := k8simpact.AnalyzeManifestDiffInDir(baseGraph, baseSet, headSet, dir)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return emitImpactReport(rep, *format, *asJSON, *failOn, *strict, *annotations, *outPath, stdout, stderr)

	case "hook":
		if len(cmdArgs) == 0 || cmdArgs[0] != "pre-tool-use" {
			fmt.Fprintf(stderr, "usage: ithildin hook pre-tool-use [--strict] [--command CMD]\n")
			return 1
		}
		fs := flag.NewFlagSet("hook pre-tool-use", flag.ContinueOnError)
		fs.SetOutput(stderr)
		strict := fs.Bool("strict", false, "block WARN decisions as well as BLOCK decisions")
		cmdFlag := fs.String("command", "", "shell command to check (otherwise read JSON payload from stdin)")
		if err := fs.Parse(cmdArgs[1:]); err != nil {
			return 1
		}
		cmd := strings.TrimSpace(*cmdFlag)
		hookDir := dir
		hookWalkUp := !explicitDir
		if cmd == "" {
			raw, err := io.ReadAll(stdin)
			if err != nil {
				fmt.Fprintf(stderr, "error: read hook stdin: %v\n", err)
				return 1
			}
			toolName, parsedCmd, payloadCwd, err := hook.ParseInputFull(raw)
			if err != nil {
				fmt.Fprintf(stderr, "error: %v\n", err)
				return 1
			}
			if !hook.IsShellTool(toolName) || parsedCmd == "" {
				return 0
			}
			cmd = parsedCmd
			if !explicitDir && payloadCwd != "" {
				hookDir = payloadCwd
				hookWalkUp = true
			}
		}
		_, g, err := loadAndReconcile(hookDir, hookWalkUp)
		if err != nil {
			// Safe to install globally: silently allow when the workspace does not use ithildin.
			if strings.Contains(err.Error(), "no "+loader.DirName+" directory found") {
				return 0
			}
			fmt.Fprintf(stderr, "warning: ithildin hook skipped: %v\n", err)
			return 0
		}
		res := hook.EvaluateCommand(g, cmd, *strict)
		if res.Blocked {
			payload, _ := json.Marshal(map[string]string{
				"decision": "block",
				"reason":   res.Reason,
			})
			fmt.Fprintln(stdout, string(payload))
			fmt.Fprintf(stderr, "[ithildin preflight BLOCK] %s\n", res.Reason)
			for _, rb := range res.Runbooks {
				fmt.Fprintf(stderr, "  Runbook %s\n", rb)
			}
			return 2
		}
		if res.Decision == "WARN" {
			fmt.Fprintf(stderr, "[ithildin preflight WARN] %s\n", res.Reason)
			for _, rb := range res.Runbooks {
				fmt.Fprintf(stderr, "  Runbook %s\n", rb)
			}
		}
		return 0

	case "mcp":
		// Verify project exists at startup, then hot-reload on every MCP request.
		if _, _, err := loadAndReconcile(dir, !explicitDir); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		srv := mcp.NewServerWithLoader(Version, func() (*graph.MergedGraph, error) {
			_, g, err := loadAndReconcile(dir, !explicitDir)
			return g, err
		}).WithRootDir(dir)
		if err := srv.Serve(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "mcp error: %v\n", err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", cmd)
		printUsage(stderr)
		return 1
	}
}

func hoistFlags(fs *flag.FlagSet, args []string) []string {
	type boolFlag interface {
		IsBoolFlag() bool
	}
	boolFlags := make(map[string]bool)
	if fs != nil {
		fs.VisitAll(func(f *flag.Flag) {
			if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
				boolFlags[f.Name] = true
			}
		})
	}
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			isBool := name == "h" || name == "help" || boolFlags[name]
			if !strings.Contains(a, "=") && !isBool && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				flags = append(flags, args[i+1])
				i++
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func loadAndReconcile(dir string, walkUp bool) (*loader.ProjectData, *graph.MergedGraph, error) {
	proj, err := loader.LoadProject(dir, walkUp)
	if err != nil {
		return nil, nil, err
	}
	if errs := model.ValidateIntentWithObserved(proj.Intent, proj.Observed); len(errs) > 0 {
		return nil, nil, fmt.Errorf("intent validation failed: %s", errs[0].Error())
	}
	return proj, graph.ReconcileWithOptions(proj.Intent, proj.Observed, &proj.Config.Drift, &proj.Config.Policy), nil
}

func writeJSON(w io.Writer, v any) int {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fmt.Fprintf(w, "error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(w, string(raw))
	return 0
}

func emitImpactReport(rep *planimpact.Report, format string, asJSON bool, failOn string, strict bool, annotations bool, outPath string, stdout, stderr io.Writer) int {
	effectiveFormat := strings.ToLower(strings.TrimSpace(format))
	if asJSON {
		effectiveFormat = "json"
	}
	var rendered string
	switch effectiveFormat {
	case "text", "":
		rendered = planimpact.FormatText(rep)
	case "markdown", "md":
		rendered = planimpact.FormatMarkdown(rep)
	case "json":
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rendered = string(raw) + "\n"
	case "sarif":
		raw, err := planimpact.FormatSARIF(rep)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		rendered = string(raw)
	default:
		fmt.Fprintf(stderr, "error: unsupported format %q (expected text, markdown, json, or sarif)\n", effectiveFormat)
		return 1
	}

	if outPath != "" && outPath != "-" {
		if err := os.WriteFile(outPath, []byte(rendered), 0o644); err != nil {
			fmt.Fprintf(stderr, "error: write %s: %v\n", outPath, err)
			return 1
		}
	} else {
		_, _ = io.WriteString(stdout, rendered)
	}

	if annotations {
		if ann := planimpact.FormatGitHubAnnotations(rep); ann != "" {
			_, _ = io.WriteString(stderr, ann)
		}
	}

	effectiveFailOn := failOn
	if strict {
		effectiveFailOn = "warn"
	}
	if planimpact.ShouldFail(rep, effectiveFailOn) {
		return 3
	}
	return 0
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `ithildin — operational blast-radius, drift & guardrails for Terraform, OpenTofu & Kubernetes PRs

Usage:
  ithildin [--dir <path>] <command> [args]

Commands:
  plan-impact <tfplan.json|-> [tfplan2.json ...] [--format text|markdown|json|sarif] [--annotations] [--fail-on none|warn|block] [-o file]
                                       Analyze blast radius of Terraform/OpenTofu JSON plan(s) (exit 3 on fail)
  k8s-impact (<base> <head> | --git-base <ref> [path]) [--format text|markdown|json|sarif] [--annotations] [--fail-on none|warn|block] [-o file]
                                       Analyze blast radius of Kubernetes/Helm/Kustomize manifest diffs (exit 3 on fail)
  init [--name <name>] [--auto] [--from-observed]  Scaffold .ithildin/ (--auto detects, discovers & adopts)
  adopt [-o file] [--force]            Generate starter intent YAML from observed.json
  validate                             Validate intent YAML & secret hygiene
  discover [--collector <name>] [--no-local-plugins] [--deterministic]  Run collectors -> .ithildin/state/observed.json
  summary [--json]                     Compact overview of topology, drift & SPOFs
  query [search] [--kind/--layer/--tag] Search entities
  show <entity-id> [--depth N] [--direction both|out|in]  Inspect entity, neighbors, attrs & runbooks
  trace <from-id> <to-id>              Trace shortest cross-layer paths
  impact <entity-id> [--action A]      Quorum/HA-aware blast-radius analysis
  spofs [--all] [--json]               Rank single points of failure (--all includes HA/leaf routes)
  drift [--json]                       Show declared vs observed drift (exit 2 on drift)
  preflight <action> <entity-id>       Evaluate guardrails before a change (exit 3 on block)
  hook pre-tool-use [--strict] [--command CMD]  Enforce guardrails on agent shell calls (exit 2 on block)
  export <likec4|mermaid|markdown|html|agent-guide|json> [-o file]
  publish [--no-hooks]                 Run configured publishers in .ithildin/config.yaml
  mcp                                  Run JSON-RPC 2.0 MCP server on stdio
  version                              Print version
`)
}
