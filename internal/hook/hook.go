package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

// Input normalizes PreToolUse hook payloads from Claude Code, Antigravity, and generic wrappers.
type Input struct {
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
	Command   string          `json:"command"`
	Cmd       string          `json:"cmd"`
}

// ParseInput decodes a JSON PreToolUse payload and extracts (toolName, command).
func ParseInput(raw []byte) (string, string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return "", "", nil
	}
	var in Input
	if err := json.Unmarshal([]byte(trimmed), &in); err != nil {
		return "", "", fmt.Errorf("parse hook stdin JSON: %w", err)
	}
	cmd := strings.TrimSpace(in.Command)
	if cmd == "" {
		cmd = strings.TrimSpace(in.Cmd)
	}
	if cmd == "" && len(in.ToolInput) > 0 {
		var ti map[string]any
		if err := json.Unmarshal(in.ToolInput, &ti); err == nil {
			for _, k := range []string{"command", "CommandLine", "cmd"} {
				if v, ok := ti[k].(string); ok && strings.TrimSpace(v) != "" {
					cmd = strings.TrimSpace(v)
					break
				}
			}
		}
	}
	return in.ToolName, cmd, nil
}

// IsShellTool reports whether a tool name represents a shell command execution tool.
// Empty tool names are treated as shell invocations so flat {"command":"..."} payloads work.
func IsShellTool(toolName string) bool {
	t := strings.ToLower(strings.TrimSpace(toolName))
	if t == "" {
		return true
	}
	for _, tok := range []string{"bash", "run_command", "shell", "terminal", "exec", "cmd", "command"} {
		if t == tok || strings.Contains(t, tok) {
			return true
		}
	}
	return false
}

// DetectedAction represents a potentially disruptive infrastructure action found in a shell command.
type DetectedAction struct {
	Action    string
	Target    string
	HostHint  string
	SourceCmd string
}

// Match records a resolved entity paired with its preflight report.
type Match struct {
	Action    string                 `json:"action"`
	EntityID  string                 `json:"entity_id"`
	Target    string                 `json:"target"`
	SourceCmd string                 `json:"source_cmd"`
	Report    *model.PreflightReport `json:"report"`
}

// Result aggregates all preflight evaluations triggered by a shell command.
type Result struct {
	Decision string   `json:"decision"` // PASS | WARN | BLOCK
	Blocked  bool     `json:"blocked"`
	Reason   string   `json:"reason,omitempty"`
	Matches  []Match  `json:"matches,omitempty"`
	Runbooks []string `json:"runbooks,omitempty"`
}

// EvaluateCommand scans cmd for disruptive infrastructure actions, resolves matching graph entities,
// and evaluates ithildin preflight guardrails. Under strict mode, WARN decisions also block.
func EvaluateCommand(g *graph.MergedGraph, cmd string, strict bool) *Result {
	res := &Result{Decision: "PASS"}
	actions := DetectDisruptiveActions(cmd)
	if len(actions) == 0 {
		return res
	}

	seen := make(map[string]bool)
	rbSeen := make(map[string]bool)
	var reasons []string

	for _, det := range actions {
		ent := ResolveEntity(g, det)
		if ent == nil {
			continue
		}
		key := ent.ID + "::" + det.Action
		if seen[key] {
			continue
		}
		seen[key] = true

		rep, err := g.EvaluatePreflight(ent.ID, det.Action)
		if err != nil {
			continue
		}
		res.Matches = append(res.Matches, Match{
			Action:    det.Action,
			EntityID:  ent.ID,
			Target:    det.Target,
			SourceCmd: det.SourceCmd,
			Report:    rep,
		})
		if rep.Decision == "BLOCK" {
			res.Decision = "BLOCK"
		} else if rep.Decision == "WARN" && res.Decision == "PASS" {
			res.Decision = "WARN"
		}
		if rep.Decision == "BLOCK" || rep.Decision == "WARN" {
			var grMsgs []string
			for _, ev := range rep.Guardrails {
				if ev.Outcome == "BLOCK" || ev.Outcome == "WARN" {
					grMsgs = append(grMsgs, fmt.Sprintf("[%s] %s: %s", ev.Outcome, ev.GuardrailID, ev.Message))
				}
			}
			if len(grMsgs) > 0 {
				reasons = append(reasons, fmt.Sprintf("%s on %s (%s): %s", det.Action, ent.ID, rep.Impact, strings.Join(grMsgs, "; ")))
			} else {
				reasons = append(reasons, fmt.Sprintf("%s on %s (%s): %s", det.Action, ent.ID, rep.Impact, rep.Decision))
			}
			for _, rb := range rep.Runbooks {
				line := rb.ID
				if len(rb.Commands) > 0 {
					line = fmt.Sprintf("%s: %s", rb.ID, strings.Join(rb.Commands, " && "))
				}
				if !rbSeen[line] {
					rbSeen[line] = true
					res.Runbooks = append(res.Runbooks, line)
				}
			}
		}
	}

	sort.Strings(res.Runbooks)
	res.Blocked = res.Decision == "BLOCK" || (strict && res.Decision == "WARN")
	if len(reasons) > 0 {
		res.Reason = strings.Join(reasons, " | ")
	}
	return res
}

// DetectDisruptiveActions extracts disruptive infrastructure operations from a shell command line.
func DetectDisruptiveActions(cmd string) []DetectedAction {
	return detectSegments(cmd, "", 0)
}

func detectSegments(cmd, hostHint string, depth int) []DetectedAction {
	if depth > 8 {
		return nil
	}
	var out []DetectedAction
	for _, seg := range splitShellSegments(cmd) {
		out = append(out, detectSegment(seg, hostHint, depth)...)
	}
	return out
}

var sshValueFlags = map[string]bool{
	"-i": true, "-o": true, "-p": true, "-l": true, "-F": true, "-J": true,
	"-W": true, "-b": true, "-c": true, "-D": true, "-L": true, "-R": true,
}

var sudoValueFlags = map[string]bool{
	"-u": true, "-g": true, "-C": true, "-D": true, "-h": true, "-p": true,
	"-R": true, "-T": true, "-U": true,
}

var skipBins = map[string]bool{
	"echo": true, "printf": true, "grep": true, "egrep": true, "fgrep": true,
	"rg": true, "cat": true, "git": true, "ithildin": true, "ls": true,
	"test": true, "[": true, "head": true, "tail": true, "sed": true, "awk": true,
}

func detectSegment(seg, hostHint string, depth int) []DetectedAction {
	if depth > 8 {
		return nil
	}
	var subActions []DetectedAction
	for _, sub := range extractCommandSubstitutions(seg) {
		subActions = append(subActions, detectSegments(sub, hostHint, depth+1)...)
	}

	tokens := tokenizeShell(seg)
	tokens = stripLeadingEnvAndSudo(tokens)
	if len(tokens) == 0 {
		return subActions
	}

	bin := filepath.Base(tokens[0])
	if skipBins[bin] {
		return subActions
	}
	// Do not guess intent inside arbitrary local scripts (e.g. sanctioned runbook wrappers).
	if strings.HasPrefix(tokens[0], "./") || strings.HasPrefix(tokens[0], "../") {
		return subActions
	}

	args := tokens[1:]
	switch bin {
	case "sh", "bash", "zsh", "dash":
		for i := 0; i < len(args); i++ {
			a := args[i]
			if a == "--" {
				break
			}
			if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')) {
				if i+1 < len(args) {
					return append(subActions, detectSegments(args[i+1], hostHint, depth+1)...)
				}
				break
			}
		}
		return subActions

	case "ssh":
		host, remote := parseSSH(args)
		if host == "" || len(remote) == 0 {
			return subActions
		}
		remoteCmd := strings.Join(remote, " ")
		return append(subActions, detectSegments(remoteCmd, host, depth+1)...)

	case "k3s":
		if len(args) > 0 && args[0] == "kubectl" {
			return append(subActions, detectKubectl(args[1:], seg, hostHint)...)
		}
		return subActions

	case "kubectl":
		return append(subActions, detectKubectl(args, seg, hostHint)...)

	case "reboot", "poweroff", "halt":
		target := hostHint
		if target == "" {
			if hn, err := os.Hostname(); err == nil {
				target = hn
			}
		}
		if target == "" {
			return nil
		}
		act := "reboot"
		if bin != "reboot" {
			act = "shutdown"
		}
		return []DetectedAction{{Action: act, Target: target, HostHint: hostHint, SourceCmd: seg}}

	case "shutdown":
		target := hostHint
		if target == "" {
			if hn, err := os.Hostname(); err == nil {
				target = hn
			}
		}
		if target == "" {
			return nil
		}
		act := "shutdown"
		for _, a := range args {
			if a == "-r" {
				act = "reboot"
				break
			}
		}
		return []DetectedAction{{Action: act, Target: target, HostHint: hostHint, SourceCmd: seg}}

	case "systemctl":
		if len(args) == 0 {
			return nil
		}
		sub := args[0]
		switch sub {
		case "reboot", "poweroff", "halt":
			target := hostHint
			if target == "" {
				if hn, err := os.Hostname(); err == nil {
					target = hn
				}
			}
			if target == "" {
				return nil
			}
			act := "shutdown"
			if sub == "reboot" {
				act = "reboot"
			}
			return []DetectedAction{{Action: act, Target: target, HostHint: hostHint, SourceCmd: seg}}
		case "stop", "disable":
			var out []DetectedAction
			for _, u := range args[1:] {
				if strings.HasPrefix(u, "-") {
					continue
				}
				unit := strings.TrimSuffix(u, ".service")
				out = append(out, DetectedAction{Action: "shutdown", Target: unit, HostHint: hostHint, SourceCmd: seg})
			}
			return out
		}

	case "zpool":
		if len(args) >= 2 && (args[0] == "destroy" || args[0] == "export") {
			target := lastPositional(args[1:])
			if target != "" {
				return []DetectedAction{{Action: "delete", Target: target, HostHint: hostHint, SourceCmd: seg}}
			}
		}

	case "zfs":
		if len(args) >= 2 && args[0] == "destroy" {
			target := lastPositional(args[1:])
			if target != "" {
				pool := strings.SplitN(target, "/", 2)[0]
				return []DetectedAction{{Action: "delete", Target: pool, HostHint: hostHint, SourceCmd: seg}}
			}
		}

	case "qm", "pct":
		if len(args) >= 2 {
			sub := args[0]
			vmid := firstPositional(args[1:])
			if vmid == "" {
				return nil
			}
			switch sub {
			case "stop", "shutdown":
				return []DetectedAction{{Action: "shutdown", Target: vmid, HostHint: hostHint, SourceCmd: seg}}
			case "destroy":
				return []DetectedAction{{Action: "delete", Target: vmid, HostHint: hostHint, SourceCmd: seg}}
			case "reboot":
				return []DetectedAction{{Action: "reboot", Target: vmid, HostHint: hostHint, SourceCmd: seg}}
			}
		}

	case "virsh":
		return detectVirsh(args, seg, hostHint)

	case "docker":
		if len(args) >= 2 {
			sub := args[0]
			name := lastPositional(args[1:])
			if name == "" {
				return nil
			}
			switch sub {
			case "stop", "kill":
				return []DetectedAction{{Action: "shutdown", Target: name, HostHint: hostHint, SourceCmd: seg}}
			case "rm":
				return []DetectedAction{{Action: "delete", Target: name, HostHint: hostHint, SourceCmd: seg}}
			}
		}
	}

	return nil
}

func detectKubectl(args []string, seg, hostHint string) []DetectedAction {
	ns := ""
	var pos []string
	replicasZero := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-n" || a == "--namespace" {
			if i+1 < len(args) {
				ns = args[i+1]
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--namespace=") {
			ns = strings.TrimPrefix(a, "--namespace=")
			continue
		}
		if a == "--replicas=0" {
			replicasZero = true
			continue
		}
		if a == "--replicas" && i+1 < len(args) {
			if args[i+1] == "0" {
				replicasZero = true
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return nil
	}

	sub := pos[0]
	switch sub {
	case "drain", "cordon":
		return []DetectedAction{{Action: "drain", Target: pos[1], HostHint: hostHint, SourceCmd: seg}}

	case "delete":
		if len(pos) < 3 {
			return nil
		}
		resKind := strings.ToLower(pos[1])
		name := pos[2]
		switch resKind {
		case "node", "nodes":
			return []DetectedAction{{Action: "delete", Target: name, HostHint: hostHint, SourceCmd: seg}}
		case "deploy", "deployment", "deployments",
			"statefulset", "statefulsets", "sts",
			"daemonset", "daemonsets", "ds",
			"pvc", "persistentvolumeclaim", "persistentvolumeclaims",
			"pv", "persistentvolume", "persistentvolumes",
			"cluster", "clusters", "clusters.postgresql.cnpg.io":
			target := name
			if ns != "" && !strings.Contains(name, "/") {
				target = ns + "/" + name
			}
			return []DetectedAction{{Action: "delete", Target: target, HostHint: hostHint, SourceCmd: seg}}
		}

	case "scale":
		if !replicasZero {
			return nil
		}
		res := pos[1]
		if strings.Contains(res, "/") {
			res = strings.SplitN(res, "/", 2)[1]
		} else if len(pos) >= 3 {
			res = pos[2]
		}
		target := res
		if ns != "" && !strings.Contains(res, "/") {
			target = ns + "/" + res
		}
		return []DetectedAction{{Action: "shutdown", Target: target, HostHint: hostHint, SourceCmd: seg}}
	}
	return nil
}

func detectVirsh(args []string, seg, hostHint string) []DetectedAction {
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-c" || a == "--connect" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		pos = append(pos, a)
	}
	if len(pos) < 2 {
		return nil
	}
	switch pos[0] {
	case "shutdown", "destroy":
		return []DetectedAction{{Action: "shutdown", Target: pos[1], HostHint: hostHint, SourceCmd: seg}}
	case "undefine":
		return []DetectedAction{{Action: "delete", Target: pos[1], HostHint: hostHint, SourceCmd: seg}}
	case "reboot":
		return []DetectedAction{{Action: "reboot", Target: pos[1], HostHint: hostHint, SourceCmd: seg}}
	}
	return nil
}

// ResolveEntity maps a detected CLI target back to the best-matching entity in g.
func ResolveEntity(g *graph.MergedGraph, det DetectedAction) *model.Entity {
	target := strings.TrimSpace(det.Target)
	if target == "" {
		return nil
	}
	lowerTarget := strings.ToLower(target)

	var hostEnt *model.Entity
	if det.HostHint != "" {
		hostEnt = matchByIDOrAddrOrName(g, det.HostHint)
	}

	// 1. Exact ID match.
	if ent, ok := g.Entities[target]; ok {
		return ent
	}

	// 2. Exact IP/address match.
	if ent := matchByAddr(g, lowerTarget); ent != nil {
		return ent
	}

	// 3. Exact ID suffix match after last ':' or '/'.
	var suffixMatches []*model.Entity
	for _, ent := range g.SortedEntities() {
		id := strings.ToLower(ent.ID)
		if idx := strings.LastIndexAny(id, ":/"); idx >= 0 && id[idx+1:] == lowerTarget {
			suffixMatches = append(suffixMatches, ent)
		} else if strings.Contains(lowerTarget, "/") && strings.HasSuffix(id, ":"+lowerTarget) {
			suffixMatches = append(suffixMatches, ent)
		}
	}
	if ent := pickPreferred(suffixMatches, hostEnt, det.HostHint); ent != nil {
		return ent
	}

	// 4. Attribute vmid match (Proxmox qm/pct).
	var vmidMatches []*model.Entity
	for _, ent := range g.SortedEntities() {
		if ent.Attributes == nil {
			continue
		}
		if v, ok := ent.Attributes["vmid"]; ok && strings.EqualFold(fmt.Sprintf("%v", v), target) {
			vmidMatches = append(vmidMatches, ent)
		}
	}
	if ent := pickPreferred(vmidMatches, hostEnt, det.HostHint); ent != nil {
		return ent
	}

	// 5. Case-insensitive Name match.
	var nameMatches []*model.Entity
	for _, ent := range g.SortedEntities() {
		if strings.EqualFold(ent.Name, target) {
			nameMatches = append(nameMatches, ent)
		}
	}
	return pickPreferred(nameMatches, hostEnt, det.HostHint)
}

func matchByIDOrAddrOrName(g *graph.MergedGraph, raw string) *model.Entity {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if ent, ok := g.Entities[raw]; ok {
		return ent
	}
	if ent := matchByAddr(g, lower); ent != nil {
		return ent
	}
	for _, ent := range g.SortedEntities() {
		id := strings.ToLower(ent.ID)
		if idx := strings.LastIndexAny(id, ":/"); idx >= 0 && id[idx+1:] == lower {
			return ent
		}
		if strings.EqualFold(ent.Name, raw) {
			return ent
		}
	}
	return nil
}

func matchByAddr(g *graph.MergedGraph, lowerTarget string) *model.Entity {
	for _, ent := range g.SortedEntities() {
		for _, addr := range ent.Addresses {
			clean := strings.ToLower(strings.TrimSpace(addr))
			clean = strings.TrimPrefix(clean, "https://")
			clean = strings.TrimPrefix(clean, "http://")
			clean = strings.Split(clean, "/")[0]
			if clean == lowerTarget {
				return ent
			}
		}
	}
	return nil
}

func pickPreferred(candidates []*model.Entity, hostEnt *model.Entity, hostHint string) *model.Entity {
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 {
		return candidates[0]
	}
	hint := strings.ToLower(hostHint)
	if hostEnt != nil {
		idSuffix := strings.ToLower(hostEnt.ID)
		if idx := strings.LastIndexAny(idSuffix, ":/"); idx >= 0 {
			idSuffix = idSuffix[idx+1:]
		}
		if idSuffix != "" {
			hint = idSuffix
		}
	}
	if hint != "" {
		for _, ent := range candidates {
			if strings.Contains(strings.ToLower(ent.ID), hint) {
				return ent
			}
			if ent.Attributes != nil {
				for _, k := range []string{"host", "hypervisor", "node"} {
					if v, ok := ent.Attributes[k]; ok && strings.EqualFold(fmt.Sprintf("%v", v), hint) {
						return ent
					}
				}
			}
		}
	}
	return candidates[0]
}

func stripLeadingEnvAndSudo(tokens []string) []string {
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if isEnvAssign(tok) {
			i++
			continue
		}
		if filepath.Base(tok) == "sudo" {
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				if sudoValueFlags[tokens[i]] && i+1 < len(tokens) {
					i += 2
					continue
				}
				i++
			}
			continue
		}
		break
	}
	return tokens[i:]
}

func isEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9' && i > 0) || c == '_') {
			return false
		}
	}
	return true
}

func parseSSH(args []string) (string, []string) {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			i++
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			if sshValueFlags[a] && i+1 < len(args) {
				i += 2
				continue
			}
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return "", nil
	}
	host := args[i]
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return strings.TrimSpace(host), args[i+1:]
}

func firstPositional(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func lastPositional(args []string) string {
	last := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			last = a
		}
	}
	return last
}

func splitShellSegments(cmd string) []string {
	var segs []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inBacktick := false
	escaped := false
	substDepth := 0

	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" && !strings.HasPrefix(s, "#") {
			segs = append(segs, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle {
			if ch == '`' {
				inBacktick = !inBacktick
				cur.WriteByte(ch)
				continue
			}
			if ch == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
				substDepth++
				cur.WriteString("$(")
				i++
				continue
			}
			if substDepth > 0 {
				if ch == '(' {
					substDepth++
				} else if ch == ')' {
					substDepth--
				}
				cur.WriteByte(ch)
				continue
			}
		}
		if !inSingle && !inDouble && !inBacktick && substDepth == 0 {
			if ch == ';' || ch == '\n' {
				flush()
				continue
			}
			if ch == '|' {
				flush()
				if i+1 < len(cmd) && cmd[i+1] == '|' {
					i++
				}
				continue
			}
			if ch == '&' {
				if i+1 < len(cmd) && cmd[i+1] == '&' {
					flush()
					i++
					continue
				}
				// Preserve redirections like 2>&1, >&2, <&0, &>/dev/null.
				prevRedirect := i > 0 && (cmd[i-1] == '>' || cmd[i-1] == '<')
				nextRedirect := i+1 < len(cmd) && cmd[i+1] == '>'
				if !prevRedirect && !nextRedirect {
					flush()
					continue
				}
			}
		}
		cur.WriteByte(ch)
	}
	flush()
	return segs
}

// extractCommandSubstitutions extracts unquoted and double-quoted $(...) and `...` bodies.
// Single-quoted literal strings are intentionally ignored so mentions like echo '$(reboot)' pass.
func extractCommandSubstitutions(s string) []string {
	var subs []string
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle {
			continue
		}
		if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
			depth := 1
			innerSingle := false
			innerDouble := false
			innerEsc := false
			start := i + 2
			j := start
			for ; j < len(s) && depth > 0; j++ {
				c := s[j]
				if innerEsc {
					innerEsc = false
					continue
				}
				if c == '\\' && !innerSingle {
					innerEsc = true
					continue
				}
				if c == '\'' && !innerDouble {
					innerSingle = !innerSingle
					continue
				}
				if c == '"' && !innerSingle {
					innerDouble = !innerDouble
					continue
				}
				if !innerSingle && !innerDouble {
					if c == '(' {
						depth++
					} else if c == ')' {
						depth--
					}
				}
			}
			if depth == 0 {
				if body := strings.TrimSpace(s[start : j-1]); body != "" {
					subs = append(subs, body)
				}
				i = j - 1
			}
			continue
		}
		if ch == '`' {
			start := i + 1
			j := start
			innerEsc := false
			for ; j < len(s); j++ {
				c := s[j]
				if innerEsc {
					innerEsc = false
					continue
				}
				if c == '\\' {
					innerEsc = true
					continue
				}
				if c == '`' {
					break
				}
			}
			if j < len(s) {
				if body := strings.TrimSpace(s[start:j]); body != "" {
					subs = append(subs, body)
				}
				i = j
			}
		}
	}
	return subs
}

func tokenizeShell(s string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false
	hasTok := false

	flush := func() {
		if hasTok {
			tokens = append(tokens, cur.String())
			cur.Reset()
			hasTok = false
		}
	}

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			cur.WriteByte(ch)
			hasTok = true
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			hasTok = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			hasTok = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			hasTok = true
			continue
		}
		if !inSingle && !inDouble && (ch == ' ' || ch == '\t' || ch == '\r') {
			flush()
			continue
		}
		cur.WriteByte(ch)
		hasTok = true
	}
	flush()
	return tokens
}
