package collector

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// CmdRunner abstracts command execution so built-in collectors are 100% testable offline.
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner executes real system commands via os/exec.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText != "" {
			return stdout.Bytes(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, errText)
		}
		return stdout.Bytes(), fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// RunLocalOrSSH executes a read-only shell script locally or over BatchMode SSH.
func RunLocalOrSSH(ctx context.Context, runner CmdRunner, sshTarget, script string) ([]byte, error) {
	target := strings.TrimSpace(sshTarget)
	if target == "" || target == "local" || target == "localhost" {
		return runner.Run(ctx, "bash", "-c", script)
	}
	if strings.HasPrefix(target, "-") {
		return nil, fmt.Errorf("invalid ssh target %q: must not start with '-'", target)
	}
	return runner.Run(ctx, "ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=5",
		"-o", "StrictHostKeyChecking=accept-new",
		"--", target, script,
	)
}

func targetString(target map[string]any, key, def string) string {
	if target == nil {
		return def
	}
	if v, ok := target[key].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func targetBool(target map[string]any, key string, def bool) bool {
	if target == nil {
		return def
	}
	if v, ok := target[key].(bool); ok {
		return v
	}
	return def
}

func targetStringSlice(target map[string]any, key string) []string {
	if target == nil {
		return nil
	}
	raw, ok := target[key]
	if !ok {
		return nil
	}
	switch v := raw.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	default:
		return nil
	}
}

func parseSections(raw []byte) map[string]string {
	sections := make(map[string]string)
	var cur string
	var buf strings.Builder
	flush := func() {
		if cur != "" {
			sections[cur] = strings.TrimSpace(buf.String())
		}
		buf.Reset()
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "===SEC:") && strings.HasSuffix(line, "===") {
			flush()
			cur = strings.TrimSuffix(strings.TrimPrefix(line, "===SEC:"), "===")
			continue
		}
		if cur != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return sections
}
