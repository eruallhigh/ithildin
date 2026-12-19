package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISmokeAgainstSynthetic(t *testing.T) {
	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		full := append([]string{"--dir", "../../testdata/synthetic"}, args...)
		code := Run(full, strings.NewReader(""), &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	if code, out, errOut := run("validate"); code != 0 || !strings.Contains(out, "OK:") {
		t.Fatalf("validate failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, errOut := run("summary"); code != 0 || !strings.Contains(out, "synthetic-demo") {
		t.Fatalf("summary failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, out, _ := run("drift"); code != 2 || !strings.Contains(out, "CONFIG_DRIFT") {
		t.Fatalf("expected drift exit 2 with CONFIG_DRIFT, got code=%d out=%q", code, out)
	}
	if code, out, _ := run("preflight", "reboot", "host:nas-1"); code != 3 || !strings.Contains(out, "BLOCK") {
		t.Fatalf("expected preflight exit 3 BLOCK on host:nas-1, got code=%d out=%q", code, out)
	}
	if code, out, _ := run("preflight", "drain", "compute:k8s-1"); code != 0 || !strings.Contains(out, "PASS") {
		t.Fatalf("expected preflight exit 0 PASS on compute:k8s-1, got code=%d out=%q", code, out)
	}
	if code, out, _ := run("spofs"); code != 0 || !strings.Contains(out, "host:nas-1") {
		t.Fatalf("expected spofs to include host:nas-1, got code=%d out=%q", code, out)
	}
	if code, out, _ := run("export", "likec4"); code != 0 || !strings.Contains(out, "specification {") {
		t.Fatalf("likec4 export failed: code=%d out=%q", code, out)
	}
	if code, out, _ := run("export", "mermaid"); code != 0 || !strings.Contains(out, "flowchart TB") {
		t.Fatalf("mermaid export failed: code=%d out=%q", code, out)
	}
	if code, out, _ := run("export", "markdown"); code != 0 || !strings.Contains(out, "# synthetic-demo") {
		t.Fatalf("markdown export failed: code=%d out=%q", code, out)
	}
	if code, out, _ := run("impact", "host:hv-1", "--action", "reboot"); code != 0 || !strings.Contains(out, `Impact of "reboot"`) {
		t.Fatalf("expected trailing --action reboot to be parsed, got code=%d out=%q", code, out)
	}
	if code, out, _ := run("query", "nas-1"); code != 0 || !strings.Contains(out, "host:nas-1") || strings.Contains(out, "route:api") {
		t.Fatalf("expected positional query 'nas-1' to filter results, got code=%d out=%q", code, out)
	}
	if code, out, _ := run("show", "storage:nas-pool", "--direction", "out"); code != 0 || !strings.Contains(out, "Attributes:") || !strings.Contains(out, "protocol:") {
		t.Fatalf("expected show to display Attributes, got code=%d out=%q", code, out)
	}
}

func TestPartialDiscoverPreservesOtherFragments(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := Run([]string{"--dir", dir, "init", "--name", "partial-test"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %d %s", code, errBuf.String())
	}
	// Seed observed.json with a fragment from another collector.
	seed := `{
  "apiVersion": "ithildin/v1",
  "collected_at": "2026-12-19T12:00:00Z",
  "fragments": [
    {"collector": "other-col", "collected_at": "2026-12-19T12:00:00Z", "entities": [{"id": "host:kept", "kind": "host", "name": "Kept", "status": "healthy"}]}
  ]
}
`
	if err := os.WriteFile(filepath.Join(dir, ".ithildin", "state", "observed.json"), []byte(seed), 0o644); err != nil {
		t.Fatalf("seed failed: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "discover", "--collector", "repo"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("discover --collector repo failed: %d %s", code, errBuf.String())
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".ithildin", "state", "observed.json"))
	if err != nil {
		t.Fatalf("read observed failed: %v", err)
	}
	if !strings.Contains(string(raw), `"collector": "other-col"`) || !strings.Contains(string(raw), `"collector": "repo"`) {
		t.Fatalf("expected both other-col and repo fragments preserved, got:\n%s", string(raw))
	}
}
