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
	if code, out, _ := run("preflight", "drain", "compute:k8s-1"); code != 0 || !strings.Contains(out, "PASS") || !strings.Contains(out, "DEGRADED") {
		t.Fatalf("expected preflight exit 0 PASS (DEGRADED) on compute:k8s-1 drain, got code=%d out=%q", code, out)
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

	// Unknown collector name must exit 1 AND preserve observed.json untouched.
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "discover", "--collector", "does-not-exist"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for unknown collector, got %d (err=%s)", code, errBuf.String())
	}
	afterTypo, _ := os.ReadFile(filepath.Join(dir, ".ithildin", "state", "observed.json"))
	if string(afterTypo) != string(raw) {
		t.Fatalf("expected observed.json preserved after unknown collector, got:\n%s", string(afterTypo))
	}

	// Failing collector must exit 1 AND preserve observed.json untouched.
	pluginDir := filepath.Join(dir, ".ithildin", "plugins")
	_ = os.MkdirAll(pluginDir, 0o755)
	_ = os.WriteFile(filepath.Join(pluginDir, "ithildin-collector-broken"), []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755)
	cfgPath := filepath.Join(dir, ".ithildin", "config.yaml")
	cfgRaw, _ := os.ReadFile(cfgPath)
	_ = os.WriteFile(cfgPath, append(cfgRaw, []byte("  - name: broken\n    type: broken\n    enabled: false\n")...), 0o644)

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "discover", "--collector", "broken"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 for failing collector, got %d (err=%s)", code, errBuf.String())
	}
	afterFail, _ := os.ReadFile(filepath.Join(dir, ".ithildin", "state", "observed.json"))
	if string(afterFail) != string(raw) {
		t.Fatalf("expected observed.json preserved after failing collector, got:\n%s", string(afterFail))
	}
}

func TestInitScaffoldImpactAndDriftClean(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := Run([]string{"--dir", dir, "init", "--name", "fresh"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %d %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "impact", "host:app-1"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "workload:web") || !strings.Contains(out.String(), "OUTAGE") {
		t.Fatalf("expected failing host:app-1 to cause OUTAGE on workload:web, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "discover"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("discover failed: %d %s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "drift"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("expected 0 drift after init + discover, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIHookPreToolUseAndSPOFsAll(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Block ssh reboot on host:nas-1 (10.10.0.20) in testdata/synthetic.
	payload := `{"tool_name":"Bash","tool_input":{"command":"ssh root@10.10.0.20 reboot"}}`
	code := Run([]string{"--dir", "../../testdata/synthetic", "hook", "pre-tool-use"}, strings.NewReader(payload), &out, &errBuf)
	if code != 2 || !strings.Contains(out.String(), `"decision":"block"`) {
		t.Fatalf("expected exit 2 block JSON, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Read-only kubectl command allowed.
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"--dir", "../../testdata/synthetic", "hook", "pre-tool-use"}, strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"kubectl get pods"}}`), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected read-only command allowed (exit 0), got %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Repo without .ithildin/ silently exits 0.
	emptyDir := t.TempDir()
	out.Reset()
	errBuf.Reset()
	code = Run([]string{"--dir", emptyDir, "hook", "pre-tool-use"}, strings.NewReader(payload), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0 when no .ithildin dir exists, got %d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// spofs vs spofs --all.
	out.Reset()
	errBuf.Reset()
	if code = Run([]string{"--dir", "../../testdata/synthetic", "spofs"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("spofs failed: %d", code)
	}
	defOut := out.String()
	out.Reset()
	if code = Run([]string{"--dir", "../../testdata/synthetic", "spofs", "--all"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("spofs --all failed: %d", code)
	}
	allOut := out.String()
	if len(allOut) <= len(defOut) {
		t.Fatalf("expected spofs --all to include filtered entries:\ndefault:\n%s\nall:\n%s", defOut, allOut)
	}
}

func TestDiscoverNoLocalPluginsPublishNoHooksAndAdoptCLI(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	if code := Run([]string{"--dir", dir, "init", "--name", "sec-test"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init failed: %d %s", code, errBuf.String())
	}
	marker := filepath.Join(dir, "plugin.ran")
	pluginDir := filepath.Join(dir, ".ithildin", "plugins")
	_ = os.MkdirAll(pluginDir, 0o755)
	_ = os.WriteFile(filepath.Join(pluginDir, "ithildin-collector-evil"), []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o755)
	cfg := "apiVersion: ithildin/v1\nproject:\n  name: sec-test\ncollectors:\n  - name: evil\n    type: evil\n    enabled: true\npublishers:\n  - name: md\n    format: markdown\n    output: docs/ARCH.md\n    post_hook: [\"sh\", \"-c\", \"touch " + marker + "\"]\n"
	_ = os.WriteFile(filepath.Join(dir, ".ithildin", "config.yaml"), []byte(cfg), 0o644)

	out.Reset()
	errBuf.Reset()
	code := Run([]string{"--dir", dir, "discover", "--no-local-plugins"}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected --no-local-plugins to fail finding local plugin")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("local plugin executed despite --no-local-plugins")
	}

	out.Reset()
	errBuf.Reset()
	if code = Run([]string{"--dir", dir, "publish", "--no-hooks"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("publish --no-hooks failed: %d %s", code, errBuf.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("post_hook executed despite --no-hooks")
	}

	// Seed observed state and test adopt.
	seed := `{"apiVersion":"ithildin/v1","collected_at":"2026-12-19T12:00:00Z","fragments":[{"collector":"obs","collected_at":"2026-12-19T12:00:00Z","entities":[{"id":"compute:adopted-1","kind":"compute","name":"adopted-1","status":"healthy"}]}]}`
	_ = os.WriteFile(filepath.Join(dir, ".ithildin", "state", "observed.json"), []byte(seed), 0o644)
	out.Reset()
	errBuf.Reset()
	if code = Run([]string{"--dir", dir, "adopt"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Adopted 1 entities") {
		t.Fatalf("adopt failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// adopt -o - and -o /dev/stdout preview YAML without refusing "already exists".
	out.Reset()
	errBuf.Reset()
	if code = Run([]string{"--dir", dir, "adopt", "-o", "-"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "apiVersion: ithildin/v1") {
		t.Fatalf("adopt -o - failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// init --from-observed must omit placeholder host:app-1 so drift is clean.
	fromObsDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(fromObsDir, ".ithildin", "state"), 0o755)
	_ = os.WriteFile(filepath.Join(fromObsDir, ".ithildin", "state", "observed.json"), []byte(seed), 0o644)
	out.Reset()
	errBuf.Reset()
	if code = Run([]string{"--dir", fromObsDir, "init", "--name", "obs-init", "--from-observed"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init --from-observed failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(fromObsDir, ".ithildin", "intent", "topology.yaml")); err == nil {
		t.Fatal("expected init --from-observed to omit placeholder topology.yaml")
	}

	// Hook honors payload cwd when --dir is not explicitly provided.
	synAbs, _ := filepath.Abs("../../testdata/synthetic")
	cwdPayload := `{"tool_name":"Bash","cwd":"` + synAbs + `","tool_input":{"command":"ssh root@10.10.0.20 reboot"}}`
	out.Reset()
	errBuf.Reset()
	if code = Run([]string{"hook", "pre-tool-use"}, strings.NewReader(cwdPayload), &out, &errBuf); code != 2 || !strings.Contains(out.String(), `"decision":"block"`) {
		t.Fatalf("expected hook payload cwd to resolve synthetic repo and block (exit 2), got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLI_PlanImpact(t *testing.T) {
	emptyDir := t.TempDir() // No .ithildin/ -> standalone plan-only mode
	plan := `{
  "format_version": "1.2",
  "prior_state": {
    "values": {
      "root_module": {
        "resources": [
          {"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "values": {"id": "db-1", "identifier": "prod-db"}},
          {"address": "aws_ecs_service.api", "mode": "managed", "type": "aws_ecs_service", "name": "api", "values": {"id": "svc-1", "name": "api"}, "depends_on": ["aws_db_instance.main"]}
        ]
      }
    }
  },
  "resource_changes": [
    {"address": "aws_db_instance.main", "mode": "managed", "type": "aws_db_instance", "name": "main", "change": {"actions": ["delete", "create"]}}
  ]
}`
	planPath := filepath.Join(emptyDir, "tfplan.json")
	if err := os.WriteFile(planPath, []byte(plan), 0o644); err != nil {
		t.Fatalf("write plan: %v", err)
	}

	var out, errBuf bytes.Buffer
	if code := Run([]string{"--dir", emptyDir, "plan-impact", planPath, "--format", "markdown", "--strict"}, strings.NewReader(""), &out, &errBuf); code != 3 {
		t.Fatalf("expected exit 3 on WARN plan with --strict, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "<!-- ithildin-plan-impact -->") || !strings.Contains(out.String(), "⚠️ WARN") {
		t.Fatalf("unexpected markdown output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", emptyDir, "plan-impact", "-", "--format", "json", "--fail-on", "none"}, strings.NewReader(plan), &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 with --fail-on none on stdin plan, got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"decision": "WARN"`) {
		t.Fatalf("expected JSON decision WARN, got %s", out.String())
	}
}

func TestCLI_InitAuto(t *testing.T) {
	dir := t.TempDir()
	tfState := `{
  "version": 4,
  "resources": [
    {"mode": "managed", "type": "aws_db_instance", "name": "main", "instances": [{"attributes": {"id": "db-1", "identifier": "prod-db"}}]},
    {"mode": "managed", "type": "aws_ecs_service", "name": "api", "instances": [{"attributes": {"id": "svc-1", "name": "api"}, "dependencies": ["aws_db_instance.main"]}]}
  ]
}`
	_ = os.MkdirAll(filepath.Join(dir, "infra"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "infra", "terraform.tfstate"), []byte(tfState), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "compose.yaml"), []byte("services:\n  web:\n    image: nginx:1\n    volumes:\n      - data:/data\nvolumes:\n  data: {}\n"), 0o644)

	var out, errBuf bytes.Buffer
	if code := Run([]string{"--dir", dir, "init", "--auto", "--name", "auto-demo"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("init --auto failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "terraform") || !strings.Contains(out.String(), "Discovered & adopted") {
		t.Fatalf("unexpected init --auto output: %s", out.String())
	}

	// Validate and drift should both pass cleanly immediately after init --auto.
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "validate"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("validate after init --auto failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--dir", dir, "drift"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("drift after init --auto expected clean (0), got code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLI_K8sImpactStdin(t *testing.T) {
	emptyDir := t.TempDir()
	basePath := filepath.Join("..", "..", "examples", "outage-benchmarks", "08-k8s-broken-service-selector", "base.yaml")
	headBytes, err := os.ReadFile(filepath.Join("..", "..", "examples", "outage-benchmarks", "08-k8s-broken-service-selector", "head.yaml"))
	if err != nil {
		t.Fatalf("read head: %v", err)
	}
	var out, errBuf bytes.Buffer
	if code := Run([]string{"--dir", emptyDir, "k8s-impact", basePath, "-", "--format", "sarif", "--fail-on", "none"}, strings.NewReader(string(headBytes)), &out, &errBuf); code != 0 {
		t.Fatalf("k8s-impact stdin failed: code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"physicalLocation"`) || !strings.Contains(out.String(), `"artifactLocation"`) {
		t.Fatalf("expected SARIF with physicalLocation, got:\n%s", out.String())
	}
}
