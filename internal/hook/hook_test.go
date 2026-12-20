package hook

import (
	"testing"

	"github.com/eruallhigh/ithildin/internal/graph"
	"github.com/eruallhigh/ithildin/internal/model"
)

func sampleHookGraph() *graph.MergedGraph {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{ID: "cluster:k8s", Kind: model.KindCluster, Name: "k8s", Quorum: &model.QuorumSpec{Required: 2, Total: 3}},
			{ID: "host:hv-1", Kind: model.KindHost, Name: "hv-1", Addresses: []string{"10.10.0.11"}},
			{ID: "host:nas-1", Kind: model.KindHost, Name: "nas-1", Addresses: []string{"10.10.0.20"}},
			{ID: "compute:k8s-1", Kind: model.KindCompute, Name: "k8s-1", Addresses: []string{"10.10.0.41"}, Tags: []string{"ups-backed"}},
			{ID: "wl:critical-pinned", Kind: model.KindWorkload, Name: "crit-pinned", Criticality: model.CriticalityCritical, Tags: []string{"pinned"}},
			{ID: "compute:media", Kind: model.KindCompute, Name: "media", Attributes: map[string]any{"vmid": 100, "hypervisor": "hv-1"}},
			{ID: "storage:nas-1/nas-pool", Kind: model.KindStorage, Name: "nas-pool"},
		},
		Edges: []model.Edge{
			{From: "host:hv-1", To: "compute:k8s-1", Kind: model.EdgeHosts},
			{From: "wl:critical-pinned", To: "compute:k8s-1", Kind: model.EdgeRunsOn},
			{From: "host:hv-1", To: "compute:media", Kind: model.EdgeHosts},
			{From: "host:nas-1", To: "storage:nas-1/nas-pool", Kind: model.EdgeHosts},
			{From: "compute:k8s-1", To: "cluster:k8s", Kind: model.EdgeMemberOf},
		},
		Runbooks: []model.Runbook{
			{ID: "rb:drain", Name: "Drain", Commands: []string{"./scripts/node-maintenance.sh prepare-shutdown k8s-1"}},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:nas-spof",
				Name:      "Protect NAS",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"host:nas-1", "storage:nas-1/nas-pool"}},
				Actions:   []string{"reboot", "shutdown", "delete"},
				Message:   "Manual window required.",
			},
			{
				ID:        "gr:ups-drain",
				Name:      "Protect UPS node",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{Tags: []string{"ups-backed"}},
				Actions:   []string{"drain", "reboot", "shutdown"},
				Message:   "Use maintenance script.",
				RunbookID: "rb:drain",
			},
			{
				ID:        "gr:hv-warn",
				Name:      "Warn HV",
				Severity:  "warn",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"host:hv-1"}},
				Actions:   []string{"reboot"},
				Message:   "Verify PBS backups.",
			},
			{
				ID:        "gr:vm-stop",
				Name:      "Warn VM stop",
				Severity:  "warn",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"compute:media"}},
				Actions:   []string{"shutdown"},
				Message:   "Media VM stopping.",
			},
		},
	}
	return graph.Reconcile(intent, nil)
}

func TestParseInputAndShellTool(t *testing.T) {
	tool, cmd, err := ParseInput([]byte(`{"tool_name":"Bash","tool_input":{"command":"kubectl drain k8s-1"}}`))
	if err != nil || !IsShellTool(tool) || cmd != "kubectl drain k8s-1" {
		t.Fatalf("claude payload failed: tool=%q cmd=%q err=%v", tool, cmd, err)
	}
	tool, cmd, err = ParseInput([]byte(`{"tool_name":"run_command","tool_input":{"CommandLine":"ssh root@10.10.0.20 reboot"}}`))
	if err != nil || !IsShellTool(tool) || cmd != "ssh root@10.10.0.20 reboot" {
		t.Fatalf("antigravity payload failed: tool=%q cmd=%q err=%v", tool, cmd, err)
	}
	tool, _, err = ParseInput([]byte(`{"tool_name":"Read","tool_input":{"file_path":"/tmp/x"}}`))
	if err != nil || IsShellTool(tool) {
		t.Fatalf("expected Read not to be a shell tool: tool=%q err=%v", tool, err)
	}
}

func TestEvaluateCommand(t *testing.T) {
	g := sampleHookGraph()

	cases := []struct {
		name        string
		cmd         string
		strict      bool
		wantDec     string
		wantBlocked bool
	}{
		{"kubectl drain blocked", "kubectl drain k8s-1 --ignore-daemonsets", false, "BLOCK", true},
		{"ssh reboot by IP blocked", "ssh root@10.10.0.20 sudo reboot", false, "BLOCK", true},
		{"ssh hv-1 blast radius blocked", "ssh root@10.10.0.11 reboot", false, "BLOCK", true},
		{"ssh zpool destroy blocked", "ssh root@10.10.0.20 'zpool destroy nas-pool'", false, "BLOCK", true},
		{"qm stop by vmid warns", "ssh root@10.10.0.11 qm stop 100", false, "WARN", false},
		{"qm stop by vmid blocked in strict", "ssh root@10.10.0.11 qm stop 100", true, "WARN", true},
		{"read-only kubectl allowed", "kubectl get pods -A", false, "PASS", false},
		{"redirection ampersand allowed", "kubectl get pods 2>&1", false, "PASS", false},
		{"sanctioned wrapper script allowed", "./scripts/node-maintenance.sh prepare-shutdown k8s-1", false, "PASS", false},
		{"echo mention allowed", "echo 'ssh root@10.10.0.20 reboot'", false, "PASS", false},
		{"single-quoted subst mention allowed", "echo '$(ssh root@10.10.0.20 reboot)'", false, "PASS", false},
		{"piped echo to zpool destroy blocked", "echo y | zpool destroy nas-pool", false, "BLOCK", true},
		{"piped yes to ssh reboot blocked", "yes | ssh root@10.10.0.20 reboot", false, "BLOCK", true},
		{"backgrounded disruptive command blocked", "kubectl get pods & ssh root@10.10.0.20 reboot", false, "BLOCK", true},
		{"bash -c drain blocked", `bash -c "kubectl drain k8s-1"`, false, "BLOCK", true},
		{"sh -lc ssh reboot blocked", `sh -lc 'ssh root@10.10.0.20 reboot'`, false, "BLOCK", true},
		{"command subst dollar paren blocked", "echo $(ssh root@10.10.0.20 reboot)", false, "BLOCK", true},
		{"double-quoted command subst blocked", `echo "$(zpool destroy nas-pool)"`, false, "BLOCK", true},
		{"backtick command subst blocked", "echo `kubectl drain k8s-1`", false, "BLOCK", true},
		{"kubectl --context before verb blocked", "kubectl --context prod drain k8s-1", false, "BLOCK", true},
		{"kubectl drain nodes/name blocked", "kubectl drain nodes/k8s-1", false, "BLOCK", true},
		{"kubectl delete node/name blocked", "kubectl --kubeconfig /tmp/kc delete node/k8s-1", false, "BLOCK", true},
		{"ssh host -- reboot blocked", "ssh 10.10.0.20 -- reboot", false, "BLOCK", true},
		{"timeout wrapper blocked", "timeout 30 ssh root@10.10.0.20 reboot", false, "BLOCK", true},
		{"nohup wrapper blocked", "nohup kubectl drain k8s-1 &", false, "BLOCK", true},
		{"eval wrapper blocked", `eval "kubectl drain k8s-1"`, false, "BLOCK", true},
		{"ssh heredoc blocked", "ssh root@10.10.0.20 <<EOF\nreboot\nEOF", false, "BLOCK", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := EvaluateCommand(g, tc.cmd, tc.strict)
			if res.Decision != tc.wantDec || res.Blocked != tc.wantBlocked {
				t.Fatalf("cmd=%q strict=%v: got decision=%s blocked=%v (reason=%q), want %s blocked=%v",
					tc.cmd, tc.strict, res.Decision, res.Blocked, res.Reason, tc.wantDec, tc.wantBlocked)
			}
		})
	}
}

func TestEvaluateCommand_MainstreamDevOps(t *testing.T) {
	intent := &model.IntentDocument{
		APIVersion: model.SchemaVersion,
		Entities: []model.Entity{
			{
				ID:          "database:tf:aws_db_instance/main",
				Kind:        model.KindDatabase,
				Name:        "prod-db",
				Layer:       "data",
				Status:      model.StatusHealthy,
				Criticality: model.CriticalityCritical,
				Attributes:  map[string]any{"terraform_address": "aws_db_instance.main"},
			},
			{
				ID:          "workload:prod/payments",
				Kind:        model.KindWorkload,
				Name:        "payments",
				Layer:       "platform",
				Status:      model.StatusHealthy,
				Criticality: model.CriticalityCritical,
			},
			{
				ID:          "storage:compose:pgdata",
				Kind:        model.KindStorage,
				Name:        "pgdata",
				Layer:       "data",
				Status:      model.StatusHealthy,
				Criticality: model.CriticalityCritical,
			},
			{
				ID:          "code:compose:db",
				Kind:        model.KindCodeUnit,
				Name:        "db",
				Layer:       "code",
				Status:      model.StatusHealthy,
				Criticality: model.CriticalityCritical,
			},
		},
		Edges: []model.Edge{
			{From: "workload:prod/payments", To: "database:tf:aws_db_instance/main", Kind: model.EdgeDependsOn},
			{From: "code:compose:db", To: "storage:compose:pgdata", Kind: model.EdgeMounts},
		},
		Guardrails: []model.Guardrail{
			{
				ID:        "gr:protect-payments",
				Name:      "Protect payments release",
				Severity:  "block",
				AppliesTo: model.GuardrailSelector{EntityIDs: []string{"workload:prod/payments"}},
				Actions:   []string{"delete"},
				Message:   "Never uninstall payments without change approval.",
			},
		},
	}
	g := graph.Reconcile(intent, nil)

	cases := []struct {
		name        string
		cmd         string
		wantDec     string
		wantBlocked bool
	}{
		{"terraform destroy target blocked", "terraform -chdir=infra destroy -target=aws_db_instance.main -auto-approve", "BLOCK", true},
		{"tofu full destroy blocked", "tofu destroy -auto-approve", "BLOCK", true},
		{"terraform apply -destroy blocked", "terraform apply -destroy -target aws_db_instance.main", "BLOCK", true},
		{"terraform plan allowed", "terraform plan -out=tfplan", "PASS", false},
		{"helm uninstall blocked", "helm uninstall payments -n prod", "BLOCK", true},
		{"helm list allowed", "helm list -A", "PASS", false},
		{"docker compose down -v blocked", "docker compose -f compose.yaml down -v", "BLOCK", true},
		{"docker compose down without -v allowed", "docker compose down", "PASS", false},
		{"docker volume rm blocked", "docker volume rm pgdata", "BLOCK", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := EvaluateCommand(g, tc.cmd, false)
			if res.Decision != tc.wantDec || res.Blocked != tc.wantBlocked {
				t.Fatalf("cmd=%q: got decision=%s blocked=%v (reason=%q), want %s blocked=%v",
					tc.cmd, res.Decision, res.Blocked, res.Reason, tc.wantDec, tc.wantBlocked)
			}
		})
	}
}
