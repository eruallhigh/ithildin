package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eruallhigh/ithildin/internal/planimpact"
)

func TestOutageBenchmarks_All10(t *testing.T) {
	baseDir := filepath.Join("..", "..", "examples", "outage-benchmarks")
	emptyDir := t.TempDir()

	tfCases := []struct {
		name       string
		plans      []string
		minOutages int
		wantFail   bool
	}{
		{"01-destroy-first-sg", []string{"01-destroy-first-sg/tfplan.json"}, 3, true},
		{"02-iam-policy-detach-ecs", []string{"02-iam-policy-detach-ecs/tfplan.json"}, 2, false},
		{"03-cross-module-subnet-replace", []string{"03-cross-module-subnet-replace/tfplan.json"}, 1, true},
		{"04-rds-single-az-disruptive-update", []string{"04-rds-single-az-disruptive-update/tfplan.json"}, 1, false},
		{"05-alb-listener-drop", []string{"05-alb-listener-drop/tfplan.json"}, 2, false},
		{"06-kms-key-delete-storage", []string{"06-kms-key-delete-storage/tfplan.json"}, 2, true},
		{"07-multi-state-redis-delete", []string{"07-multi-state-redis-delete/data-tfplan.json", "07-multi-state-redis-delete/app-tfplan.json"}, 1, false},
	}

	for _, tc := range tfCases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--dir", emptyDir, "plan-impact", "--format", "json", "--fail-on", "none"}
			for _, p := range tc.plans {
				args = append(args, filepath.Join(baseDir, p))
			}
			var out, errBuf bytes.Buffer
			if code := Run(args, strings.NewReader(""), &out, &errBuf); code != 0 {
				t.Fatalf("plan-impact failed: code=%d err=%s", code, errBuf.String())
			}
			var rep planimpact.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("unmarshal report: %v\nout=%s", err, out.String())
			}
			if rep.Summary.TotalOutages < tc.minOutages {
				t.Fatalf("expected >=%d outages, got %d (decision=%s severity=%s changes=%+v)",
					tc.minOutages, rep.Summary.TotalOutages, rep.Decision, rep.OverallSeverity, rep.Changes)
			}
			if rep.Decision != "WARN" && rep.Decision != "BLOCK" {
				t.Fatalf("expected WARN or BLOCK, got %s", rep.Decision)
			}
			if tc.wantFail && rep.Decision != "BLOCK" {
				t.Fatalf("expected BLOCK decision, got %s", rep.Decision)
			}
		})
	}

	k8sCases := []struct {
		name       string
		dir        string
		minOutages int
	}{
		{"08-k8s-broken-service-selector", "08-k8s-broken-service-selector", 2},
		{"09-k8s-deleted-secret-mount", "09-k8s-deleted-secret-mount", 1},
		{"10-k8s-ingress-port-mismatch", "10-k8s-ingress-port-mismatch", 1},
	}

	for _, tc := range k8sCases {
		t.Run(tc.name, func(t *testing.T) {
			b := filepath.Join(baseDir, tc.dir, "base.yaml")
			h := filepath.Join(baseDir, tc.dir, "head.yaml")
			var out, errBuf bytes.Buffer
			if code := Run([]string{"--dir", emptyDir, "k8s-impact", b, h, "--format", "json", "--fail-on", "none"}, strings.NewReader(""), &out, &errBuf); code != 0 {
				t.Fatalf("k8s-impact failed: code=%d err=%s", code, errBuf.String())
			}
			var rep planimpact.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("unmarshal report: %v\nout=%s", err, out.String())
			}
			if rep.Summary.TotalOutages < tc.minOutages {
				t.Fatalf("expected >=%d outages, got %d (decision=%s changes=%+v)",
					tc.minOutages, rep.Summary.TotalOutages, rep.Decision, rep.Changes)
			}
			if rep.Decision != "WARN" && rep.Decision != "BLOCK" {
				t.Fatalf("expected WARN or BLOCK, got %s", rep.Decision)
			}
		})
	}

	// Verify SARIF output on benchmark 01.
	var sarifOut, sarifErr bytes.Buffer
	if code := Run([]string{"--dir", emptyDir, "plan-impact", filepath.Join(baseDir, "01-destroy-first-sg/tfplan.json"), "--format", "sarif", "--fail-on", "none"}, strings.NewReader(""), &sarifOut, &sarifErr); code != 0 {
		t.Fatalf("sarif output failed: code=%d err=%s", code, sarifErr.String())
	}
	if !strings.Contains(sarifOut.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected valid SARIF 2.1.0 output, got:\n%s", sarifOut.String())
	}
}
