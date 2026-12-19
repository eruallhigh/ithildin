package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// DockerCollector discovers running (and optionally stopped) Docker containers locally or via SSH.
type DockerCollector struct {
	name   string
	runner CmdRunner
}

func NewDockerCollector(name string, runner CmdRunner) *DockerCollector {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &DockerCollector{name: name, runner: runner}
}

func (c *DockerCollector) Name() string { return c.name }

const dockerProbeScript = `
echo "===SEC:host==="
hostname
if ! command -v docker >/dev/null 2>&1; then
  echo "===SEC:err==="
  echo "docker binary not found"
else
  ps_out=$(docker ps --all --format '{{json .}}' 2>&1)
  ps_rc=$?
  if [ "$ps_rc" -ne 0 ]; then
    echo "===SEC:ps_err==="
    printf '%s\n' "$ps_out"
  else
    echo "===SEC:containers==="
    printf '%s\n' "$ps_out"
  fi
fi
`

func (c *DockerCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	sshTarget := targetString(target, "ssh", "local")
	parentOverride := targetString(target, "parent_id", "")
	includeStopped := targetBool(target, "include_stopped", false)

	raw, err := RunLocalOrSSH(ctx, c.runner, sshTarget, dockerProbeScript)
	if err != nil {
		return nil, err
	}
	sec := parseSections(raw)
	hostname := strings.TrimSpace(sec["host"])
	if hostname == "" {
		return nil, fmt.Errorf("docker probe on %s returned empty hostname", sshTarget)
	}
	if errMsg := strings.TrimSpace(sec["err"]); errMsg != "" {
		return nil, fmt.Errorf("docker probe on %s: %s", sshTarget, errMsg)
	}
	if psErr := strings.TrimSpace(sec["ps_err"]); psErr != "" {
		return nil, fmt.Errorf("docker ps on %s failed: %s", sshTarget, psErr)
	}
	parentID := parentOverride
	if parentID == "" {
		parentID = "host:" + sanitizeID(hostname)
	}

	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	for _, line := range strings.Split(sec["containers"], "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ct struct {
			Names  string `json:"Names"`
			Image  string `json:"Image"`
			State  string `json:"State"`
			Status string `json:"Status"`
			Ports  string `json:"Ports"`
		}
		if err := json.Unmarshal([]byte(line), &ct); err != nil || ct.Names == "" {
			continue
		}
		state := strings.ToLower(ct.State)
		if state != "running" && !includeStopped {
			continue
		}
		st := model.StatusHealthy
		if state != "running" {
			st = model.StatusStopped
		} else if strings.Contains(strings.ToLower(ct.Status), "unhealthy") {
			st = model.StatusDegraded
		}
		id := fmt.Sprintf("workload:docker:%s/%s", sanitizeID(hostname), sanitizeID(ct.Names))
		attrs := map[string]any{
			"runtime": "docker",
			"image":   ct.Image,
			"state":   ct.Status,
		}
		if ct.Ports != "" {
			attrs["ports"] = ct.Ports
		}
		frag.Entities = append(frag.Entities, model.Entity{
			ID:         id,
			Kind:       model.KindWorkload,
			Name:       ct.Names,
			Layer:      "platform",
			Status:     st,
			Attributes: attrs,
		})
		frag.Edges = append(frag.Edges, model.Edge{From: id, To: parentID, Kind: model.EdgeRunsOn})
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	return frag, nil
}
