package collector

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// LibvirtCollector discovers KVM/QEMU virtual machines hosted by libvirt locally or over SSH.
type LibvirtCollector struct {
	name   string
	runner CmdRunner
}

func NewLibvirtCollector(name string, runner CmdRunner) *LibvirtCollector {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &LibvirtCollector{name: name, runner: runner}
}

func (c *LibvirtCollector) Name() string { return c.name }

const libvirtProbeScript = `
echo "===SEC:host==="
hostname
if ! command -v virsh >/dev/null 2>&1; then
  echo "===SEC:err==="
  echo "virsh binary not found"
else
  echo "===SEC:vms==="
  virsh -c qemu:///system list --all --name 2>/dev/null || true
  echo "===SEC:details==="
  virsh -c qemu:///system list --all --name 2>/dev/null | while IFS= read -r vm; do
    [ -z "$vm" ] && continue
    echo ">>>VM:$vm"
    virsh -c qemu:///system dominfo "$vm" 2>/dev/null | grep -E "^(State|CPU\(s\)|Max memory|Autostart):" || true
    virsh -c qemu:///system domiflist "$vm" 2>/dev/null | awk 'NR>2 && NF>=5 {print "iface: " $3 " mac=" $5}' || true
    virsh -c qemu:///system domblklist "$vm" 2>/dev/null | awk 'NR>2 && NF>=2 {print "disk: " $1 "=" $2}' || true
  done
fi
`

func (c *LibvirtCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	sshTarget := targetString(target, "ssh", "local")
	hostOverride := targetString(target, "host_id", "")
	includeStopped := targetBool(target, "include_stopped", false)

	raw, err := RunLocalOrSSH(ctx, c.runner, sshTarget, libvirtProbeScript)
	if err != nil {
		return nil, err
	}
	sec := parseSections(raw)
	hostname := strings.TrimSpace(sec["host"])
	if hostname == "" {
		return nil, fmt.Errorf("libvirt probe on %s returned empty hostname", sshTarget)
	}
	if errMsg := strings.TrimSpace(sec["err"]); errMsg != "" {
		return nil, fmt.Errorf("libvirt probe on %s: %s", sshTarget, errMsg)
	}
	hostID := hostOverride
	if hostID == "" {
		hostID = "host:" + sanitizeID(hostname)
	}

	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	blocks := parseKeyedBlocksMulti(sec["details"], ">>>VM:")
	for _, vmName := range strings.Split(sec["vms"], "\n") {
		vmName = strings.TrimSpace(vmName)
		if vmName == "" {
			continue
		}
		info := blocks[vmName]
		state := ""
		if vals := info["State"]; len(vals) > 0 {
			state = strings.ToLower(vals[0])
		}
		if state != "running" && !includeStopped {
			continue
		}
		st := model.StatusHealthy
		if state != "running" {
			st = model.StatusStopped
		}
		attrs := map[string]any{
			"type":       "libvirt-kvm",
			"hypervisor": hostname,
		}
		for _, k := range []string{"CPU(s)", "Max memory", "Autostart"} {
			if vals := info[k]; len(vals) > 0 && vals[0] != "" {
				attrs[sanitizeID(k)] = vals[0]
			}
		}
		for _, k := range []string{"iface", "disk"} {
			if vals := info[k]; len(vals) == 1 {
				attrs[sanitizeID(k)] = vals[0]
			} else if len(vals) > 1 {
				attrs[sanitizeID(k)+"s"] = vals
				attrs[sanitizeID(k)] = strings.Join(vals, ", ")
			}
		}
		vmID := "compute:" + sanitizeID(vmName)
		frag.Entities = append(frag.Entities, model.Entity{
			ID:         vmID,
			Kind:       model.KindCompute,
			Name:       vmName,
			Layer:      "compute",
			Status:     st,
			Attributes: attrs,
		})
		frag.Edges = append(frag.Edges, model.Edge{From: hostID, To: vmID, Kind: model.EdgeHosts})
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	return frag, nil
}

func parseKeyedBlocksMulti(raw, prefix string) map[string]map[string][]string {
	out := make(map[string]map[string][]string)
	var cur string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			cur = strings.TrimPrefix(line, prefix)
			out[cur] = make(map[string][]string)
			continue
		}
		if cur == "" {
			continue
		}
		if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			if v != "" {
				out[cur][k] = append(out[cur][k], v)
			}
		}
	}
	return out
}
