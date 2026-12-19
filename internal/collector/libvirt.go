package collector

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/mikel/ithildin/internal/model"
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
echo "===SEC:vms==="
virsh -c qemu:///system list --all --name 2>/dev/null || true
echo "===SEC:details==="
for vm in $(virsh -c qemu:///system list --all --name 2>/dev/null); do
  [ -z "$vm" ] && continue
  echo ">>>VM:$vm"
  virsh -c qemu:///system dominfo "$vm" 2>/dev/null | grep -E "^(State|CPU\(s\)|Max memory|Autostart):" || true
  virsh -c qemu:///system domiflist "$vm" 2>/dev/null | awk 'NR>2 && NF>=5 {print "iface: " $3 " mac=" $5}' || true
  virsh -c qemu:///system domblklist "$vm" 2>/dev/null | awk 'NR>2 && NF>=2 {print "disk: " $1 "=" $2}' || true
done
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
	hostID := hostOverride
	if hostID == "" {
		hostID = "host:" + sanitizeID(hostname)
	}

	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	blocks := parseKeyedBlocks(sec["details"], ">>>VM:")
	for _, vmName := range strings.Split(sec["vms"], "\n") {
		vmName = strings.TrimSpace(vmName)
		if vmName == "" {
			continue
		}
		info := blocks[vmName]
		state := strings.ToLower(info["State"])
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
		for _, k := range []string{"CPU(s)", "Max memory", "Autostart", "iface", "disk"} {
			if v := info[k]; v != "" {
				attrs[sanitizeID(k)] = v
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
