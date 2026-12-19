package collector

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// ProxmoxCollector inspects a Proxmox VE host, its corosync quorum, VMs/LXCs, and storage via read-only SSH.
type ProxmoxCollector struct {
	name   string
	runner CmdRunner
}

func NewProxmoxCollector(name string, runner CmdRunner) *ProxmoxCollector {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &ProxmoxCollector{name: name, runner: runner}
}

func (c *ProxmoxCollector) Name() string { return c.name }

const proxmoxProbeScript = `
echo "===SEC:host==="
hostname
echo "===SEC:pveversion==="
pveversion 2>/dev/null || true
echo "===SEC:cpu==="
lscpu 2>/dev/null | grep -E "^(Model name|CPU\(s\)|Core\(s\)|Socket):" || true
echo "===SEC:mem==="
free -m 2>/dev/null | awk '/^Mem:/ {print $2}' || true
echo "===SEC:ip==="
ip -br a 2>/dev/null || true
echo "===SEC:pvecm==="
pvecm status 2>/dev/null || true
echo "===SEC:qm==="
qm list 2>/dev/null || true
echo "===SEC:qmcfg==="
for id in $(qm list 2>/dev/null | awk 'NR>1 {print $1}'); do
  echo ">>>VM:$id"
  qm config "$id" 2>/dev/null | grep -E "^(name|cores|memory|balloon|net[0-9]*|onboot|hostpci[0-9]*|scsi[0-9]*|ostype):" || true
done
echo "===SEC:pct==="
pct list 2>/dev/null || true
echo "===SEC:pctcfg==="
for id in $(pct list 2>/dev/null | awk 'NR>1 {print $1}'); do
  echo ">>>CT:$id"
  pct config "$id" 2>/dev/null | grep -E "^(hostname|cores|memory|net0|onboot|rootfs|unprivileged):" || true
done
echo "===SEC:pvesm==="
pvesm status 2>/dev/null || true
echo "===SEC:zpool==="
zpool list -H -o name,size,alloc,free,cap,health 2>/dev/null || true
echo "===SEC:smb==="
testparm -s 2>/dev/null | grep -E "^\[|path =|read only =" || true
`

func (c *ProxmoxCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	sshTarget := targetString(target, "ssh", "")
	if sshTarget == "" {
		return nil, fmt.Errorf("proxmox collector %q requires target.ssh", c.name)
	}
	includeStopped := targetBool(target, "include_stopped", false)
	clusterOverride := targetString(target, "cluster_name", "")

	raw, err := RunLocalOrSSH(ctx, c.runner, sshTarget, proxmoxProbeScript)
	if err != nil {
		return nil, err
	}
	sec := parseSections(raw)
	hostname := strings.TrimSpace(sec["host"])
	if hostname == "" {
		return nil, fmt.Errorf("proxmox probe on %s returned empty hostname", sshTarget)
	}
	hostID := "host:" + sanitizeID(hostname)

	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	hostAttrs := map[string]any{"hypervisor": "proxmox"}
	if pv := strings.TrimSpace(sec["pveversion"]); pv != "" {
		hostAttrs["pve_version"] = strings.Fields(pv)[0]
	}
	if memMB, err := strconv.Atoi(strings.TrimSpace(sec["mem"])); err == nil {
		hostAttrs["memory_mb"] = memMB
	}
	for _, line := range strings.Split(sec["cpu"], "\n") {
		if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
			k := strings.ToLower(strings.TrimSpace(parts[0]))
			v := strings.TrimSpace(parts[1])
			if k == "model name" {
				hostAttrs["cpu_model"] = v
			} else if k == "cpu(s)" {
				hostAttrs["cpus"] = v
			}
		}
	}
	var addrs []string
	for _, line := range strings.Split(sec["ip"], "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && (strings.HasPrefix(fields[0], "vmbr") || strings.HasPrefix(fields[0], "br")) {
			for _, f := range fields[2:] {
				if !strings.Contains(f, ":") {
					addrs = append(addrs, strings.Split(f, "/")[0])
				}
			}
		}
	}

	frag.Entities = append(frag.Entities, model.Entity{
		ID:         hostID,
		Kind:       model.KindHost,
		Name:       hostname,
		Layer:      "compute",
		Status:     model.StatusHealthy,
		Addresses:  addrs,
		Attributes: hostAttrs,
	})

	// Parse cluster quorum from pvecm status
	if pvecm := sec["pvecm"]; pvecm != "" {
		cName := clusterOverride
		var total, req int
		quorate := true
		for _, line := range strings.Split(pvecm, "\n") {
			l := strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(l, "Name:") && cName == "":
				cName = strings.TrimSpace(strings.TrimPrefix(l, "Name:"))
			case strings.HasPrefix(l, "Expected votes:"):
				total, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "Expected votes:")))
			case strings.HasPrefix(l, "Quorum:"):
				req, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "Quorum:")))
			case strings.HasPrefix(l, "Quorate:"):
				quorate = strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(l, "Quorate:")), "yes")
			}
		}
		if cName != "" {
			cid := "cluster:" + sanitizeID(cName)
			cStatus := model.StatusHealthy
			if !quorate {
				cStatus = model.StatusDegraded
			}
			var q *model.QuorumSpec
			if req > 0 {
				q = &model.QuorumSpec{Required: req, Total: total, Role: "corosync"}
			}
			frag.Entities = append(frag.Entities, model.Entity{
				ID:          cid,
				Kind:        model.KindCluster,
				Name:        cName,
				Layer:       "compute",
				Status:      cStatus,
				Criticality: model.CriticalityHigh,
				Quorum:      q,
			})
			frag.Edges = append(frag.Edges, model.Edge{From: hostID, To: cid, Kind: model.EdgeMemberOf})
		}
	}

	// Parse VM configs
	vmConfigs := parseKeyedBlocks(sec["qmcfg"], ">>>VM:")
	for _, line := range strings.Split(sec["qm"], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] == "VMID" {
			continue
		}
		vmid, name, state := fields[0], fields[1], strings.ToLower(fields[2])
		if state != "running" && !includeStopped {
			continue
		}
		st := model.StatusHealthy
		if state != "running" {
			st = model.StatusStopped
		}
		attrs := map[string]any{"vmid": vmid, "type": "qemu", "hypervisor": hostname}
		for k, v := range vmConfigs[vmid] {
			switch k {
			case "cores", "memory", "balloon", "onboot", "hostpci0", "scsi0", "scsi1", "net0":
				attrs[k] = v
			}
		}
		vmID := "compute:" + sanitizeID(name)
		frag.Entities = append(frag.Entities, model.Entity{
			ID:         vmID,
			Kind:       model.KindCompute,
			Name:       name,
			Layer:      "compute",
			Status:     st,
			Attributes: attrs,
		})
		frag.Edges = append(frag.Edges, model.Edge{From: hostID, To: vmID, Kind: model.EdgeHosts})
	}

	// Parse LXC CT configs
	ctConfigs := parseKeyedBlocks(sec["pctcfg"], ">>>CT:")
	for _, line := range strings.Split(sec["pct"], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] == "VMID" {
			continue
		}
		vmid, state := fields[0], strings.ToLower(fields[1])
		name := fields[len(fields)-1]
		if state != "running" && !includeStopped {
			continue
		}
		st := model.StatusHealthy
		if state != "running" {
			st = model.StatusStopped
		}
		attrs := map[string]any{"vmid": vmid, "type": "lxc", "hypervisor": hostname}
		for k, v := range ctConfigs[vmid] {
			switch k {
			case "cores", "memory", "onboot", "rootfs", "net0", "unprivileged":
				attrs[k] = v
			}
		}
		ctID := "compute:" + sanitizeID(name)
		frag.Entities = append(frag.Entities, model.Entity{
			ID:         ctID,
			Kind:       model.KindCompute,
			Name:       name,
			Layer:      "compute",
			Status:     st,
			Attributes: attrs,
		})
		frag.Edges = append(frag.Edges, model.Edge{From: hostID, To: ctID, Kind: model.EdgeHosts})
	}

	// Parse local ZFS pools on Proxmox host
	for _, line := range strings.Split(sec["zpool"], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		pool, size, alloc, free, capStr, health := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]
		st := model.StatusHealthy
		if !strings.EqualFold(health, "ONLINE") {
			st = model.StatusDegraded
		}
		poolID := fmt.Sprintf("storage:%s/%s", sanitizeID(hostname), sanitizeID(pool))
		frag.Entities = append(frag.Entities, model.Entity{
			ID:     poolID,
			Kind:   model.KindStorage,
			Name:   pool,
			Layer:  "data",
			Status: st,
			Attributes: map[string]any{
				"type":   "zfs",
				"size":   size,
				"alloc":  alloc,
				"free":   free,
				"cap":    capStr,
				"health": health,
			},
		})
		frag.Edges = append(frag.Edges, model.Edge{From: hostID, To: poolID, Kind: model.EdgeHosts})
	}

	// Parse Samba shares exported directly by the Proxmox host (skip built-in printer/home shares)
	if smbRaw := sec["smb"]; smbRaw != "" {
		var curShare, curPath string
		flushShare := func() {
			if curShare == "" || curPath == "" {
				return
			}
			lower := strings.ToLower(curShare)
			if lower == "global" || lower == "homes" || lower == "printers" || lower == "print$" {
				return
			}
			shareID := fmt.Sprintf("storage:%s/smb-%s", sanitizeID(hostname), sanitizeID(curShare))
			frag.Entities = append(frag.Entities, model.Entity{
				ID:     shareID,
				Kind:   model.KindStorage,
				Name:   fmt.Sprintf("Samba [%s]", curShare),
				Layer:  "data",
				Status: model.StatusHealthy,
				Attributes: map[string]any{
					"type":  "smb-share",
					"share": curShare,
					"path":  curPath,
				},
			})
			frag.Edges = append(frag.Edges, model.Edge{From: hostID, To: shareID, Kind: model.EdgeHosts})
		}
		for _, line := range strings.Split(smbRaw, "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
				flushShare()
				curShare = strings.TrimSuffix(strings.TrimPrefix(t, "["), "]")
				curPath = ""
			} else if strings.HasPrefix(t, "path =") {
				curPath = strings.TrimSpace(strings.TrimPrefix(t, "path ="))
			}
		}
		flushShare()
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	return frag, nil
}

func parseKeyedBlocks(raw, prefix string) map[string]map[string]string {
	out := make(map[string]map[string]string)
	var cur string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			cur = strings.TrimPrefix(line, prefix)
			out[cur] = make(map[string]string)
			continue
		}
		if cur == "" {
			continue
		}
		if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
			out[cur][strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return out
}
