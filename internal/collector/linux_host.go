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

// LinuxHostCollector gathers host specs, ZFS pools, systemd units, and mount health locally or via SSH.
type LinuxHostCollector struct {
	name   string
	runner CmdRunner
}

func NewLinuxHostCollector(name string, runner CmdRunner) *LinuxHostCollector {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &LinuxHostCollector{name: name, runner: runner}
}

func (c *LinuxHostCollector) Name() string { return c.name }

func (c *LinuxHostCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	sshTarget := targetString(target, "ssh", "local")
	services := targetStringSlice(target, "services")
	mounts := targetStringSlice(target, "mounts")
	entityIDOverride := targetString(target, "entity_id", "")
	entityKindStr := targetString(target, "entity_kind", "host")
	entityKind := model.EntityKind(entityKindStr)
	if !entityKind.IsValid() {
		entityKind = model.KindHost
	}

	var script strings.Builder
	script.WriteString(`
echo "===SEC:host==="
hostname
echo "===SEC:os==="
grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || true
echo "===SEC:kernel==="
uname -r 2>/dev/null || true
echo "===SEC:cpu==="
lscpu 2>/dev/null | grep -E "^(Model name|CPU\(s\)):" || true
echo "===SEC:mem==="
free -m 2>/dev/null | awk '/^Mem:/ {print $2}' || true
echo "===SEC:ip==="
ip -br a 2>/dev/null || true
echo "===SEC:zpool==="
zpool list -H -o name,size,alloc,free,cap,health 2>/dev/null || true
echo "===SEC:zfs==="
zfs list -H -o name,used,avail,mountpoint 2>/dev/null || true
echo "===SEC:services==="
`)
	for _, svc := range services {
		safe := sanitizeUnit(svc)
		if safe == "" {
			continue
		}
		script.WriteString(fmt.Sprintf("echo \"%s=$(systemctl is-active %s 2>/dev/null || echo inactive)\"\n", safe, safe))
	}
	script.WriteString("echo \"===SEC:mounts===\"\n")
	for _, mnt := range mounts {
		safeMount := sanitizeMountPath(mnt)
		if safeMount == "" {
			continue
		}
		script.WriteString(fmt.Sprintf("echo '%s='\"$(findmnt -rn -o SOURCE,FSTYPE '%s' 2>/dev/null || echo MISSING)\"\n", safeMount, safeMount))
	}

	raw, err := RunLocalOrSSH(ctx, c.runner, sshTarget, script.String())
	if err != nil {
		return nil, err
	}
	sec := parseSections(raw)
	hostname := strings.TrimSpace(sec["host"])
	if hostname == "" {
		return nil, fmt.Errorf("linux-host probe on %s returned empty hostname", sshTarget)
	}
	hostID := entityIDOverride
	if hostID == "" {
		hostID = string(entityKind) + ":" + sanitizeID(hostname)
	}

	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	attrs := map[string]any{}
	if osName := strings.TrimSpace(sec["os"]); osName != "" {
		attrs["os"] = osName
	}
	if kern := strings.TrimSpace(sec["kernel"]); kern != "" {
		attrs["kernel"] = kern
	}
	if memMB, err := strconv.Atoi(strings.TrimSpace(sec["mem"])); err == nil {
		attrs["memory_mb"] = memMB
	}
	for _, line := range strings.Split(sec["cpu"], "\n") {
		if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
			k := strings.ToLower(strings.TrimSpace(parts[0]))
			v := strings.TrimSpace(parts[1])
			if k == "model name" {
				attrs["cpu_model"] = v
			} else if k == "cpu(s)" {
				attrs["cpus"] = v
			}
		}
	}

	var addrs []string
	for _, line := range strings.Split(sec["ip"], "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		ifName := fields[0]
		if ifName == "lo" || strings.HasPrefix(ifName, "docker") || strings.HasPrefix(ifName, "br-") || strings.HasPrefix(ifName, "veth") || strings.HasPrefix(ifName, "vnet") {
			continue
		}
		for _, f := range fields[2:] {
			if !strings.Contains(f, ":") {
				addrs = append(addrs, strings.Split(f, "/")[0])
			}
		}
	}

	hostStatus := model.StatusHealthy
	// Check mounts
	for _, line := range strings.Split(sec["mounts"], "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[1]) == "MISSING" {
			hostStatus = model.StatusDegraded
			attrs["missing_mount_"+sanitizeID(parts[0])] = true
		}
	}

	layer := "compute"
	if entityKind == model.KindHost && strings.TrimSpace(sec["zpool"]) != "" {
		layer = "data"
	}
	frag.Entities = append(frag.Entities, model.Entity{
		ID:         hostID,
		Kind:       entityKind,
		Name:       hostname,
		Layer:      layer,
		Status:     hostStatus,
		Addresses:  addrs,
		Attributes: attrs,
	})

	// ZFS pools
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
			ID:          poolID,
			Kind:        model.KindStorage,
			Name:        pool,
			Layer:       "data",
			Status:      st,
			Criticality: model.CriticalityCritical,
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

	// Systemd services
	for _, line := range strings.Split(sec["services"], "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		svc, state := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		st := model.StatusHealthy
		if state != "active" {
			st = model.StatusDown
		}
		svcID := fmt.Sprintf("workload:systemd:%s/%s", sanitizeID(hostname), sanitizeID(svc))
		frag.Entities = append(frag.Entities, model.Entity{
			ID:         svcID,
			Kind:       model.KindWorkload,
			Name:       svc,
			Layer:      "platform",
			Status:     st,
			Attributes: map[string]any{"manager": "systemd", "host": hostname, "state": state},
		})
		frag.Edges = append(frag.Edges, model.Edge{From: svcID, To: hostID, Kind: model.EdgeRunsOn})
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	return frag, nil
}

func sanitizeUnit(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '@' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeMountPath(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
		return ""
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '/' || r == '-' || r == '_' || r == '.' || r == '+') {
			return ""
		}
	}
	return s
}
