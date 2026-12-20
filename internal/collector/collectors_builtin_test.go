package collector

import (
	"context"
	"strings"
	"testing"

	"github.com/eruallhigh/ithildin/internal/model"
)

type mockRunner struct {
	fn func(name string, args ...string) ([]byte, error)
}

func (m mockRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return m.fn(name, args...)
}

func TestKubernetesCollector(t *testing.T) {
	r := mockRunner{fn: func(name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "get nodes"):
			return []byte(`{"items":[
				{"metadata":{"name":"n1","labels":{"node-role.kubernetes.io/control-plane":"true"}},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.1"}],"capacity":{"cpu":"4","memory":"8Gi"},"nodeInfo":{"kubeletVersion":"v1.36.0"},"conditions":[{"type":"Ready","status":"True"}]}},
				{"metadata":{"name":"n2","labels":{"node-role.kubernetes.io/worker":"true"}},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.2"}],"capacity":{"cpu":"4","memory":"8Gi"},"nodeInfo":{"kubeletVersion":"v1.36.0"},"conditions":[{"type":"Ready","status":"True"}]}}
			]}`), nil
		case strings.Contains(joined, "get pods"):
			return []byte(`{"items":[{"metadata":{"name":"web-abc-123","namespace":"app","ownerReferences":[{"kind":"ReplicaSet","name":"web-abc"}]},"spec":{"nodeName":"n2"},"status":{"phase":"Running"}}]}`), nil
		case strings.Contains(joined, "get deployments"):
			return []byte(`{"items":[{"metadata":{"name":"web","namespace":"app"},"spec":{"replicas":1,"template":{"spec":{"containers":[{"image":"nginx:1"}]}}},"status":{"readyReplicas":1}}]}`), nil
		case strings.Contains(joined, "get clusters.postgresql.cnpg.io"):
			return []byte(`{"items":[{"metadata":{"name":"pg","namespace":"db"},"spec":{"instances":2},"status":{"phase":"Cluster in healthy state","readyInstances":2,"currentPrimary":"pg-1"}}]}`), nil
		case strings.Contains(joined, "get lease"):
			return []byte(`{"spec":{"holderIdentity":"n1"}}`), nil
		default:
			return []byte(`{"items":[]}`), nil
		}
	}}

	col := NewKubernetesCollector("k8s", r)
	frag, err := col.Collect(context.Background(), map[string]any{
		"cluster_name": "prod",
		"vip_lease":    "kube-system/vip-lock",
		"vip_id":       "vip:main",
	})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("invalid fragment: %v", errs)
	}
	found := func(id string) bool {
		for _, e := range frag.Entities {
			if e.ID == id {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"cluster:prod", "compute:n1", "compute:n2", "workload:app/web", "database:db/pg", "vip:main"} {
		if !found(want) {
			t.Errorf("expected entity %q in fragment", want)
		}
	}
}

func TestKubernetesIngressHTTPRouteAndPVCMounts(t *testing.T) {
	r := mockRunner{fn: func(name string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "get nodes"):
			return []byte(`{"items":[
				{"metadata":{"name":"n1","labels":{"node-role.kubernetes.io/control-plane":"true"}},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.1"}],"conditions":[{"type":"Ready","status":"True"}]}}
			]}`), nil
		case strings.Contains(joined, "get deployments"):
			return []byte(`{"items":[
				{
					"metadata":{"name":"web","namespace":"app"},
					"spec":{
						"replicas":2,
						"template":{
							"metadata":{"labels":{"app":"web","tier":"frontend"}},
							"spec":{
								"containers":[{"image":"nginx:1"}],
								"volumes":[{"name":"data","persistentVolumeClaim":{"claimName":"web-data"}}]
							}
						}
					},
					"status":{"readyReplicas":2}
				},
				{
					"metadata":{"name":"api","namespace":"app"},
					"spec":{
						"replicas":1,
						"template":{
							"metadata":{"labels":{"app":"api"}},
							"spec":{"containers":[{"image":"api:1"}]}
						}
					},
					"status":{"readyReplicas":1}
				}
			]}`), nil
		case strings.Contains(joined, "get pv"):
			return []byte(`{"items":[
				{"metadata":{"name":"pv-web-data"},"spec":{"capacity":{"storage":"20Gi"},"storageClassName":"smb","claimRef":{"namespace":"app","name":"web-data"}},"status":{"phase":"Bound"}}
			]}`), nil
		case strings.Contains(joined, "get services"):
			return []byte(`{"items":[
				{"metadata":{"name":"web-svc","namespace":"app"},"spec":{"selector":{"app":"web"}}},
				{"metadata":{"name":"api-svc","namespace":"app"},"spec":{"selector":{"app":"api"}}}
			]}`), nil
		case strings.Contains(joined, "get ingresses"):
			return []byte(`{"items":[
				{
					"metadata":{"name":"web-ing","namespace":"app"},
					"spec":{
						"ingressClassName":"nginx",
						"rules":[{"host":"app.example.com","http":{"paths":[{"path":"/","backend":{"service":{"name":"web-svc"}}}]}}]
					}
				}
			]}`), nil
		case strings.Contains(joined, "get httproutes.gateway.networking.k8s.io"):
			return []byte(`{"items":[
				{
					"metadata":{"name":"api-route","namespace":"app"},
					"spec":{
						"hostnames":["api.example.com"],
						"rules":[{"backendRefs":[{"name":"api-svc"}]}]
					}
				}
			]}`), nil
		case strings.Contains(joined, "get lease"):
			return []byte(`{"spec":{"holderIdentity":"n1"}}`), nil
		default:
			return []byte(`{"items":[]}`), nil
		}
	}}

	col := NewKubernetesCollector("k8s", r)
	frag, err := col.Collect(context.Background(), map[string]any{
		"cluster_name": "prod",
		"vip_lease":    "kube-system/vip-lock",
		"vip_id":       "vip:main",
	})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("invalid fragment: %v", errs)
	}
	hasEntity := func(id string) bool {
		for _, e := range frag.Entities {
			if e.ID == id {
				return true
			}
		}
		return false
	}
	hasEdge := func(from string, typ model.EdgeKind, to string) bool {
		for _, e := range frag.Edges {
			if e.From == from && e.Kind == typ && e.To == to {
				return true
			}
		}
		return false
	}
	for _, id := range []string{"route:app.example.com", "route:api.example.com", "storage:k8s/pv-web-data"} {
		if !hasEntity(id) {
			t.Errorf("expected entity %q, got %+v", id, frag.Entities)
		}
	}
	wantEdges := []model.Edge{
		{From: "workload:app/web", Kind: model.EdgeMounts, To: "storage:k8s/pv-web-data"},
		{From: "route:app.example.com", Kind: model.EdgeRoutesTo, To: "workload:app/web"},
		{From: "route:app.example.com", Kind: model.EdgeRoutesTo, To: "vip:main"},
		{From: "route:api.example.com", Kind: model.EdgeRoutesTo, To: "workload:app/api"},
		{From: "route:api.example.com", Kind: model.EdgeRoutesTo, To: "vip:main"},
	}
	for _, w := range wantEdges {
		if !hasEdge(w.From, w.Kind, w.To) {
			t.Errorf("expected edge %s -[%s]-> %s; got edges: %+v", w.From, w.Kind, w.To, frag.Edges)
		}
	}
}

func TestProxmoxCollector(t *testing.T) {
	out := `===SEC:host===
hv1
===SEC:pveversion===
pve-manager/9.0.0
===SEC:cpu===
Model name: Test CPU
CPU(s): 8
===SEC:mem===
32768
===SEC:ip===
vmbr0 UP 10.10.0.10/24
===SEC:pvecm===
Name: mycluster
Quorate: Yes
Expected votes: 3
Quorum: 2
===SEC:qm===
VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID
100 app running 4096 64 1234
101 old stopped 2048 32 0
===SEC:qmcfg===
>>>VM:100
cores: 4
memory: 4096
===SEC:pct===
VMID Status Lock Name
200 running backup
===SEC:pctcfg===
>>>CT:200
cores: 2
===SEC:zpool===
tank 1T 100G 900G 10% ONLINE
===SEC:smb===
[global]
[homes]
[SHARED]
	path = /mnt/shared
`
	col := NewProxmoxCollector("pve", mockRunner{fn: func(_ string, _ ...string) ([]byte, error) {
		return []byte(out), nil
	}})
	frag, err := col.Collect(context.Background(), map[string]any{"ssh": "root@10.10.0.10"})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if errs := model.ValidateFragment(frag); len(errs) != 0 {
		t.Fatalf("invalid fragment: %v", errs)
	}
	if len(frag.Entities) != 6 { // host:hv1, cluster:mycluster, compute:app, compute:backup, storage:hv1/tank, storage:hv1/smb-shared
		t.Fatalf("expected 6 entities, got %d: %+v", len(frag.Entities), frag.Entities)
	}
}

func TestLibvirtLinuxDockerCollectors(t *testing.T) {
	lvOut := `===SEC:host===
devbox
===SEC:vms===
worker-1
===SEC:details===
>>>VM:worker-1
State: running
CPU(s): 4
Max memory: 8388608 KiB
Autostart: enable
`
	lvFrag, err := NewLibvirtCollector("lv", mockRunner{fn: func(_ string, _ ...string) ([]byte, error) {
		return []byte(lvOut), nil
	}}).Collect(context.Background(), map[string]any{"ssh": "local"})
	if err != nil || len(lvFrag.Entities) != 1 || lvFrag.Entities[0].ID != "compute:worker-1" {
		t.Fatalf("libvirt unexpected result: err=%v frag=%+v", err, lvFrag)
	}

	lhOut := `===SEC:host===
nasbox
===SEC:os===
Debian 13
===SEC:kernel===
6.12
===SEC:cpu===
CPU(s): 8
===SEC:mem===
16384
===SEC:ip===
br0 UP 10.10.0.20/24
===SEC:zpool===
tank 10T 2T 8T 20% ONLINE
===SEC:services===
smbd=active
===SEC:mounts===
/data=/dev/sda1 ext4
`
	lhFrag, err := NewLinuxHostCollector("lh", mockRunner{fn: func(_ string, _ ...string) ([]byte, error) {
		return []byte(lhOut), nil
	}}).Collect(context.Background(), map[string]any{"ssh": "user@10.10.0.20", "services": []string{"smbd"}, "mounts": []string{"/data"}})
	if err != nil || len(lhFrag.Entities) != 3 {
		t.Fatalf("linux-host unexpected result: err=%v frag=%+v", err, lhFrag)
	}

	dkOut := `===SEC:host===
media
===SEC:containers===
{"Names":"app1","Image":"example/app:1","State":"running","Status":"Up 2 hours","Ports":"0.0.0.0:8080->8080/tcp"}
`
	dkFrag, err := NewDockerCollector("dk", mockRunner{fn: func(_ string, _ ...string) ([]byte, error) {
		return []byte(dkOut), nil
	}}).Collect(context.Background(), map[string]any{"ssh": "local", "parent_id": "compute:media"})
	if err != nil || len(dkFrag.Entities) != 1 || dkFrag.Entities[0].ID != "workload:docker:media/app1" {
		t.Fatalf("docker unexpected result: err=%v frag=%+v", err, dkFrag)
	}
}

func TestLinuxHostRejectsUnsafeMountPaths(t *testing.T) {
	if sanitizeMountPath("/raid2") != "/raid2" {
		t.Fatal("expected /raid2 to be accepted")
	}
	for _, bad := range []string{"/data; rm -rf /", "/data$(id)", "/a/../b", "relative/path", "/a'b"} {
		if got := sanitizeMountPath(bad); got != "" {
			t.Fatalf("expected unsafe mount path %q to be rejected, got %q", bad, got)
		}
	}
	var capturedScript string
	_, err := NewLinuxHostCollector("lh", mockRunner{fn: func(_ string, args ...string) ([]byte, error) {
		capturedScript = strings.Join(args, " ")
		return []byte("===SEC:host===\nbox\n"), nil
	}}).Collect(context.Background(), map[string]any{
		"ssh":    "local",
		"mounts": []string{"/safe", "/evil; rm -rf /"},
	})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	if strings.Contains(capturedScript, "rm -rf") {
		t.Fatalf("unsafe mount path leaked into generated script:\n%s", capturedScript)
	}
	if !strings.Contains(capturedScript, "'/safe'") {
		t.Fatalf("expected quoted /safe mount check in script:\n%s", capturedScript)
	}
}

func TestCollectorEdgeCases(t *testing.T) {
	// Single-pool linux-host must get layer "data".
	lhOut := "===SEC:host===\nnas\n===SEC:zpool===\ntank\t10T\t5T\t5T\t50%\tONLINE\n===SEC:services===\n===SEC:mounts===\n"
	lhFrag, err := NewLinuxHostCollector("lh", mockRunner{fn: func(_ string, _ ...string) ([]byte, error) {
		return []byte(lhOut), nil
	}}).Collect(context.Background(), nil)
	if err != nil || lhFrag.Entities[0].Layer != "data" {
		t.Fatalf("expected single-pool host layer=data, got err=%v layer=%q", err, lhFrag.Entities[0].Layer)
	}

	// Libvirt must preserve multiple disks and interfaces.
	lvOut := "===SEC:host===\nhv\n===SEC:vms===\nvm1\n===SEC:details===\n>>>VM:vm1\nState: running\ndisk: vda=/a.qcow2\ndisk: vdb=/b.qcow2\niface: br0 mac=aa\niface: br1 mac=bb\n"
	lvFrag, err := NewLibvirtCollector("lv", mockRunner{fn: func(_ string, _ ...string) ([]byte, error) {
		return []byte(lvOut), nil
	}}).Collect(context.Background(), nil)
	if err != nil || len(lvFrag.Entities) != 1 {
		t.Fatalf("libvirt failed: err=%v frag=%+v", err, lvFrag)
	}
	diskStr, _ := lvFrag.Entities[0].Attributes["disk"].(string)
	if !strings.Contains(diskStr, "vda=/a.qcow2") || !strings.Contains(diskStr, "vdb=/b.qcow2") {
		t.Fatalf("expected both disks preserved, got %v", lvFrag.Entities[0].Attributes)
	}
	if !strings.Contains(proxmoxProbeScript, "hostpci[0-9]*") {
		t.Fatal("expected proxmoxProbeScript to match hostpci0:")
	}
}

func TestKubernetesCNPGUsesInstanceNames(t *testing.T) {
	frag, err := NewKubernetesCollector("k8s", mockRunner{fn: func(_ string, args ...string) ([]byte, error) {
		res := strings.Join(args, " ")
		switch {
		case strings.Contains(res, "nodes"):
			return []byte(`{"items":[{"metadata":{"name":"n1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}`), nil
		case strings.Contains(res, "pods"):
			return []byte(`{"items":[{"metadata":{"name":"pg-1","namespace":"db"},"spec":{"nodeName":"n1"},"status":{"phase":"Running"}},{"metadata":{"name":"pg-3","namespace":"db"},"spec":{"nodeName":"n1"},"status":{"phase":"Running"}}]}`), nil
		case strings.Contains(res, "clusters.postgresql.cnpg.io"):
			return []byte(`{"items":[{"metadata":{"name":"pg","namespace":"db"},"spec":{"instances":2},"status":{"phase":"Cluster in healthy state","readyInstances":2,"currentPrimary":"pg-3","instanceNames":["pg-1","pg-3"]}}]}`), nil
		default:
			return []byte(`{"items":[]}`), nil
		}
	}}).Collect(context.Background(), map[string]any{"cluster_name": "k8s"})
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	found1, found3 := false, false
	for _, e := range frag.Entities {
		if e.ID == "database:db/pg-1" {
			found1 = true
		}
		if e.ID == "database:db/pg-3" {
			found3 = true
		}
	}
	if !found1 || !found3 {
		t.Fatalf("expected non-contiguous CNPG instances pg-1 and pg-3, got %+v", frag.Entities)
	}
}

func TestRunLocalOrSSHRejectsDashAndPassesSeparator(t *testing.T) {
	_, err := RunLocalOrSSH(context.Background(), mockRunner{}, "-oProxyCommand=id", "hostname")
	if err == nil {
		t.Fatal("expected ssh target starting with '-' to be rejected")
	}
	var gotArgs []string
	_, err = RunLocalOrSSH(context.Background(), mockRunner{fn: func(_ string, args ...string) ([]byte, error) {
		gotArgs = append([]string(nil), args...)
		return []byte("ok"), nil
	}}, "user@10.0.0.10", "hostname")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	sepIdx := -1
	for i, a := range gotArgs {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 || sepIdx+1 >= len(gotArgs) || gotArgs[sepIdx+1] != "user@10.0.0.10" {
		t.Fatalf("expected '--' immediately before ssh target, got args=%v", gotArgs)
	}
}
