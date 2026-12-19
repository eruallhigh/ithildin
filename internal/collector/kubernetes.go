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

// KubernetesCollector discovers live cluster topology via read-only kubectl JSON queries.
type KubernetesCollector struct {
	name   string
	runner CmdRunner
}

func NewKubernetesCollector(name string, runner CmdRunner) *KubernetesCollector {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &KubernetesCollector{name: name, runner: runner}
}

func (c *KubernetesCollector) Name() string { return c.name }

func (c *KubernetesCollector) baseArgs(target map[string]any) []string {
	var args []string
	if kc := targetString(target, "kubeconfig", ""); kc != "" {
		args = append(args, "--kubeconfig", kc)
	}
	if ctxName := targetString(target, "context", ""); ctxName != "" {
		args = append(args, "--context", ctxName)
	}
	return args
}

func (c *KubernetesCollector) kubectlJSON(ctx context.Context, base []string, resArgs ...string) ([]byte, error) {
	args := append(append([]string(nil), base...), "get")
	args = append(args, resArgs...)
	args = append(args, "-o", "json")
	return c.runner.Run(ctx, "kubectl", args...)
}

func (c *KubernetesCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	clusterName := targetString(target, "cluster_name", "k8s")
	clusterID := "cluster:" + sanitizeID(clusterName)
	vipLease := targetString(target, "vip_lease", "")
	vipID := targetString(target, "vip_id", "vip:"+sanitizeID(clusterName)+"-ingress")
	nsAllow := make(map[string]bool)
	for _, ns := range targetStringSlice(target, "namespaces") {
		nsAllow[ns] = true
	}
	inScope := func(ns string) bool {
		return len(nsAllow) == 0 || nsAllow[ns]
	}

	base := c.baseArgs(target)
	frag := &model.GraphFragment{
		Collector:   c.name,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	// 1. Nodes
	nodesRaw, err := c.kubectlJSON(ctx, base, "nodes")
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	var nodeList struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Taints []struct {
					Key    string `json:"key"`
					Value  string `json:"value"`
					Effect string `json:"effect"`
				} `json:"taints"`
			} `json:"spec"`
			Status struct {
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
				Capacity map[string]string `json:"capacity"`
				NodeInfo struct {
					KubeletVersion string `json:"kubeletVersion"`
					OSImage        string `json:"osImage"`
				} `json:"nodeInfo"`
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(nodesRaw, &nodeList); err != nil {
		return nil, fmt.Errorf("parse nodes: %w", err)
	}

	cpCount := 0
	allNodesReady := true
	for _, n := range nodeList.Items {
		nodeID := "compute:" + sanitizeID(n.Metadata.Name)
		ready := false
		for _, cond := range n.Status.Conditions {
			if cond.Type == "Ready" && cond.Status == "True" {
				ready = true
			}
		}
		status := model.StatusHealthy
		if !ready {
			status = model.StatusDown
			allNodesReady = false
		}
		var addrs []string
		for _, a := range n.Status.Addresses {
			if a.Type == "InternalIP" && a.Address != "" {
				addrs = append(addrs, a.Address)
			}
		}
		isCP := n.Metadata.Labels["node-role.kubernetes.io/control-plane"] == "true" ||
			n.Metadata.Labels["node-role.kubernetes.io/etcd"] == "true" ||
			n.Metadata.Labels["node-role.kubernetes.io/master"] == "true"
		if isCP {
			cpCount++
		}
		role := "worker"
		if isCP {
			role = "control-plane"
		}
		attrs := map[string]any{
			"role":            role,
			"kubelet_version": n.Status.NodeInfo.KubeletVersion,
			"os":              n.Status.NodeInfo.OSImage,
			"cpu":             n.Status.Capacity["cpu"],
			"memory":          n.Status.Capacity["memory"],
		}
		if len(n.Spec.Taints) > 0 {
			var ts []string
			for _, t := range n.Spec.Taints {
				ts = append(ts, fmt.Sprintf("%s=%s:%s", t.Key, t.Value, t.Effect))
			}
			attrs["taints"] = strings.Join(ts, ", ")
		}
		frag.Entities = append(frag.Entities, model.Entity{
			ID:         nodeID,
			Kind:       model.KindCompute,
			Name:       n.Metadata.Name,
			Layer:      "compute",
			Status:     status,
			Addresses:  addrs,
			Attributes: attrs,
		})
		edgeCrit := model.EdgeCriticalitySoft
		if isCP {
			edgeCrit = model.EdgeCriticalityHard
		}
		frag.Edges = append(frag.Edges, model.Edge{
			From:        nodeID,
			To:          clusterID,
			Kind:        model.EdgeMemberOf,
			Criticality: edgeCrit,
			Attributes:  map[string]any{"voting": isCP},
		})
	}

	clusterStatus := model.StatusHealthy
	if !allNodesReady {
		clusterStatus = model.StatusDegraded
	}
	var q *model.QuorumSpec
	if cpCount > 0 {
		q = &model.QuorumSpec{Required: (cpCount / 2) + 1, Total: cpCount, Role: "etcd"}
	}
	frag.Entities = append(frag.Entities, model.Entity{
		ID:          clusterID,
		Kind:        model.KindCluster,
		Name:        clusterName,
		Layer:       "platform",
		Status:      clusterStatus,
		Criticality: model.CriticalityCritical,
		Quorum:      q,
	})

	// 2. Pods (used to map workloads/databases -> nodes)
	podNodes := make(map[string]map[string]bool) // key: ns/owner -> set of nodes
	podsByName := make(map[string]string)        // key: ns/pod -> node
	podsRaw, err := c.kubectlJSON(ctx, base, "pods", "-A")
	if err != nil {
		frag.Warnings = append(frag.Warnings, "list pods: "+err.Error())
	} else {
		var podList struct {
			Items []struct {
				Metadata struct {
					Name            string            `json:"name"`
					Namespace       string            `json:"namespace"`
					Labels          map[string]string `json:"labels"`
					OwnerReferences []struct {
						Kind string `json:"kind"`
						Name string `json:"name"`
					} `json:"ownerReferences"`
				} `json:"metadata"`
				Spec struct {
					NodeName string `json:"nodeName"`
				} `json:"spec"`
				Status struct {
					Phase string `json:"phase"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(podsRaw, &podList); err == nil {
			for _, p := range podList.Items {
				if !inScope(p.Metadata.Namespace) || p.Spec.NodeName == "" {
					continue
				}
				podsByName[p.Metadata.Namespace+"/"+p.Metadata.Name] = p.Spec.NodeName
				if p.Status.Phase != "Running" && p.Status.Phase != "Pending" {
					continue
				}
				addNode := func(key string) {
					if podNodes[key] == nil {
						podNodes[key] = make(map[string]bool)
					}
					podNodes[key][p.Spec.NodeName] = true
				}
				for _, own := range p.Metadata.OwnerReferences {
					addNode(p.Metadata.Namespace + "/" + own.Name)
					// Deployment ReplicaSets are named <deploy>-<hash>
					if own.Kind == "ReplicaSet" {
						if idx := strings.LastIndex(own.Name, "-"); idx > 0 {
							addNode(p.Metadata.Namespace + "/" + own.Name[:idx])
						}
					}
				}
				if app := p.Metadata.Labels["app"]; app != "" {
					addNode(p.Metadata.Namespace + "/" + app)
				}
				if app := p.Metadata.Labels["app.kubernetes.io/name"]; app != "" {
					addNode(p.Metadata.Namespace + "/" + app)
				}
			}
		}
	}

	// 3. Workloads: Deployments, StatefulSets, DaemonSets, CronJobs
	for _, resType := range []string{"deployments", "statefulsets", "daemonsets", "cronjobs"} {
		raw, err := c.kubectlJSON(ctx, base, resType, "-A")
		if err != nil {
			frag.Warnings = append(frag.Warnings, fmt.Sprintf("list %s: %v", resType, err))
			continue
		}
		var list struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					Replicas *int   `json:"replicas"`
					Schedule string `json:"schedule"`
					Template struct {
						Spec struct {
							HostNetwork bool `json:"hostNetwork"`
							Containers  []struct {
								Image string `json:"image"`
							} `json:"containers"`
						} `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
				Status struct {
					ReadyReplicas          int `json:"readyReplicas"`
					AvailableReplicas      int `json:"availableReplicas"`
					NumberReady            int `json:"numberReady"`
					DesiredNumberScheduled int `json:"desiredNumberScheduled"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			frag.Warnings = append(frag.Warnings, fmt.Sprintf("parse %s: %v", resType, err))
			continue
		}
		for _, item := range list.Items {
			ns := item.Metadata.Namespace
			if !inScope(ns) {
				continue
			}
			wlID := fmt.Sprintf("workload:%s/%s", sanitizeID(ns), sanitizeID(item.Metadata.Name))
			status := model.StatusHealthy
			attrs := map[string]any{
				"namespace": ns,
				"k8s_kind":  strings.TrimSuffix(resType, "s"),
			}
			if item.Spec.Template.Spec.HostNetwork {
				attrs["host_network"] = true
			}
			if len(item.Spec.Template.Spec.Containers) > 0 {
				attrs["image"] = item.Spec.Template.Spec.Containers[0].Image
			}
			switch resType {
			case "deployments", "statefulsets":
				desired := 1
				if item.Spec.Replicas != nil {
					desired = *item.Spec.Replicas
				}
				attrs["replicas"] = desired
				attrs["ready"] = item.Status.ReadyReplicas
				if desired == 0 {
					status = model.StatusStopped
				} else if item.Status.ReadyReplicas == 0 {
					status = model.StatusDown
				} else if item.Status.ReadyReplicas < desired {
					status = model.StatusDegraded
				}
			case "daemonsets":
				attrs["desired"] = item.Status.DesiredNumberScheduled
				attrs["ready"] = item.Status.NumberReady
				if item.Status.DesiredNumberScheduled > 0 && item.Status.NumberReady == 0 {
					status = model.StatusDown
				} else if item.Status.NumberReady < item.Status.DesiredNumberScheduled {
					status = model.StatusDegraded
				}
			case "cronjobs":
				if item.Spec.Schedule != "" {
					attrs["schedule"] = item.Spec.Schedule
				}
			}
			frag.Entities = append(frag.Entities, model.Entity{
				ID:         wlID,
				Kind:       model.KindWorkload,
				Name:       fmt.Sprintf("%s/%s", ns, item.Metadata.Name),
				Layer:      "platform",
				Status:     status,
				Attributes: attrs,
			})
			key := ns + "/" + item.Metadata.Name
			var nodes []string
			for n := range podNodes[key] {
				nodes = append(nodes, n)
			}
			sort.Strings(nodes)
			for _, n := range nodes {
				frag.Edges = append(frag.Edges, model.Edge{
					From: wlID,
					To:   "compute:" + sanitizeID(n),
					Kind: model.EdgeRunsOn,
				})
			}
		}
	}

	// 4. CloudNativePG clusters (optional CRD — ignored cleanly if not installed)
	if cnpgRaw, err := c.kubectlJSON(ctx, base, "clusters.postgresql.cnpg.io", "-A"); err == nil {
		var cnpgList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					Instances int `json:"instances"`
				} `json:"spec"`
				Status struct {
					Phase          string   `json:"phase"`
					ReadyInstances int      `json:"readyInstances"`
					CurrentPrimary string   `json:"currentPrimary"`
					InstanceNames  []string `json:"instanceNames"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(cnpgRaw, &cnpgList); err == nil {
			for _, cl := range cnpgList.Items {
				ns := cl.Metadata.Namespace
				if !inScope(ns) {
					continue
				}
				dbID := fmt.Sprintf("database:%s/%s", sanitizeID(ns), sanitizeID(cl.Metadata.Name))
				status := model.StatusHealthy
				if cl.Status.ReadyInstances == 0 {
					status = model.StatusDown
				} else if cl.Status.ReadyInstances < cl.Spec.Instances || !strings.Contains(strings.ToLower(cl.Status.Phase), "healthy") {
					status = model.StatusDegraded
				}
				frag.Entities = append(frag.Entities, model.Entity{
					ID:          dbID,
					Kind:        model.KindDatabase,
					Name:        fmt.Sprintf("%s/%s", ns, cl.Metadata.Name),
					Layer:       "data",
					Status:      status,
					Criticality: model.CriticalityCritical,
					Attributes: map[string]any{
						"engine":          "postgresql-cnpg",
						"instances":       cl.Spec.Instances,
						"ready_instances": cl.Status.ReadyInstances,
						"primary":         cl.Status.CurrentPrimary,
						"phase":           cl.Status.Phase,
					},
				})
				var primaryID string
				var instIDs []string
				instanceNames := cl.Status.InstanceNames
				if len(instanceNames) == 0 {
					for i := 1; i <= cl.Spec.Instances; i++ {
						instanceNames = append(instanceNames, fmt.Sprintf("%s-%d", cl.Metadata.Name, i))
					}
				}
				for _, podName := range instanceNames {
					instID := fmt.Sprintf("database:%s/%s", sanitizeID(ns), sanitizeID(podName))
					node := podsByName[ns+"/"+podName]
					instStatus := model.StatusHealthy
					if node == "" {
						instStatus = model.StatusUnknown
					}
					role := "standby"
					if podName == cl.Status.CurrentPrimary {
						role = "primary"
						primaryID = instID
					}
					instIDs = append(instIDs, instID)
					frag.Entities = append(frag.Entities, model.Entity{
						ID:          instID,
						Kind:        model.KindDatabase,
						Name:        podName,
						Layer:       "data",
						Status:      instStatus,
						Criticality: model.CriticalityCritical,
						Attributes:  map[string]any{"role": role, "cluster": cl.Metadata.Name},
					})
					if node != "" {
						frag.Edges = append(frag.Edges, model.Edge{From: instID, To: "compute:" + sanitizeID(node), Kind: model.EdgeRunsOn})
						frag.Edges = append(frag.Edges, model.Edge{From: dbID, To: "compute:" + sanitizeID(node), Kind: model.EdgeRunsOn})
					}
					frag.Edges = append(frag.Edges, model.Edge{From: dbID, To: instID, Kind: model.EdgeDependsOn, Criticality: model.EdgeCriticalitySoft})
				}
				if primaryID != "" {
					for _, instID := range instIDs {
						if instID != primaryID {
							frag.Edges = append(frag.Edges, model.Edge{From: primaryID, To: instID, Kind: model.EdgeReplicatesTo})
						}
					}
				}
			}
		}
	}

	// 5. PersistentVolumes (network & local storage visibility)
	if pvRaw, err := c.kubectlJSON(ctx, base, "pv"); err == nil {
		var pvList struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					StorageClassName string `json:"storageClassName"`
					Capacity         struct {
						Storage string `json:"storage"`
					} `json:"capacity"`
					ClaimRef *struct {
						Namespace string `json:"namespace"`
						Name      string `json:"name"`
					} `json:"claimRef"`
					CSI *struct {
						Driver           string            `json:"driver"`
						VolumeAttributes map[string]string `json:"volumeAttributes"`
					} `json:"csi"`
					MountOptions []string `json:"mountOptions"`
				} `json:"spec"`
				Status struct {
					Phase string `json:"phase"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(pvRaw, &pvList); err == nil {
			for _, pv := range pvList.Items {
				status := model.StatusHealthy
				if pv.Status.Phase != "Bound" && pv.Status.Phase != "Available" {
					status = model.StatusDegraded
				}
				attrs := map[string]any{
					"storage_class": pv.Spec.StorageClassName,
					"capacity":      pv.Spec.Capacity.Storage,
					"phase":         pv.Status.Phase,
				}
				if pv.Spec.ClaimRef != nil {
					attrs["claim"] = pv.Spec.ClaimRef.Namespace + "/" + pv.Spec.ClaimRef.Name
				}
				if pv.Spec.CSI != nil {
					attrs["driver"] = pv.Spec.CSI.Driver
					if src := pv.Spec.CSI.VolumeAttributes["source"]; src != "" {
						attrs["source"] = src
					}
				}
				if len(pv.Spec.MountOptions) > 0 {
					for _, opt := range pv.Spec.MountOptions {
						if strings.HasPrefix(opt, "vers=") {
							attrs["protocol_version"] = strings.TrimPrefix(opt, "vers=")
						}
					}
				}
				frag.Entities = append(frag.Entities, model.Entity{
					ID:         "storage:k8s/" + sanitizeID(pv.Metadata.Name),
					Kind:       model.KindStorage,
					Name:       pv.Metadata.Name,
					Layer:      "data",
					Status:     status,
					Attributes: attrs,
				})
			}
		}
	}

	// 6. Optional VIP Lease holder (e.g. kube-vip)
	if vipLease != "" {
		parts := strings.SplitN(vipLease, "/", 2)
		if len(parts) == 2 {
			if leaseRaw, err := c.kubectlJSON(ctx, base, "lease", parts[1], "-n", parts[0]); err == nil {
				var lease struct {
					Spec struct {
						HolderIdentity string `json:"holderIdentity"`
					} `json:"spec"`
				}
				if err := json.Unmarshal(leaseRaw, &lease); err == nil && lease.Spec.HolderIdentity != "" {
					frag.Entities = append(frag.Entities, model.Entity{
						ID:          vipID,
						Kind:        model.KindVIP,
						Name:        vipID,
						Layer:       "edge",
						Status:      model.StatusHealthy,
						Criticality: model.CriticalityCritical,
						Attributes:  map[string]any{"lease": vipLease, "holder": lease.Spec.HolderIdentity},
					})
					frag.Edges = append(frag.Edges, model.Edge{
						From: vipID,
						To:   "compute:" + sanitizeID(lease.Spec.HolderIdentity),
						Kind: model.EdgeRunsOn,
					})
				}
			}
		}
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	return frag, nil
}
