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
				ProviderID string `json:"providerID"`
				Taints     []struct {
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
		if pid := strings.TrimSpace(n.Spec.ProviderID); pid != "" {
			attrs["provider_id"] = pid
			if cid := extractCloudInstanceID(pid); cid != "" {
				attrs["cloud_instance_id"] = cid
			}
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
	workloadLabels := make(map[string]map[string]string)
	workloadNS := make(map[string]string)
	workloadPVCs := make(map[string][]string)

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
						Metadata struct {
							Labels map[string]string `json:"labels"`
						} `json:"metadata"`
						Spec struct {
							HostNetwork bool `json:"hostNetwork"`
							Containers  []struct {
								Image string `json:"image"`
							} `json:"containers"`
							Volumes []struct {
								PersistentVolumeClaim *struct {
									ClaimName string `json:"claimName"`
								} `json:"persistentVolumeClaim"`
							} `json:"volumes"`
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
			workloadNS[wlID] = ns
			if len(item.Spec.Template.Metadata.Labels) > 0 {
				workloadLabels[wlID] = item.Spec.Template.Metadata.Labels
			}
			for _, vol := range item.Spec.Template.Spec.Volumes {
				if vol.PersistentVolumeClaim != nil && vol.PersistentVolumeClaim.ClaimName != "" {
					workloadPVCs[wlID] = append(workloadPVCs[wlID], ns+"/"+vol.PersistentVolumeClaim.ClaimName)
				}
			}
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

	// 5. PersistentVolumes (network & local storage visibility) + workload PVC mounts
	claimToPV := make(map[string]string)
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
						VolumeHandle     string            `json:"volumeHandle"`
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
					if vh := strings.TrimSpace(pv.Spec.CSI.VolumeHandle); vh != "" {
						attrs["volume_handle"] = vh
						if fsID := extractFilesystemID(vh); fsID != "" {
							attrs["filesystem_id"] = fsID
						}
					}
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
				pvEntID := "storage:k8s/" + sanitizeID(pv.Metadata.Name)
				if pv.Spec.ClaimRef != nil && pv.Spec.ClaimRef.Namespace != "" && pv.Spec.ClaimRef.Name != "" {
					claimToPV[pv.Spec.ClaimRef.Namespace+"/"+pv.Spec.ClaimRef.Name] = pvEntID
				}
				frag.Entities = append(frag.Entities, model.Entity{
					ID:         pvEntID,
					Kind:       model.KindStorage,
					Name:       pv.Metadata.Name,
					Layer:      "data",
					Status:     status,
					Attributes: attrs,
				})
			}
		}
	}

	// Wire workload -> PV mounts edges from PVC claim references.
	for wlID, claims := range workloadPVCs {
		for _, claimKey := range claims {
			if pvID, ok := claimToPV[claimKey]; ok {
				frag.Edges = append(frag.Edges, model.Edge{
					From: wlID,
					To:   pvID,
					Kind: model.EdgeMounts,
				})
			}
		}
	}

	// 6. Optional VIP Lease holder (e.g. kube-vip)
	vipEmitted := false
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
					vipEmitted = true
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

	// 7. Services -> Workloads selector map, LoadBalancer VIPs, ExternalName bridges, then Ingress & Gateway API HTTPRoute auto-wiring.
	svcToWorkloads := make(map[string][]string)
	svcToVIP := make(map[string]string)
	svcToExternalName := make(map[string]string)
	if svcRaw, err := c.kubectlJSON(ctx, base, "services", "-A"); err == nil {
		var svcList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					Type         string            `json:"type"`
					ExternalName string            `json:"externalName"`
					Selector     map[string]string `json:"selector"`
				} `json:"spec"`
				Status struct {
					LoadBalancer struct {
						Ingress []struct {
							IP       string `json:"ip"`
							Hostname string `json:"hostname"`
						} `json:"ingress"`
					} `json:"loadBalancer"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(svcRaw, &svcList); err == nil {
			for _, svc := range svcList.Items {
				ns := svc.Metadata.Namespace
				if !inScope(ns) {
					continue
				}
				svcKey := ns + "/" + svc.Metadata.Name
				if svc.Spec.Type == "ExternalName" && strings.TrimSpace(svc.Spec.ExternalName) != "" {
					extHost := strings.TrimSpace(strings.ToLower(svc.Spec.ExternalName))
					svcToExternalName[svcKey] = extHost
					extID := fmt.Sprintf("vip:k8s-ext:%s/%s", sanitizeID(ns), sanitizeID(svc.Metadata.Name))
					frag.Entities = append(frag.Entities, model.Entity{
						ID:        extID,
						Kind:      model.KindVIP,
						Name:      svcKey,
						Layer:     "edge",
						Status:    model.StatusHealthy,
						Addresses: []string{extHost},
						Attributes: map[string]any{
							"source":        "k8s-external-name",
							"namespace":     ns,
							"service":       svc.Metadata.Name,
							"external_name": extHost,
						},
					})
				}
				if len(svc.Spec.Selector) > 0 {
					var matched []string
					for wlID, labels := range workloadLabels {
						if workloadNS[wlID] != ns {
							continue
						}
						if selectorMatches(svc.Spec.Selector, labels) {
							matched = append(matched, wlID)
						}
					}
					sort.Strings(matched)
					if len(matched) > 0 {
						svcToWorkloads[svcKey] = matched
					}
				}
				if svc.Spec.Type == "LoadBalancer" && len(svc.Status.LoadBalancer.Ingress) > 0 {
					var lbAddrs []string
					for _, ing := range svc.Status.LoadBalancer.Ingress {
						if h := strings.TrimSpace(strings.ToLower(ing.Hostname)); h != "" {
							lbAddrs = append(lbAddrs, h)
						}
						if ip := strings.TrimSpace(ing.IP); ip != "" {
							lbAddrs = append(lbAddrs, ip)
						}
					}
					if len(lbAddrs) > 0 {
						lbVIPID := fmt.Sprintf("vip:k8s-lb:%s/%s", sanitizeID(ns), sanitizeID(svc.Metadata.Name))
						svcToVIP[svcKey] = lbVIPID
						frag.Entities = append(frag.Entities, model.Entity{
							ID:         lbVIPID,
							Kind:       model.KindVIP,
							Name:       svcKey,
							Layer:      "edge",
							Status:     model.StatusHealthy,
							Addresses:  lbAddrs,
							Attributes: map[string]any{"source": "k8s-service-lb", "namespace": ns, "service": svc.Metadata.Name},
						})
						for _, wlID := range svcToWorkloads[svcKey] {
							frag.Edges = append(frag.Edges, model.Edge{From: lbVIPID, To: wlID, Kind: model.EdgeRoutesTo})
						}
					}
				}
			}
		}
	}

	routeSeen := make(map[string]bool)
	addRoute := func(host, sourceKind, lbHost string, backendWlIDs []string, backendVIPIDs []string) {
		host = strings.TrimSpace(strings.ToLower(host))
		if host == "" || strings.HasPrefix(host, "*") {
			return
		}
		routeID := "route:" + sanitizeID(host)
		if !routeSeen[routeID] {
			routeSeen[routeID] = true
			rAttrs := map[string]any{"source": sourceKind}
			if lbHost != "" {
				rAttrs["lb_hostname"] = lbHost
			}
			frag.Entities = append(frag.Entities, model.Entity{
				ID:         routeID,
				Kind:       model.KindRoute,
				Name:       host,
				Layer:      "edge",
				Status:     model.StatusHealthy,
				Addresses:  []string{"https://" + host},
				Attributes: rAttrs,
			})
			if vipEmitted {
				frag.Edges = append(frag.Edges, model.Edge{From: routeID, To: vipID, Kind: model.EdgeRoutesTo})
			}
		}
		for _, vID := range backendVIPIDs {
			frag.Edges = append(frag.Edges, model.Edge{From: routeID, To: vID, Kind: model.EdgeRoutesTo})
		}
		for _, wlID := range backendWlIDs {
			frag.Edges = append(frag.Edges, model.Edge{From: routeID, To: wlID, Kind: model.EdgeRoutesTo})
		}
	}

	// 7a. Standard networking.k8s.io/v1 Ingresses
	if ingRaw, err := c.kubectlJSON(ctx, base, "ingresses", "-A"); err == nil {
		var ingList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					Rules []struct {
						Host string `json:"host"`
						HTTP *struct {
							Paths []struct {
								Backend struct {
									Service *struct {
										Name string `json:"name"`
									} `json:"service"`
								} `json:"backend"`
							} `json:"paths"`
						} `json:"http"`
					} `json:"rules"`
				} `json:"spec"`
				Status struct {
					LoadBalancer struct {
						Ingress []struct {
							IP       string `json:"ip"`
							Hostname string `json:"hostname"`
						} `json:"ingress"`
					} `json:"loadBalancer"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal(ingRaw, &ingList); err == nil {
			for _, ing := range ingList.Items {
				ns := ing.Metadata.Namespace
				if !inScope(ns) {
					continue
				}
				lbHost := ""
				for _, lb := range ing.Status.LoadBalancer.Ingress {
					if h := strings.TrimSpace(strings.ToLower(lb.Hostname)); h != "" {
						lbHost = h
						break
					}
					if ip := strings.TrimSpace(lb.IP); ip != "" {
						lbHost = ip
						break
					}
				}
				for _, rule := range ing.Spec.Rules {
					if rule.Host == "" {
						continue
					}
					var backends []string
					var backendVIPs []string
					if rule.HTTP != nil {
						for _, p := range rule.HTTP.Paths {
							if p.Backend.Service != nil && p.Backend.Service.Name != "" {
								svcKey := ns + "/" + p.Backend.Service.Name
								backends = append(backends, svcToWorkloads[svcKey]...)
								if vID, ok := svcToVIP[svcKey]; ok {
									backendVIPs = append(backendVIPs, vID)
								}
							}
						}
					}
					addRoute(rule.Host, "k8s-ingress", lbHost, backends, backendVIPs)
				}
			}
		}
	}

	// 7b. Optional Gateway API HTTPRoutes (ignored cleanly if CRD not installed)
	if hrRaw, err := c.kubectlJSON(ctx, base, "httproutes.gateway.networking.k8s.io", "-A"); err == nil {
		var hrList struct {
			Items []struct {
				Metadata struct {
					Name      string `json:"name"`
					Namespace string `json:"namespace"`
				} `json:"metadata"`
				Spec struct {
					Hostnames []string `json:"hostnames"`
					Rules     []struct {
						BackendRefs []struct {
							Name      string `json:"name"`
							Namespace string `json:"namespace"`
						} `json:"backendRefs"`
					} `json:"rules"`
				} `json:"spec"`
			} `json:"items"`
		}
		if err := json.Unmarshal(hrRaw, &hrList); err == nil {
			for _, hr := range hrList.Items {
				ns := hr.Metadata.Namespace
				if !inScope(ns) {
					continue
				}
				var backends []string
				var backendVIPs []string
				for _, r := range hr.Spec.Rules {
					for _, ref := range r.BackendRefs {
						refNS := ref.Namespace
						if refNS == "" {
							refNS = ns
						}
						if ref.Name != "" {
							svcKey := refNS + "/" + ref.Name
							backends = append(backends, svcToWorkloads[svcKey]...)
							if vID, ok := svcToVIP[svcKey]; ok {
								backendVIPs = append(backendVIPs, vID)
							}
						}
					}
				}
				for _, host := range hr.Spec.Hostnames {
					addRoute(host, "gateway-httproute", "", backends, backendVIPs)
				}
			}
		}
	}

	// Individual vip:k8s-ext:<ns>/<svc> entities are already emitted above for ExternalName services.
	_ = svcToExternalName

	// Deduplicate and sort edges deterministically.
	type edgeKey struct {
		from string
		to   string
		kind model.EdgeKind
	}
	seenEdges := make(map[edgeKey]bool, len(frag.Edges))
	dedupEdges := make([]model.Edge, 0, len(frag.Edges))
	for _, e := range frag.Edges {
		k := edgeKey{e.From, e.To, e.Kind}
		if !seenEdges[k] {
			seenEdges[k] = true
			dedupEdges = append(dedupEdges, e)
		}
	}
	sort.Slice(dedupEdges, func(i, j int) bool {
		if dedupEdges[i].From != dedupEdges[j].From {
			return dedupEdges[i].From < dedupEdges[j].From
		}
		if dedupEdges[i].To != dedupEdges[j].To {
			return dedupEdges[i].To < dedupEdges[j].To
		}
		return dedupEdges[i].Kind < dedupEdges[j].Kind
	})
	frag.Edges = dedupEdges

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	return frag, nil
}

func selectorMatches(selector, labels map[string]string) bool {
	if len(selector) == 0 || len(labels) == 0 {
		return false
	}
	for k, v := range selector {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func extractCloudInstanceID(providerID string) string {
	idx := strings.LastIndex(providerID, "/")
	if idx < 0 || idx+1 >= len(providerID) {
		return strings.TrimSpace(providerID)
	}
	return strings.TrimSpace(providerID[idx+1:])
}

func extractFilesystemID(volumeHandle string) string {
	vh := strings.TrimSpace(volumeHandle)
	if vh == "" {
		return ""
	}
	if i := strings.IndexAny(vh, ":/"); i > 0 {
		return vh[:i]
	}
	return vh
}
