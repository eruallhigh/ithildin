package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/eruallhigh/ithildin/internal/model"
)

// TerraformCollector discovers cloud, virtualization, and Kubernetes infrastructure from
// Terraform / OpenTofu state files (v4 JSON) or `terraform show -json` / `tofu show -json`.
type TerraformCollector struct {
	name    string
	rootDir string
	runner  CmdRunner
}

// NewTerraformCollector constructs a built-in Terraform/OpenTofu collector.
func NewTerraformCollector(name, rootDir string, runner CmdRunner) *TerraformCollector {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &TerraformCollector{name: name, rootDir: rootDir, runner: runner}
}

func (c *TerraformCollector) Name() string { return c.name }

type tfKindSpec struct {
	kind  model.EntityKind
	layer string
	crit  model.Criticality
}

var tfResourceMap = map[string]tfKindSpec{
	// Compute / VMs
	"aws_instance":                    {model.KindCompute, "compute", ""},
	"aws_eks_node_group":              {model.KindCompute, "compute", model.CriticalityHigh},
	"aws_autoscaling_group":           {model.KindCompute, "compute", ""},
	"google_compute_instance":         {model.KindCompute, "compute", ""},
	"azurerm_linux_virtual_machine":   {model.KindCompute, "compute", ""},
	"azurerm_windows_virtual_machine": {model.KindCompute, "compute", ""},
	"digitalocean_droplet":            {model.KindCompute, "compute", ""},
	"hcloud_server":                   {model.KindCompute, "compute", ""},
	"proxmox_vm_qemu":                 {model.KindCompute, "compute", ""},
	"proxmox_virtual_environment_vm":  {model.KindCompute, "compute", ""},
	"proxmox_lxc":                     {model.KindCompute, "compute", ""},
	"proxmox_virtual_environment_lxc": {model.KindCompute, "compute", ""},
	// Clusters
	"aws_eks_cluster":                 {model.KindCluster, "platform", model.CriticalityCritical},
	"google_container_cluster":        {model.KindCluster, "platform", model.CriticalityCritical},
	"azurerm_kubernetes_cluster":      {model.KindCluster, "platform", model.CriticalityCritical},
	"digitalocean_kubernetes_cluster": {model.KindCluster, "platform", model.CriticalityCritical},
	// Databases
	"aws_db_instance":                    {model.KindDatabase, "data", model.CriticalityCritical},
	"aws_rds_cluster":                    {model.KindDatabase, "data", model.CriticalityCritical},
	"aws_rds_cluster_instance":           {model.KindDatabase, "data", model.CriticalityHigh},
	"aws_dynamodb_table":                 {model.KindDatabase, "data", model.CriticalityHigh},
	"aws_elasticache_cluster":            {model.KindDatabase, "data", model.CriticalityHigh},
	"aws_elasticache_replication_group":  {model.KindDatabase, "data", model.CriticalityHigh},
	"google_sql_database_instance":       {model.KindDatabase, "data", model.CriticalityCritical},
	"azurerm_postgresql_flexible_server": {model.KindDatabase, "data", model.CriticalityCritical},
	"azurerm_mssql_server":               {model.KindDatabase, "data", model.CriticalityCritical},
	// Storage
	"aws_s3_bucket":           {model.KindStorage, "data", ""},
	"aws_ebs_volume":          {model.KindStorage, "data", ""},
	"aws_efs_file_system":     {model.KindStorage, "data", model.CriticalityHigh},
	"google_storage_bucket":   {model.KindStorage, "data", ""},
	"azurerm_storage_account": {model.KindStorage, "data", ""},
	// VIP / Load Balancers / Edge
	"aws_lb":                         {model.KindVIP, "edge", model.CriticalityHigh},
	"aws_alb":                        {model.KindVIP, "edge", model.CriticalityHigh},
	"aws_eip":                        {model.KindVIP, "edge", ""},
	"aws_cloudfront_distribution":    {model.KindVIP, "edge", model.CriticalityHigh},
	"google_compute_forwarding_rule": {model.KindVIP, "edge", model.CriticalityHigh},
	"azurerm_lb":                     {model.KindVIP, "edge", model.CriticalityHigh},
	// Routes / DNS
	"aws_route53_record":    {model.KindRoute, "edge", ""},
	"cloudflare_record":     {model.KindRoute, "edge", ""},
	"cloudflare_dns_record": {model.KindRoute, "edge", ""},
	"google_dns_record_set": {model.KindRoute, "edge", ""},
	// Networks
	"aws_vpc":                 {model.KindNetwork, "edge", ""},
	"aws_subnet":              {model.KindNetwork, "edge", ""},
	"google_compute_network":  {model.KindNetwork, "edge", ""},
	"azurerm_virtual_network": {model.KindNetwork, "edge", ""},
	// Workloads
	"aws_ecs_service":         {model.KindWorkload, "platform", ""},
	"aws_lambda_function":     {model.KindWorkload, "platform", ""},
	"kubernetes_deployment":   {model.KindWorkload, "platform", ""},
	"kubernetes_stateful_set": {model.KindWorkload, "platform", ""},
	"kubernetes_daemon_set":   {model.KindWorkload, "platform", ""},
	"helm_release":            {model.KindWorkload, "platform", ""},
	"docker_container":        {model.KindWorkload, "platform", ""},
}

// Whitelisted non-secret attributes extracted from Terraform resource instances.
var tfSafeAddrKeys = []string{"private_ip", "public_ip", "endpoint", "dns_name", "address", "fqdn", "ipv4_address", "domain_name"}
var tfSafeAttrKeys = []string{"id", "arn", "region", "availability_zone", "instance_type", "engine", "engine_version", "multi_az", "storage_type", "cluster_identifier", "vpc_id", "zone_name"}

type tfStateV4 struct {
	Version   int             `json:"version"`
	Resources []tfResourceV4  `json:"resources"`
	Values    *tfShowValuesV4 `json:"values"` // `terraform show -json` format
}

type tfResourceV4 struct {
	Module    string         `json:"module"`
	Mode      string         `json:"mode"`
	Type      string         `json:"type"`
	Name      string         `json:"name"`
	Instances []tfInstanceV4 `json:"instances"`
}

type tfInstanceV4 struct {
	IndexKey     any            `json:"index_key"`
	Attributes   map[string]any `json:"attributes"`
	Dependencies []string       `json:"dependencies"`
}

type tfShowValuesV4 struct {
	RootModule *tfShowModule `json:"root_module"`
}

type tfShowModule struct {
	Address      string           `json:"address"`
	Resources    []tfShowResource `json:"resources"`
	ChildModules []tfShowModule   `json:"child_modules"`
}

type tfShowResource struct {
	Address   string         `json:"address"`
	Mode      string         `json:"mode"`
	Type      string         `json:"type"`
	Name      string         `json:"name"`
	Index     any            `json:"index"`
	Values    map[string]any `json:"values"`
	DependsOn []string       `json:"depends_on"`
}

func (c *TerraformCollector) Collect(ctx context.Context, target map[string]any) (*model.GraphFragment, error) {
	useCLI := targetBool(target, "use_cli", false)
	bin := targetString(target, "binary", "terraform")
	if bin != "terraform" && bin != "tofu" {
		return nil, fmt.Errorf("terraform collector %q: binary must be 'terraform' or 'tofu' (got %q)", c.name, bin)
	}

	var rawStates [][]byte
	if useCLI {
		workDir := targetString(target, "chdir", c.rootDir)
		if !filepath.IsAbs(workDir) {
			workDir = filepath.Join(c.rootDir, workDir)
		}
		raw, err := c.runner.Run(ctx, bin, "-chdir="+workDir, "show", "-json")
		if err != nil {
			return nil, fmt.Errorf("%s show -json failed: %w", bin, err)
		}
		rawStates = append(rawStates, raw)
	} else {
		paths := targetStringSlice(target, "paths")
		if p := targetString(target, "path", ""); p != "" {
			paths = append(paths, p)
		}
		if len(paths) == 0 {
			paths = []string{"terraform.tfstate"}
		}
		for _, p := range paths {
			full := p
			if !filepath.IsAbs(full) {
				full = filepath.Join(c.rootDir, full)
			}
			raw, err := os.ReadFile(full)
			if err != nil {
				return nil, fmt.Errorf("read terraform state %s: %w", p, err)
			}
			rawStates = append(rawStates, raw)
		}
	}

	return ParseTerraformStateBytes(c.name, rawStates)
}

// TerraformEntityID computes the canonical ithildin entity ID for a mapped Terraform resource.
func TerraformEntityID(rtype, rname string, idxKey any, multi bool) (string, bool) {
	spec, ok := tfResourceMap[rtype]
	if !ok {
		return "", false
	}
	instName := rname
	if multi && idxKey != nil {
		instName = fmt.Sprintf("%s-%v", rname, idxKey)
	}
	return fmt.Sprintf("%s:tf:%s/%s", spec.kind, sanitizeID(rtype), sanitizeID(instName)), true
}

func formatTFAddress(rkey string, idxKey any, hasIndex bool) string {
	if !hasIndex || idxKey == nil {
		return rkey
	}
	switch v := idxKey.(type) {
	case string:
		return fmt.Sprintf("%s[%q]", rkey, v)
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprintf("%s[%d]", rkey, int64(v))
		}
		return fmt.Sprintf("%s[%v]", rkey, v)
	default:
		return fmt.Sprintf("%s[%v]", rkey, v)
	}
}

// ParseTerraformStateBytes parses one or more Terraform v4 state JSON or `terraform show -json`
// payloads into a validated GraphFragment with strictly whitelisted non-secret attributes.
func ParseTerraformStateBytes(collectorName string, rawStates [][]byte) (*model.GraphFragment, error) {
	frag := &model.GraphFragment{
		Collector:   collectorName,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}

	addrToIDs := make(map[string][]string)
	tfIDToEntID := make(map[string]string)
	clusterIDToEntID := make(map[string]string)
	var pendingDeps [][2]string
	var pendingReplicas [][2]string
	var pendingClusterMembers [][2]string
	var pendingDNSRoutes [][2]string
	entitySeen := make(map[string]bool)

	processInstance := func(rkey, fullAddr, module, rtype, rname string, idxKey any, multi bool, attrs map[string]any, deps []string) {
		spec, ok := tfResourceMap[rtype]
		if !ok {
			return
		}
		instName := rname
		if multi && idxKey != nil {
			instName = fmt.Sprintf("%s-%v", rname, idxKey)
		}
		entID := fmt.Sprintf("%s:tf:%s/%s", spec.kind, sanitizeID(rtype), sanitizeID(instName))
		if entitySeen[entID] {
			return
		}
		entitySeen[entID] = true

		var addrs []string
		addrSet := make(map[string]bool)
		for _, ak := range tfSafeAddrKeys {
			if s, ok := attrs[ak].(string); ok && strings.TrimSpace(s) != "" && !addrSet[s] {
				addrSet[s] = true
				addrs = append(addrs, strings.TrimSpace(s))
			}
		}

		entAttrs := map[string]any{
			"terraform_type":    rtype,
			"terraform_address": fullAddr,
		}
		if module != "" {
			entAttrs["module"] = module
		}
		for _, k := range tfSafeAttrKeys {
			if v, ok := attrs[k]; ok && v != nil {
				if s, isStr := v.(string); isStr && strings.TrimSpace(s) == "" {
					continue
				}
				entAttrs[k] = v
			}
		}

		var tags []string
		if multiAZ, ok := attrs["multi_az"].(bool); ok && multiAZ {
			tags = append(tags, "multi-az")
		}

		displayName := instName
		if n, ok := attrs["name"].(string); ok && strings.TrimSpace(n) != "" {
			displayName = strings.TrimSpace(n)
		} else if fn, ok := attrs["function_name"].(string); ok && strings.TrimSpace(fn) != "" {
			displayName = strings.TrimSpace(fn)
		} else if b, ok := attrs["bucket"].(string); ok && strings.TrimSpace(b) != "" {
			displayName = strings.TrimSpace(b)
		} else if id, ok := attrs["identifier"].(string); ok && strings.TrimSpace(id) != "" {
			displayName = strings.TrimSpace(id)
		}

		frag.Entities = append(frag.Entities, model.Entity{
			ID:          entID,
			Kind:        spec.kind,
			Name:        displayName,
			Layer:       spec.layer,
			Status:      model.StatusHealthy,
			Criticality: spec.crit,
			Addresses:   addrs,
			Tags:        tags,
			Attributes:  entAttrs,
		})

		addrToIDs[rkey] = append(addrToIDs[rkey], entID)
		if idStr, ok := attrs["id"].(string); ok && idStr != "" {
			tfIDToEntID[idStr] = entID
		}
		if arnStr, ok := attrs["arn"].(string); ok && arnStr != "" {
			tfIDToEntID[arnStr] = entID
		}
		if rtype == "aws_rds_cluster" {
			if cid, ok := attrs["cluster_identifier"].(string); ok && cid != "" {
				clusterIDToEntID[cid] = entID
			}
		}
		if rtype == "aws_rds_cluster_instance" {
			if cid, ok := attrs["cluster_identifier"].(string); ok && cid != "" {
				pendingClusterMembers = append(pendingClusterMembers, [2]string{entID, cid})
			}
		}
		if rtype == "aws_db_instance" {
			if srcDB, ok := attrs["replicate_source_db"].(string); ok && srcDB != "" {
				pendingReplicas = append(pendingReplicas, [2]string{srcDB, entID})
			}
		}
		if spec.kind == model.KindRoute {
			for _, dep := range deps {
				pendingDNSRoutes = append(pendingDNSRoutes, [2]string{entID, dep})
			}
		}
		for _, dep := range deps {
			pendingDeps = append(pendingDeps, [2]string{entID, dep})
		}
	}

	var walkShowMod func(m *tfShowModule)
	walkShowMod = func(m *tfShowModule) {
		if m == nil {
			return
		}
		for _, r := range m.Resources {
			if r.Mode != "" && r.Mode != "managed" {
				continue
			}
			rkey := r.Type + "." + r.Name
			if m.Address != "" {
				rkey = m.Address + "." + rkey
			}
			fullAddr := r.Address
			if fullAddr == "" {
				fullAddr = formatTFAddress(rkey, r.Index, r.Index != nil)
			}
			processInstance(rkey, fullAddr, m.Address, r.Type, r.Name, r.Index, r.Index != nil, r.Values, r.DependsOn)
		}
		for i := range m.ChildModules {
			walkShowMod(&m.ChildModules[i])
		}
	}

	for _, raw := range rawStates {
		var st tfStateV4
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, fmt.Errorf("parse terraform state JSON: %w", err)
		}
		if st.Values != nil && st.Values.RootModule != nil {
			walkShowMod(st.Values.RootModule)
		}
		for _, res := range st.Resources {
			if res.Mode != "" && res.Mode != "managed" {
				continue
			}
			rkey := res.Type + "." + res.Name
			if res.Module != "" {
				rkey = res.Module + "." + rkey
			}
			multi := len(res.Instances) > 1
			for i, inst := range res.Instances {
				idxKey := inst.IndexKey
				hasIdx := idxKey != nil
				if idxKey == nil {
					idxKey = i
				}
				fullAddr := formatTFAddress(rkey, idxKey, hasIdx)
				processInstance(rkey, fullAddr, res.Module, res.Type, res.Name, idxKey, multi, inst.Attributes, inst.Dependencies)
			}
		}
	}

	type edgeKey struct {
		from string
		to   string
		kind model.EdgeKind
	}
	seenEdges := make(map[edgeKey]bool)
	addEdge := func(from, to string, kind model.EdgeKind) {
		if from == "" || to == "" || from == to {
			return
		}
		k := edgeKey{from, to, kind}
		if seenEdges[k] {
			return
		}
		seenEdges[k] = true
		frag.Edges = append(frag.Edges, model.Edge{From: from, To: to, Kind: kind})
	}

	routeEdgeTargets := make(map[string]bool)
	for _, pair := range pendingDNSRoutes {
		for _, dstID := range addrToIDs[pair[1]] {
			addEdge(pair[0], dstID, model.EdgeRoutesTo)
			routeEdgeTargets[pair[0]+"->"+dstID] = true
		}
	}
	for _, pair := range pendingDeps {
		for _, dstID := range addrToIDs[pair[1]] {
			if routeEdgeTargets[pair[0]+"->"+dstID] {
				continue
			}
			addEdge(pair[0], dstID, model.EdgeDependsOn)
		}
	}
	for _, pair := range pendingReplicas {
		if srcEntID, ok := tfIDToEntID[pair[0]]; ok {
			addEdge(srcEntID, pair[1], model.EdgeReplicatesTo)
		}
	}
	for _, pair := range pendingClusterMembers {
		if clEntID, ok := clusterIDToEntID[pair[1]]; ok {
			addEdge(pair[0], clEntID, model.EdgeMemberOf)
		}
	}

	sort.Slice(frag.Entities, func(i, j int) bool { return frag.Entities[i].ID < frag.Entities[j].ID })
	sort.Slice(frag.Edges, func(i, j int) bool {
		if frag.Edges[i].From != frag.Edges[j].From {
			return frag.Edges[i].From < frag.Edges[j].From
		}
		if frag.Edges[i].To != frag.Edges[j].To {
			return frag.Edges[i].To < frag.Edges[j].To
		}
		return frag.Edges[i].Kind < frag.Edges[j].Kind
	})
	return frag, nil
}
