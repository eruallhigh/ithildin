package model

// SchemaVersion is the canonical version identifier for ithildin/v1 documents.
const SchemaVersion = "ithildin/v1"

// EntityKind classifies an infrastructure, platform, software, or operational entity.
type EntityKind string

const (
	KindNetwork  EntityKind = "network"
	KindVIP      EntityKind = "vip"
	KindDNSZone  EntityKind = "dns_zone"
	KindHost     EntityKind = "host"
	KindCluster  EntityKind = "cluster"
	KindCompute  EntityKind = "compute"
	KindWorkload EntityKind = "workload"
	KindStorage  EntityKind = "storage"
	KindDatabase EntityKind = "database"
	KindRoute    EntityKind = "route"
	KindCodeUnit EntityKind = "code_unit"
	KindBackup   EntityKind = "backup"
	KindMonitor  EntityKind = "monitor"
	KindRunbook  EntityKind = "runbook"
)

// AllEntityKinds returns the canonical ordered list of valid EntityKinds.
var AllEntityKinds = []EntityKind{
	KindNetwork,
	KindVIP,
	KindDNSZone,
	KindHost,
	KindCluster,
	KindCompute,
	KindWorkload,
	KindStorage,
	KindDatabase,
	KindRoute,
	KindCodeUnit,
	KindBackup,
	KindMonitor,
	KindRunbook,
}

// IsValid reports whether k is a recognized EntityKind.
func (k EntityKind) IsValid() bool {
	for _, v := range AllEntityKinds {
		if k == v {
			return true
		}
	}
	return false
}

// EdgeKind classifies a directed relationship between two entities.
type EdgeKind string

const (
	EdgeHosts        EdgeKind = "hosts"
	EdgeMemberOf     EdgeKind = "member_of"
	EdgeRunsOn       EdgeKind = "runs_on"
	EdgeRoutesTo     EdgeKind = "routes_to"
	EdgeDependsOn    EdgeKind = "depends_on"
	EdgeMounts       EdgeKind = "mounts"
	EdgeReplicatesTo EdgeKind = "replicates_to"
	EdgeBacksUpTo    EdgeKind = "backs_up_to"
	EdgeDefinedIn    EdgeKind = "defined_in"
	EdgeGovernedBy   EdgeKind = "governed_by"
)

// AllEdgeKinds returns the canonical ordered list of valid EdgeKinds.
var AllEdgeKinds = []EdgeKind{
	EdgeHosts,
	EdgeMemberOf,
	EdgeRunsOn,
	EdgeRoutesTo,
	EdgeDependsOn,
	EdgeMounts,
	EdgeReplicatesTo,
	EdgeBacksUpTo,
	EdgeDefinedIn,
	EdgeGovernedBy,
}

// IsValid reports whether k is a recognized EdgeKind.
func (k EdgeKind) IsValid() bool {
	for _, v := range AllEdgeKinds {
		if k == v {
			return true
		}
	}
	return false
}

// EntityStatus represents operational health of an entity.
type EntityStatus string

const (
	StatusHealthy  EntityStatus = "healthy"
	StatusDegraded EntityStatus = "degraded"
	StatusDown     EntityStatus = "down"
	StatusStopped  EntityStatus = "stopped"
	StatusUnknown  EntityStatus = "unknown"
)

// Criticality ranks business/operational importance.
type Criticality string

const (
	CriticalityCritical Criticality = "critical"
	CriticalityHigh     Criticality = "high"
	CriticalityMedium   Criticality = "medium"
	CriticalityLow      Criticality = "low"
)

// EdgeCriticality indicates whether a dependency failure causes outage or degradation.
type EdgeCriticality string

const (
	EdgeCriticalityHard EdgeCriticality = "hard"
	EdgeCriticalitySoft EdgeCriticality = "soft"
)

// QuorumSpec defines voting/consensus requirements for a cluster or replicated group.
type QuorumSpec struct {
	Required int    `yaml:"required" json:"required"`
	Total    int    `yaml:"total,omitempty" json:"total,omitempty"`
	Role     string `yaml:"role,omitempty" json:"role,omitempty"`
}

// Entity is a node in the canonical cross-layer architecture graph.
type Entity struct {
	ID          string         `yaml:"id" json:"id"`
	Kind        EntityKind     `yaml:"kind" json:"kind"`
	Name        string         `yaml:"name" json:"name"`
	Layer       string         `yaml:"layer,omitempty" json:"layer,omitempty"`
	Description string         `yaml:"description,omitempty" json:"description,omitempty"`
	Status      EntityStatus   `yaml:"status,omitempty" json:"status,omitempty"`
	Criticality Criticality    `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	Collector   string         `yaml:"collector,omitempty" json:"collector,omitempty"`
	Aliases     []string       `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Tags        []string       `yaml:"tags,omitempty" json:"tags,omitempty"`
	Addresses   []string       `yaml:"addresses,omitempty" json:"addresses,omitempty"`
	Attributes  map[string]any `yaml:"attributes,omitempty" json:"attributes,omitempty"`
	Quorum      *QuorumSpec    `yaml:"quorum,omitempty" json:"quorum,omitempty"`
	SourceFile  string         `yaml:"-" json:"source_file,omitempty"`
	Declared    bool           `yaml:"-" json:"declared,omitempty"`
	Observed    bool           `yaml:"-" json:"observed,omitempty"`
}

// Edge is a directed relationship between two entities.
type Edge struct {
	From        string          `yaml:"from" json:"from"`
	To          string          `yaml:"to" json:"to"`
	Kind        EdgeKind        `yaml:"kind" json:"kind"`
	Criticality EdgeCriticality `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	Label       string          `yaml:"label,omitempty" json:"label,omitempty"`
	Attributes  map[string]any  `yaml:"attributes,omitempty" json:"attributes,omitempty"`
	SourceFile  string          `yaml:"-" json:"source_file,omitempty"`
	Declared    bool            `yaml:"-" json:"declared,omitempty"`
	Observed    bool            `yaml:"-" json:"observed,omitempty"`
}

// EffectiveCriticality returns the explicit criticality or the default for the edge kind.
func (e Edge) EffectiveCriticality() EdgeCriticality {
	if e.Criticality == EdgeCriticalityHard || e.Criticality == EdgeCriticalitySoft {
		return e.Criticality
	}
	switch e.Kind {
	case EdgeHosts, EdgeRunsOn, EdgeMounts, EdgeDependsOn, EdgeRoutesTo:
		return EdgeCriticalityHard
	default:
		return EdgeCriticalitySoft
	}
}

// GuardrailSelector matches guardrails to entities.
type GuardrailSelector struct {
	EntityIDs []string     `yaml:"entity_ids,omitempty" json:"entity_ids,omitempty"`
	Kinds     []EntityKind `yaml:"kinds,omitempty" json:"kinds,omitempty"`
	Tags      []string     `yaml:"tags,omitempty" json:"tags,omitempty"`
}

// PreflightCheck defines a structured safety condition evaluated before an action.
type PreflightCheck struct {
	Type    string `yaml:"type" json:"type"` // cluster_quorum_survives | peer_healthy | no_active_drift | custom_cmd
	Target  string `yaml:"target,omitempty" json:"target,omitempty"`
	Command string `yaml:"command,omitempty" json:"command,omitempty"`
	Message string `yaml:"message,omitempty" json:"message,omitempty"`
	MaxAge  string `yaml:"max_age,omitempty" json:"max_age,omitempty"`
}

// Guardrail defines an executable safety rule attached to matching entities and actions.
type Guardrail struct {
	ID         string            `yaml:"id" json:"id"`
	Name       string            `yaml:"name" json:"name"`
	Severity   string            `yaml:"severity" json:"severity"` // block | warn
	AppliesTo  GuardrailSelector `yaml:"applies_to" json:"applies_to"`
	Actions    []string          `yaml:"actions" json:"actions"`
	Message    string            `yaml:"message" json:"message"`
	RunbookID  string            `yaml:"runbook_id,omitempty" json:"runbook_id,omitempty"`
	Checks     []PreflightCheck  `yaml:"checks,omitempty" json:"checks,omitempty"`
	SourceFile string            `yaml:"-" json:"source_file,omitempty"`
}

// Runbook describes an operational procedure linked to entities or guardrails.
type Runbook struct {
	ID          string   `yaml:"id" json:"id"`
	Name        string   `yaml:"name" json:"name"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Commands    []string `yaml:"commands,omitempty" json:"commands,omitempty"`
	DocPath     string   `yaml:"doc_path,omitempty" json:"doc_path,omitempty"`
	SourceFile  string   `yaml:"-" json:"source_file,omitempty"`
}

// IntentDocument represents one or more merged YAML intent files in .ithildin/intent/.
type IntentDocument struct {
	APIVersion string      `yaml:"apiVersion" json:"apiVersion"`
	Entities   []Entity    `yaml:"entities,omitempty" json:"entities,omitempty"`
	Edges      []Edge      `yaml:"edges,omitempty" json:"edges,omitempty"`
	Guardrails []Guardrail `yaml:"guardrails,omitempty" json:"guardrails,omitempty"`
	Runbooks   []Runbook   `yaml:"runbooks,omitempty" json:"runbooks,omitempty"`
}

// GraphFragment is the JSON contract emitted by every built-in or external collector plugin.
type GraphFragment struct {
	Collector   string   `json:"collector"`
	CollectedAt string   `json:"collected_at"`
	Entities    []Entity `json:"entities,omitempty"`
	Edges       []Edge   `json:"edges,omitempty"`
	Warnings    []string `json:"warnings,omitempty"`
}

// ObservedState stores all collected fragments cached under .ithildin/state/observed.json.
type ObservedState struct {
	APIVersion  string          `json:"apiVersion"`
	CollectedAt string          `json:"collected_at"`
	Fragments   []GraphFragment `json:"fragments"`
}

// CollectorConfig configures a built-in or external collector plugin in .ithildin/config.yaml.
type CollectorConfig struct {
	Name    string         `yaml:"name" json:"name"`
	Type    string         `yaml:"type" json:"type"`
	Enabled bool           `yaml:"enabled" json:"enabled"`
	Target  map[string]any `yaml:"target,omitempty" json:"target,omitempty"`
}

// ProjectMeta describes the repository using ithildin.
type ProjectMeta struct {
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// DriftConfig tunes how drift findings are filtered for noisy auto-discovered resources.
type DriftConfig struct {
	IgnoreUnmanagedKinds    []EntityKind `yaml:"ignore_unmanaged_kinds,omitempty" json:"ignore_unmanaged_kinds,omitempty"`
	IgnoreUnmanagedPrefixes []string     `yaml:"ignore_unmanaged_prefixes,omitempty" json:"ignore_unmanaged_prefixes,omitempty"`
	MaxObservedAge          string       `yaml:"max_observed_age,omitempty" json:"max_observed_age,omitempty"`
}

// PublisherConfig defines a derived view written by `ithildin publish`.
type PublisherConfig struct {
	Name     string   `yaml:"name" json:"name"`
	Format   string   `yaml:"format" json:"format"` // markdown | likec4 | mermaid | html | json | agent-guide
	Output   string   `yaml:"output" json:"output"`
	Enabled  *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	PostHook []string `yaml:"post_hook,omitempty" json:"post_hook,omitempty"`
}

// IsEnabled reports whether the publisher is active (defaults to true when omitted).
func (p PublisherConfig) IsEnabled() bool {
	if p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

// PolicyConfig configures default preflight enforcement when no explicit guardrail matches.
type PolicyConfig struct {
	DefaultOnImpact map[string]string `yaml:"default_on_impact,omitempty" json:"default_on_impact,omitempty"`
}

// Config represents .ithildin/config.yaml.
type Config struct {
	APIVersion string            `yaml:"apiVersion" json:"apiVersion"`
	Project    ProjectMeta       `yaml:"project" json:"project"`
	Drift      DriftConfig       `yaml:"drift,omitempty" json:"drift,omitempty"`
	Policy     PolicyConfig      `yaml:"policy,omitempty" json:"policy,omitempty"`
	Collectors []CollectorConfig `yaml:"collectors,omitempty" json:"collectors,omitempty"`
	Publishers []PublisherConfig `yaml:"publishers,omitempty" json:"publishers,omitempty"`
	Exporters  map[string]any    `yaml:"exporters,omitempty" json:"exporters,omitempty"`
}

// DriftKind classifies a divergence between declared intent and observed state.
type DriftKind string

const (
	DriftMissing     DriftKind = "MISSING"
	DriftUnmanaged   DriftKind = "UNMANAGED"
	DriftConfigDrift DriftKind = "CONFIG_DRIFT"
	DriftDegraded    DriftKind = "DEGRADED"
)

// DriftFinding describes a single reconciliation issue.
type DriftFinding struct {
	Kind     DriftKind `json:"kind"`
	Severity string    `json:"severity"` // critical | warning | info
	EntityID string    `json:"entity_id"`
	Field    string    `json:"field,omitempty"`
	Declared any       `json:"declared,omitempty"`
	Observed any       `json:"observed,omitempty"`
	Message  string    `json:"message"`
}

// ImpactSeverity ranks the effect of a failure or action.
type ImpactSeverity string

const (
	ImpactSafe     ImpactSeverity = "SAFE"
	ImpactDegraded ImpactSeverity = "DEGRADED"
	ImpactOutage   ImpactSeverity = "OUTAGE"
	ImpactCritical ImpactSeverity = "CRITICAL"
)

// ImpactItem represents a single affected entity in a blast-radius report.
type ImpactItem struct {
	EntityID    string         `json:"entity_id"`
	Name        string         `json:"name"`
	Kind        EntityKind     `json:"kind"`
	Criticality Criticality    `json:"criticality,omitempty"`
	Severity    ImpactSeverity `json:"severity"` // DEGRADED | OUTAGE
	Reason      string         `json:"reason"`
	Depth       int            `json:"depth"`
	CauseID     string         `json:"cause_id,omitempty"`
}

// QuorumEffect captures how a cluster's voting/quorum margin changes under failure.
type QuorumEffect struct {
	ClusterID  string         `json:"cluster_id"`
	Name       string         `json:"name"`
	Total      int            `json:"total"`
	Required   int            `json:"required"`
	Surviving  int            `json:"surviving"`
	Status     ImpactSeverity `json:"status"` // SAFE | DEGRADED | OUTAGE
	LostMember string         `json:"lost_member"`
}

// CheckResult reports the outcome of a single preflight check.
type CheckResult struct {
	Type    string `json:"type"`
	Target  string `json:"target,omitempty"`
	Status  string `json:"status"` // PASS | WARN | BLOCK | MANUAL
	Message string `json:"message"`
	Command string `json:"command,omitempty"`
}

// GuardrailEvaluation captures a matched guardrail and its check results.
type GuardrailEvaluation struct {
	GuardrailID string        `json:"guardrail_id"`
	Name        string        `json:"name"`
	Severity    string        `json:"severity"` // block | warn
	Outcome     string        `json:"outcome"`  // PASS | WARN | BLOCK
	Message     string        `json:"message"`
	RunbookID   string        `json:"runbook_id,omitempty"`
	Checks      []CheckResult `json:"checks,omitempty"`
}

// ImpactReport summarizes the full cross-layer blast radius of an entity action/failure.
type ImpactReport struct {
	TargetID        string                `json:"target_id"`
	TargetName      string                `json:"target_name"`
	Action          string                `json:"action"`
	OverallSeverity ImpactSeverity        `json:"overall_severity"`
	Direct          []ImpactItem          `json:"direct,omitempty"`
	Transitive      []ImpactItem          `json:"transitive,omitempty"`
	QuorumEffects   []QuorumEffect        `json:"quorum_effects,omitempty"`
	Guardrails      []GuardrailEvaluation `json:"guardrails,omitempty"`
	Runbooks        []Runbook             `json:"runbooks,omitempty"`
}

// SPOFEntry represents a single detected single point of failure.
type SPOFEntry struct {
	EntityID         string      `json:"entity_id"`
	Name             string      `json:"name"`
	Kind             EntityKind  `json:"kind"`
	Layer            string      `json:"layer,omitempty"`
	CriticalOutages  int         `json:"critical_outages"`
	TotalOutages     int         `json:"total_outages"`
	DegradedCount    int         `json:"degraded_count"`
	AffectedCritical []string    `json:"affected_critical,omitempty"`
	AffectedOutages  []string    `json:"affected_outages,omitempty"`
	Criticality      Criticality `json:"criticality,omitempty"`
}

// SPOFReport holds ranked single points of failure detected automatically from the graph.
type SPOFReport struct {
	Count   int         `json:"count"`
	Entries []SPOFEntry `json:"entries"`
}

// PreflightReport summarizes guardrail enforcement before executing an action on an entity.
type PreflightReport struct {
	TargetID   string                `json:"target_id"`
	Action     string                `json:"action"`
	Decision   string                `json:"decision"` // PASS | WARN | BLOCK
	Guardrails []GuardrailEvaluation `json:"guardrails,omitempty"`
	Runbooks   []Runbook             `json:"runbooks,omitempty"`
	Impact     ImpactSeverity        `json:"impact"`
}
