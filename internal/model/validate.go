package model

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	idPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]*$`)
	envRefPattern   = regexp.MustCompile(`^(\$\{[A-Za-z_][A-Za-z0-9_]*\}|env:[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*)$`)
	secretKeyTokens = []string{"password", "passwd", "secret", "api_key", "apikey", "private_key", "access_token", "auth_token", "token"}
)

// ValidationError represents a single schema or semantic validation failure.
type ValidationError struct {
	File    string
	Subject string
	Message string
}

func (e ValidationError) Error() string {
	var parts []string
	if e.File != "" {
		parts = append(parts, e.File)
	}
	if e.Subject != "" {
		parts = append(parts, e.Subject)
	}
	if len(parts) > 0 {
		return fmt.Sprintf("%s: %s", strings.Join(parts, ": "), e.Message)
	}
	return e.Message
}

// ValidateIntent checks an IntentDocument for schema, referential integrity, and secret hygiene.
func ValidateIntent(doc *IntentDocument) []ValidationError {
	return ValidateIntentWithObserved(doc, nil)
}

// ValidateIntentWithObserved checks an IntentDocument while allowing intent edges to reference
// entities present in optional observed state (e.g., linking declared intent to discovered workloads).
func ValidateIntentWithObserved(doc *IntentDocument, obs *ObservedState) []ValidationError {
	if doc == nil {
		return []ValidationError{{Message: "intent document is nil"}}
	}

	var errs []ValidationError

	if doc.APIVersion != "" && doc.APIVersion != SchemaVersion {
		errs = append(errs, ValidationError{
			Subject: "apiVersion",
			Message: fmt.Sprintf("unsupported apiVersion %q (expected %q)", doc.APIVersion, SchemaVersion),
		})
	}

	entityIDs := make(map[string]string, len(doc.Entities))
	aliasOwner := make(map[string]string)
	for _, ent := range doc.Entities {
		subject := fmt.Sprintf("entity %q", ent.ID)
		if ent.ID == "" {
			errs = append(errs, ValidationError{File: ent.SourceFile, Subject: "entity", Message: "id is required"})
			continue
		}
		if !idPattern.MatchString(ent.ID) {
			errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: "id must match ^[a-z0-9][a-z0-9._:/-]*$"})
		}
		if prevFile, dup := entityIDs[ent.ID]; dup {
			errs = append(errs, ValidationError{
				File:    ent.SourceFile,
				Subject: subject,
				Message: fmt.Sprintf("duplicate entity id (previously defined in %s)", prevFile),
			})
		} else {
			entityIDs[ent.ID] = ent.SourceFile
		}

		for _, alias := range ent.Aliases {
			if alias == "" {
				errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: "alias cannot be empty"})
				continue
			}
			if !idPattern.MatchString(alias) {
				errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("alias %q must match ^[a-z0-9][a-z0-9._:/-]*$", alias)})
				continue
			}
			if alias == ent.ID {
				errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("alias %q duplicates entity's own id", alias)})
				continue
			}
			if prev, dup := aliasOwner[alias]; dup {
				errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("duplicate alias %q (previously claimed by %q)", alias, prev)})
				continue
			}
			aliasOwner[alias] = ent.ID
		}

		if !ent.Kind.IsValid() {
			errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid kind %q", ent.Kind)})
		}
		if ent.Name == "" {
			errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: "name is required"})
		}
		if ent.Status != "" && !isValidStatus(ent.Status) {
			errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid status %q", ent.Status)})
		}
		if ent.Criticality != "" && !isValidCriticality(ent.Criticality) {
			errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid criticality %q", ent.Criticality)})
		}
		if ent.Quorum != nil {
			if ent.Quorum.Required < 1 {
				errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: "quorum.required must be >= 1"})
			}
			if ent.Quorum.Total > 0 && ent.Quorum.Required > ent.Quorum.Total {
				errs = append(errs, ValidationError{File: ent.SourceFile, Subject: subject, Message: fmt.Sprintf("quorum.required (%d) cannot exceed quorum.total (%d)", ent.Quorum.Required, ent.Quorum.Total)})
			}
		}
		errs = append(errs, scanSecrets(ent.SourceFile, subject, ent.Attributes)...)
	}

	// Check alias collisions against declared entity IDs, then register valid aliases
	// so declared edges referencing an alias validate cleanly.
	for alias, owner := range aliasOwner {
		if _, collides := entityIDs[alias]; collides {
			errs = append(errs, ValidationError{
				Subject: fmt.Sprintf("entity %q", owner),
				Message: fmt.Sprintf("alias %q conflicts with declared entity id %q", alias, alias),
			})
			continue
		}
		entityIDs[alias] = owner
	}

	runbookIDs := make(map[string]string, len(doc.Runbooks))
	for _, rb := range doc.Runbooks {
		subject := fmt.Sprintf("runbook %q", rb.ID)
		if rb.ID == "" {
			errs = append(errs, ValidationError{File: rb.SourceFile, Subject: "runbook", Message: "id is required"})
			continue
		}
		if !idPattern.MatchString(rb.ID) {
			errs = append(errs, ValidationError{File: rb.SourceFile, Subject: subject, Message: "id must match ^[a-z0-9][a-z0-9._:/-]*$"})
		}
		if prevFile, dup := runbookIDs[rb.ID]; dup {
			errs = append(errs, ValidationError{
				File:    rb.SourceFile,
				Subject: subject,
				Message: fmt.Sprintf("duplicate runbook id (previously defined in %s)", prevFile),
			})
		} else {
			runbookIDs[rb.ID] = rb.SourceFile
		}
		if rb.Name == "" {
			errs = append(errs, ValidationError{File: rb.SourceFile, Subject: subject, Message: "name is required"})
		}
	}

	observedIDs := make(map[string]bool)
	if obs != nil {
		for _, frag := range obs.Fragments {
			for _, ent := range frag.Entities {
				if ent.ID != "" {
					observedIDs[ent.ID] = true
				}
			}
		}
	}

	for _, edge := range doc.Edges {
		subject := fmt.Sprintf("edge %s -[%s]-> %s", edge.From, edge.Kind, edge.To)
		if !edge.Kind.IsValid() {
			errs = append(errs, ValidationError{File: edge.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid edge kind %q", edge.Kind)})
		}
		if _, ok := entityIDs[edge.From]; !ok && !observedIDs[edge.From] {
			errs = append(errs, ValidationError{File: edge.SourceFile, Subject: subject, Message: fmt.Sprintf("source entity %q does not exist", edge.From)})
		}
		if _, ok := entityIDs[edge.To]; !ok && !observedIDs[edge.To] {
			if edge.Kind == EdgeGovernedBy {
				if _, rbOK := runbookIDs[edge.To]; rbOK {
					continue
				}
			}
			errs = append(errs, ValidationError{File: edge.SourceFile, Subject: subject, Message: fmt.Sprintf("target entity %q does not exist", edge.To)})
		}
		if edge.Criticality != "" && edge.Criticality != EdgeCriticalityHard && edge.Criticality != EdgeCriticalitySoft {
			errs = append(errs, ValidationError{File: edge.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid edge criticality %q (expected hard or soft)", edge.Criticality)})
		}
		errs = append(errs, scanSecrets(edge.SourceFile, subject, edge.Attributes)...)
	}

	guardrailIDs := make(map[string]string, len(doc.Guardrails))
	for _, g := range doc.Guardrails {
		subject := fmt.Sprintf("guardrail %q", g.ID)
		if g.ID == "" {
			errs = append(errs, ValidationError{File: g.SourceFile, Subject: "guardrail", Message: "id is required"})
			continue
		}
		if prevFile, dup := guardrailIDs[g.ID]; dup {
			errs = append(errs, ValidationError{
				File:    g.SourceFile,
				Subject: subject,
				Message: fmt.Sprintf("duplicate guardrail id (previously defined in %s)", prevFile),
			})
		} else {
			guardrailIDs[g.ID] = g.SourceFile
		}
		if g.Severity != "block" && g.Severity != "warn" {
			errs = append(errs, ValidationError{File: g.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid severity %q (expected block or warn)", g.Severity)})
		}
		if len(g.Actions) == 0 {
			errs = append(errs, ValidationError{File: g.SourceFile, Subject: subject, Message: "at least one action is required"})
		}
		if g.RunbookID != "" {
			if _, ok := runbookIDs[g.RunbookID]; !ok {
				errs = append(errs, ValidationError{File: g.SourceFile, Subject: subject, Message: fmt.Sprintf("runbook_id %q does not exist", g.RunbookID)})
			}
		}
		for _, k := range g.AppliesTo.Kinds {
			if !k.IsValid() {
				errs = append(errs, ValidationError{File: g.SourceFile, Subject: subject, Message: fmt.Sprintf("invalid selector kind %q", k)})
			}
		}
	}

	return errs
}

// ValidateFragment validates a collector-emitted GraphFragment.
func ValidateFragment(frag *GraphFragment) []ValidationError {
	if frag == nil {
		return []ValidationError{{Message: "graph fragment is nil"}}
	}
	var errs []ValidationError
	if frag.Collector == "" {
		errs = append(errs, ValidationError{Subject: "fragment", Message: "collector name is required"})
	}
	for _, ent := range frag.Entities {
		subject := fmt.Sprintf("fragment %q entity %q", frag.Collector, ent.ID)
		if ent.ID == "" || !idPattern.MatchString(ent.ID) {
			errs = append(errs, ValidationError{Subject: subject, Message: "invalid or empty entity id"})
		}
		if !ent.Kind.IsValid() {
			errs = append(errs, ValidationError{Subject: subject, Message: fmt.Sprintf("invalid kind %q", ent.Kind)})
		}
		errs = append(errs, scanSecrets("", subject, ent.Attributes)...)
	}
	for _, edge := range frag.Edges {
		subject := fmt.Sprintf("fragment %q edge %s->%s", frag.Collector, edge.From, edge.To)
		if !edge.Kind.IsValid() {
			errs = append(errs, ValidationError{Subject: subject, Message: fmt.Sprintf("invalid edge kind %q", edge.Kind)})
		}
		if edge.From == "" || edge.To == "" {
			errs = append(errs, ValidationError{Subject: subject, Message: "from and to are required"})
		}
	}
	return errs
}

func isValidStatus(s EntityStatus) bool {
	switch s {
	case StatusHealthy, StatusDegraded, StatusDown, StatusStopped, StatusUnknown:
		return true
	default:
		return false
	}
}

func isValidCriticality(c Criticality) bool {
	switch c {
	case CriticalityCritical, CriticalityHigh, CriticalityMedium, CriticalityLow:
		return true
	default:
		return false
	}
}

func scanSecrets(file, subject string, attrs map[string]any) []ValidationError {
	if len(attrs) == 0 {
		return nil
	}
	var errs []ValidationError
	for k, v := range attrs {
		lower := strings.ToLower(k)
		switch val := v.(type) {
		case map[string]any:
			errs = append(errs, scanSecrets(file, subject+"."+k, val)...)
		case string:
			if looksLikeSecretKey(lower) && val != "" && !envRefPattern.MatchString(strings.TrimSpace(val)) {
				errs = append(errs, ValidationError{
					File:    file,
					Subject: subject,
					Message: fmt.Sprintf("attribute %q looks like a plaintext secret; use an env reference like ${VAR_NAME} or env:VAR_NAME", k),
				})
			}
		}
	}
	return errs
}

func looksLikeSecretKey(lower string) bool {
	for _, tok := range secretKeyTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}
