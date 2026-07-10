package compliance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/audit"
)

// ErrUnknownFramework is returned when a report requests a framework that is
// not present in the reporter's mappings.
var ErrUnknownFramework = errors.New("unknown framework")

const (
	// AssessmentUnknown means there were no audit records in the requested
	// window, so the control could not be assessed.
	AssessmentUnknown = "unknown"
	// AssessmentNotEvidenced means records existed, but none matched the
	// control's declared evidence requirements.
	AssessmentNotEvidenced = "not_evidenced"
	// AssessmentPartial means only some of the declared evidence requirements
	// were observed.
	AssessmentPartial = "partial"
	// AssessmentUnverified means evidence was observed but its audit chain could
	// not be completely verified.
	AssessmentUnverified = "unverified"
	// AssessmentSatisfied means every declared evidence requirement was observed
	// in a completely verified audit chain.
	AssessmentSatisfied = "satisfied"
	// AssessmentPlanned means the mapping declares the control as not yet
	// implemented, so matching records cannot promote it to satisfied.
	AssessmentPlanned = "planned"

	ChainVerified   = "verified"
	ChainUnknown    = "unknown"
	ChainUnverified = "unverified"
)

// ReportDataSource is the read interface for generating compliance reports.
// PGAuditStore satisfies this interface.
type ReportDataSource interface {
	QueryRecords(ctx context.Context, q audit.RecordQuery) ([]audit.Record, int, error)
	AggregateStats(ctx context.Context, tenant string, from, to time.Time) (*audit.AuditStats, error)
}

// Reporter generates compliance reports by combining audit data with framework mappings.
type Reporter struct {
	store    ReportDataSource
	mappings map[string]*FrameworkMapping
}

// NewReporter returns a Reporter backed by store with the given framework mappings.
func NewReporter(store ReportDataSource, mappings map[string]*FrameworkMapping) *Reporter {
	return &Reporter{store: store, mappings: mappings}
}

// ReportRequest specifies which tenant, frameworks, and time window to report on.
type ReportRequest struct {
	Tenant     string
	Frameworks []string
	From       time.Time
	To         time.Time
}

// Report is the complete compliance report output.
type Report struct {
	Tenant         string            `json:"tenant"`
	Frameworks     []FrameworkReport `json:"frameworks"`
	Stats          audit.AuditStats  `json:"stats"`
	ChainIntegrity ChainStatus       `json:"chain_integrity"`
	GeneratedAt    time.Time         `json:"generated_at"`
	GatewayVersion string            `json:"gateway_version"`
}

// FrameworkReport holds the compliance assessment for one framework.
type FrameworkReport struct {
	Framework string          `json:"framework"`
	Version   string          `json:"version"`
	Status    string          `json:"status"`
	Controls  []ControlReport `json:"controls"`
}

// ControlReport is the assessment of a single control.
type ControlReport struct {
	ID            string           `json:"id"`
	Title         string           `json:"title"`
	Description   string           `json:"description"`
	Status        string           `json:"status"`
	EvidenceItems []EvidenceReport `json:"evidence_items"`
}

// EvidenceReport pairs an evidence label with its count.
type EvidenceReport struct {
	Capability string `json:"capability"`
	Label      string `json:"label"`
	Count      int    `json:"count"`
}

// ChainStatus reports hash-chain integrity.
type ChainStatus struct {
	Verified bool   `json:"verified"`
	Status   string `json:"status"`
	Message  string `json:"message"`
}

// Generate produces a compliance report for the given request.
func (r *Reporter) Generate(ctx context.Context, req ReportRequest) (*Report, error) {
	// Canonicalise aliases used by older clients before validating. De-duplicate
	// aliases so a request such as ["pci", "pcidss"] produces one assessment.
	frameworkNames := make([]string, 0, len(req.Frameworks))
	seenFrameworks := make(map[string]struct{}, len(req.Frameworks))
	for _, requested := range req.Frameworks {
		fw := canonicalFrameworkID(requested)
		if _, ok := r.mappings[fw]; !ok {
			return nil, fmt.Errorf("%w: %q", ErrUnknownFramework, requested)
		}
		if _, seen := seenFrameworks[fw]; seen {
			continue
		}
		seenFrameworks[fw] = struct{}{}
		frameworkNames = append(frameworkNames, fw)
	}

	// Freeze open-ended report windows so aggregate and paginated chain reads
	// observe the same immutable timestamp boundary.
	effectiveTo := req.To
	if effectiveTo.IsZero() {
		effectiveTo = time.Now().UTC()
	}

	// Get aggregate stats.
	stats, err := r.store.AggregateStats(ctx, req.Tenant, req.From, effectiveTo)
	if err != nil {
		return nil, fmt.Errorf("aggregate stats: %w", err)
	}

	// Parse each distinct evidence predicate once, then accumulate matches while
	// ScanChain verifies every paginated record. Full record bodies are never
	// retained solely for reporting.
	evidencePredicates := make(map[string]predicateFunc)
	for _, fwName := range frameworkNames {
		for _, ctrl := range r.mappings[fwName].Controls {
			for _, evidence := range ctrl.SatisfiedBy {
				if _, exists := evidencePredicates[evidence.EvidenceQuery]; exists {
					continue
				}
				predicate := parsePredicate(evidence.EvidenceQuery)
				if predicate == nil {
					return nil, fmt.Errorf("invalid evidence query for %s/%s: %q", fwName, ctrl.ID, evidence.EvidenceQuery)
				}
				evidencePredicates[evidence.EvidenceQuery] = predicate
			}
		}
	}
	evidenceCounts := make(map[string]int, len(evidencePredicates))
	scan, err := audit.ScanChain(ctx, r.store, audit.RecordQuery{
		Tenant: req.Tenant,
		From:   req.From,
		To:     effectiveTo,
	}, audit.DefaultChainScanPageSize, func(record audit.Record) {
		for query, predicate := range evidencePredicates {
			if predicate(&record) {
				evidenceCounts[query]++
			}
		}
	})
	if err != nil {
		return nil, fmt.Errorf("scan audit chain: %w", err)
	}

	var chain ChainStatus
	if scan.Total == 0 {
		chain = ChainStatus{Verified: false, Status: ChainUnknown, Message: "No audit records available for chain verification"}
	} else if !scan.OK {
		chain = ChainStatus{Verified: false, Status: ChainUnverified, Message: scan.Message}
	} else {
		chain = ChainStatus{Verified: true, Status: ChainVerified, Message: scan.Message}
	}

	// Build framework reports.
	var frameworks []FrameworkReport
	for _, fwName := range frameworkNames {
		m := r.mappings[fwName]
		fr := FrameworkReport{
			Framework: m.Framework,
			Version:   m.Version,
		}
		for _, ctrl := range m.Controls {
			cr := ControlReport{
				ID:          ctrl.ID,
				Title:       ctrl.Title,
				Description: ctrl.Description,
			}
			matchedEvidence := 0
			for _, ev := range ctrl.SatisfiedBy {
				count := evidenceCounts[ev.EvidenceQuery]
				if count > 0 {
					matchedEvidence++
				}
				cr.EvidenceItems = append(cr.EvidenceItems, EvidenceReport{
					Capability: ev.Capability,
					Label:      ev.EvidenceLabel,
					Count:      count,
				})
			}
			cr.Status = constrainAssessment(
				assessControl(scan.Total, len(ctrl.SatisfiedBy), matchedEvidence, chain.Verified),
				ctrl.Status,
			)
			fr.Controls = append(fr.Controls, cr)
		}
		fr.Status = assessFramework(fr.Controls)
		frameworks = append(frameworks, fr)
	}

	return &Report{
		Tenant:         req.Tenant,
		Frameworks:     frameworks,
		Stats:          *stats,
		ChainIntegrity: chain,
		GeneratedAt:    time.Now().UTC(),
		GatewayVersion: "0.1.0",
	}, nil
}

// canonicalFrameworkID maps legacy and display-oriented identifiers to the
// canonical keys used by the embedded mappings.
func canonicalFrameworkID(id string) string {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case "pci", "pci-dss", "pci_dss":
		return "pcidss"
	case "euai", "eu-ai-act", "eu_ai_act":
		return "euaiact"
	default:
		return strings.ToLower(strings.TrimSpace(id))
	}
}

func assessControl(recordCount, requirementCount, matchedCount int, chainVerified bool) string {
	if recordCount == 0 {
		return AssessmentUnknown
	}
	if requirementCount == 0 || matchedCount == 0 {
		return AssessmentNotEvidenced
	}
	if !chainVerified {
		return AssessmentUnverified
	}
	if matchedCount == requirementCount {
		return AssessmentSatisfied
	}
	return AssessmentPartial
}

func constrainAssessment(assessment, mappingStatus string) string {
	if assessment == AssessmentUnknown || assessment == AssessmentUnverified {
		return assessment
	}
	switch mappingStatus {
	case AssessmentPlanned:
		return AssessmentPlanned
	case AssessmentPartial:
		if assessment == AssessmentSatisfied {
			return AssessmentPartial
		}
	}
	return assessment
}

func assessFramework(controls []ControlReport) string {
	if len(controls) == 0 {
		return AssessmentUnknown
	}

	satisfied := 0
	planned := 0
	hasPartial := false
	hasUnverified := false
	allUnknown := true
	for _, ctrl := range controls {
		switch ctrl.Status {
		case AssessmentSatisfied:
			satisfied++
			allUnknown = false
		case AssessmentPartial:
			hasPartial = true
			allUnknown = false
		case AssessmentUnverified:
			hasUnverified = true
			allUnknown = false
		case AssessmentNotEvidenced:
			allUnknown = false
		case AssessmentPlanned:
			planned++
			allUnknown = false
		}
	}

	if satisfied == len(controls) {
		return AssessmentSatisfied
	}
	if allUnknown {
		return AssessmentUnknown
	}
	if hasUnverified {
		return AssessmentUnverified
	}
	if planned == len(controls) {
		return AssessmentPlanned
	}
	if satisfied > 0 || hasPartial || planned > 0 {
		return AssessmentPartial
	}
	return AssessmentNotEvidenced
}

// parsePredicate evaluates these supported evidence patterns:
//   - "field = 'value'"        — field equals value
//   - "field != 'value'"       — field not equals value
//   - "field IS NOT NULL"      — field is not empty/nil
//   - "field != '{}'"          — array field is not empty
type predicateFunc func(*audit.Record) bool

func parsePredicate(s string) predicateFunc {
	s = strings.TrimSpace(s)

	// "field IS NOT NULL"
	if strings.HasSuffix(strings.ToUpper(s), " IS NOT NULL") {
		field := strings.TrimSpace(s[:len(s)-len(" IS NOT NULL")])
		if !supportedEvidenceField(field) {
			return nil
		}
		return func(r *audit.Record) bool {
			v := fieldValue(r, field)
			return v != "" && v != "<nil>"
		}
	}

	// "field != 'value'"
	if parts := splitOp(s, "!="); parts != nil {
		field, val := parts[0], parts[1]
		if !supportedEvidenceField(field) || val == "" {
			return nil
		}
		return func(r *audit.Record) bool {
			actual := fieldValue(r, field)
			return actual != "" && actual != "<nil>" && actual != val
		}
	}

	// "field = 'value'"
	if parts := splitOp(s, "="); parts != nil {
		field, val := parts[0], parts[1]
		if !supportedEvidenceField(field) || val == "" {
			return nil
		}
		return func(r *audit.Record) bool {
			return fieldValue(r, field) == val
		}
	}

	return nil
}

func supportedEvidenceField(field string) bool {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "verdict_source", "auth_method", "detection_verdict", "identity_hmac",
		"this_hash", "policy_version", "catalog_version", "tools_stripped",
		"detection_rules_matched", "verdict", "model", "role":
		return true
	default:
		return false
	}
}

// splitOp splits "field op 'value'" into [field, value]. Returns nil if no match.
func splitOp(s, op string) []string {
	idx := strings.Index(s, op)
	if idx < 0 {
		return nil
	}
	// For "!=" make sure we don't match "=" inside "!="
	if op == "=" && idx > 0 && s[idx-1] == '!' {
		return nil
	}
	field := strings.TrimSpace(s[:idx])
	val := strings.TrimSpace(s[idx+len(op):])
	val = strings.Trim(val, "'")
	return []string{field, val}
}

// fieldValue extracts a named field from a Record for predicate evaluation.
func fieldValue(r *audit.Record, field string) string {
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "verdict_source":
		return r.VerdictSource
	case "auth_method":
		return r.AuthMethod
	case "detection_verdict":
		return r.DetectionVerdict
	case "identity_hmac":
		if len(r.IdentityHMAC) == 0 {
			return "<nil>"
		}
		return "present"
	case "this_hash":
		if len(r.ThisHash) == 0 {
			return "<nil>"
		}
		return "present"
	case "policy_version":
		return r.PolicyVersion
	case "catalog_version":
		return r.CatalogVersion
	case "tools_stripped":
		if len(r.ToolsStripped) == 0 {
			return "{}"
		}
		return "nonempty"
	case "detection_rules_matched":
		if len(r.DetectionRulesMatched) == 0 {
			return "{}"
		}
		return "nonempty"
	case "verdict":
		return r.Verdict
	case "model":
		return r.Model
	case "role":
		return r.Role
	default:
		return ""
	}
}
