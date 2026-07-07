package compliance

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/audit"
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
	Message  string `json:"message"`
}

// Generate produces a compliance report for the given request.
func (r *Reporter) Generate(ctx context.Context, req ReportRequest) (*Report, error) {
	// Validate requested frameworks exist.
	for _, fw := range req.Frameworks {
		if _, ok := r.mappings[fw]; !ok {
			return nil, fmt.Errorf("unknown framework: %q", fw)
		}
	}

	// Get aggregate stats.
	stats, err := r.store.AggregateStats(ctx, req.Tenant, req.From, req.To)
	if err != nil {
		return nil, fmt.Errorf("aggregate stats: %w", err)
	}

	// Get all records for chain verification and evidence counting.
	const chainVerifyLimit = 100000
	records, total, err := r.store.QueryRecords(ctx, audit.RecordQuery{
		Tenant: req.Tenant,
		From:   req.From,
		To:     req.To,
		Limit:  chainVerifyLimit, // TODO: paginate for very large tenants
	})
	if err != nil {
		return nil, fmt.Errorf("query records: %w", err)
	}

	// Reconstruct append order from the hash links (PrevHash/ThisHash) rather
	// than sorting by timestamp — records in the same truncated-microsecond
	// tick with random UUID ids do not sort into chain order, which produced
	// false "chain broken" results. This matches the dashboard and CLI verifiers.
	ordered, ok := audit.OrderRecordsByChain(records)
	var chain ChainStatus
	if len(records) < total {
		// The window was truncated past the cap: verifying only the newest
		// chainVerifyLimit and claiming "all verified" would hide tampering in
		// older records. Report unverified rather than overstate coverage.
		chain = ChainStatus{Verified: false, Message: fmt.Sprintf("Only %d of %d records verified (window truncated at %d)", len(records), total, chainVerifyLimit)}
	} else if !ok {
		chain = ChainStatus{Verified: false, Message: "Chain links are branched or incomplete"}
	} else {
		records = ordered // use canonical order for downstream evidence counting too
		v := audit.Verifier{}
		vr := v.Verify(records)
		chain = ChainStatus{Verified: vr.OK}
		if vr.OK {
			chain.Message = fmt.Sprintf("All %d records verified", len(records))
		} else {
			chain.Message = fmt.Sprintf("Chain broken at record %s", vr.BrokenAtID)
		}
	}

	// Build framework reports.
	var frameworks []FrameworkReport
	for _, fwName := range req.Frameworks {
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
				Status:      ctrl.Status,
			}
			for _, ev := range ctrl.SatisfiedBy {
				count := countEvidence(records, ev.EvidenceQuery)
				cr.EvidenceItems = append(cr.EvidenceItems, EvidenceReport{
					Capability: ev.Capability,
					Label:      ev.EvidenceLabel,
					Count:      count,
				})
			}
			fr.Controls = append(fr.Controls, cr)
		}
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

// countEvidence evaluates a simple predicate against each record and returns the
// number of matches. Supported patterns:
//   - "field = 'value'"        — field equals value
//   - "field != 'value'"       — field not equals value
//   - "field IS NOT NULL"      — field is not empty/nil
//   - "field != '{}'"          — array field is not empty
func countEvidence(records []audit.Record, predicate string) int {
	pred := parsePredicate(predicate)
	if pred == nil {
		return 0
	}
	count := 0
	for i := range records {
		if pred(&records[i]) {
			count++
		}
	}
	return count
}

type predicateFunc func(*audit.Record) bool

func parsePredicate(s string) predicateFunc {
	s = strings.TrimSpace(s)

	// "field IS NOT NULL"
	if strings.HasSuffix(strings.ToUpper(s), " IS NOT NULL") {
		field := strings.TrimSpace(s[:len(s)-len(" IS NOT NULL")])
		return func(r *audit.Record) bool {
			v := fieldValue(r, field)
			return v != "" && v != "<nil>"
		}
	}

	// "field != 'value'"
	if parts := splitOp(s, "!="); parts != nil {
		field, val := parts[0], parts[1]
		return func(r *audit.Record) bool {
			return fieldValue(r, field) != val
		}
	}

	// "field = 'value'"
	if parts := splitOp(s, "="); parts != nil {
		field, val := parts[0], parts[1]
		return func(r *audit.Record) bool {
			return fieldValue(r, field) == val
		}
	}

	return nil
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
		if r.IdentityHMAC == nil {
			return "<nil>"
		}
		return "present"
	case "this_hash":
		if r.ThisHash == nil {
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
