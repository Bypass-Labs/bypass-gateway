// Package audit provides the core audit record type and hash-chain computation
// for the AI Gateway compliance system.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// LegacyHashVersion is the canonical representation used by records
	// written before the representation was explicitly versioned.
	LegacyHashVersion = 1
	// CurrentHashVersion is used for every newly persisted audit record.
	CurrentHashVersion = 2
)

// ErrUnsupportedHashVersion means the record names a canonical hash format
// this binary cannot safely reproduce.
var ErrUnsupportedHashVersion = errors.New("unsupported audit hash version")

// Record is a single audit entry for one gateway request decision.
type Record struct {
	ID                    string          `json:"id"`
	Ts                    time.Time       `json:"ts"`
	Tenant                string          `json:"tenant"`
	IdentityHMAC          []byte          `json:"identity_hmac"`
	AuthMethod            string          `json:"auth_method"`
	SourceIPHMAC          []byte          `json:"source_ip_hmac,omitempty"`
	SessionID             string          `json:"session_id,omitempty"`
	Role                  string          `json:"role"`
	PolicyVersion         string          `json:"policy_version"`
	CatalogVersion        string          `json:"catalog_version"`
	Model                 string          `json:"model,omitempty"`
	ToolsRequested        []string        `json:"tools_requested"`
	ToolsStripped         []string        `json:"tools_stripped"`
	ToolCallsEmitted      []ToolCallEntry `json:"tool_calls_emitted"`
	DetectionVerdict      string          `json:"detection_verdict"`
	DetectionRulesMatched []string        `json:"detection_rules_matched"`
	RuleOutcomes          []RuleOutcome   `json:"rule_outcomes,omitempty"`
	Verdict               string          `json:"verdict"`
	VerdictSource         string          `json:"verdict_source"`
	VerdictReasonCode     string          `json:"verdict_reason_code"`
	LatencyMs             int             `json:"latency_ms"`
	HashVersion           int             `json:"hash_version,omitempty"`
	PrevHash              []byte          `json:"-"`
	ThisHash              []byte          `json:"-"`
}

// RuleOutcome is the immutable policy metadata for one rule that matched a
// gateway request. PolicyVersion on the parent Record identifies the exact
// published tenant policy; RuleVersion identifies the managed pack or custom
// rule revision evaluated within that policy.
type RuleOutcome struct {
	RuleID           string `json:"rule_id"`
	RuleVersion      string `json:"rule_version"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
	Outcome          string `json:"outcome"`
	OverrideApplied  bool   `json:"override_applied"`
}

// ToolCallEntry records a single tool call within a request.
type ToolCallEntry struct {
	Name    string `json:"name"`
	ArgHash string `json:"arg_hash"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
}

// RoleStats holds aggregated audit metrics for a single role, used by the
// interaction evidence view.
type RoleStats struct {
	Role         string    `json:"role"`
	Interactions int       `json:"interactions"`
	UniqueUsers  int       `json:"unique_users"`
	Blocked      int       `json:"blocked"`
	Attacks      int       `json:"attacks"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}

// canonicalForm is the private struct used for deterministic JSON serialisation.
// Fields are in alphabetical order by JSON tag to guarantee field ordering.
type canonicalFormV1 struct {
	AuthMethod            string          `json:"auth_method"`
	CatalogVersion        string          `json:"catalog_version"`
	DetectionRulesMatched []string        `json:"detection_rules_matched"`
	DetectionVerdict      string          `json:"detection_verdict"`
	ID                    string          `json:"id"`
	IdentityHMAC          string          `json:"identity_hmac"`
	LatencyMs             int             `json:"latency_ms"`
	Model                 string          `json:"model"`
	PolicyVersion         string          `json:"policy_version"`
	Role                  string          `json:"role"`
	RuleOutcomes          []RuleOutcome   `json:"rule_outcomes,omitempty"`
	SessionID             string          `json:"session_id"`
	SourceIPHMAC          string          `json:"source_ip_hmac"`
	Tenant                string          `json:"tenant"`
	ToolCallsEmitted      []ToolCallEntry `json:"tool_calls_emitted"`
	ToolsRequested        []string        `json:"tools_requested"`
	ToolsStripped         []string        `json:"tools_stripped"`
	Ts                    string          `json:"ts"`
	Verdict               string          `json:"verdict"`
	VerdictReasonCode     string          `json:"verdict_reason_code"`
	VerdictSource         string          `json:"verdict_source"`
}

// canonicalFormV2 binds the canonical representation to an explicit format
// version. Keep fields ordered alphabetically by JSON tag.
type canonicalFormV2 struct {
	AuthMethod            string          `json:"auth_method"`
	CatalogVersion        string          `json:"catalog_version"`
	DetectionRulesMatched []string        `json:"detection_rules_matched"`
	DetectionVerdict      string          `json:"detection_verdict"`
	HashVersion           int             `json:"hash_version"`
	ID                    string          `json:"id"`
	IdentityHMAC          string          `json:"identity_hmac"`
	LatencyMs             int             `json:"latency_ms"`
	Model                 string          `json:"model"`
	PolicyVersion         string          `json:"policy_version"`
	Role                  string          `json:"role"`
	RuleOutcomes          []RuleOutcome   `json:"rule_outcomes,omitempty"`
	SessionID             string          `json:"session_id"`
	SourceIPHMAC          string          `json:"source_ip_hmac"`
	Tenant                string          `json:"tenant"`
	ToolCallsEmitted      []ToolCallEntry `json:"tool_calls_emitted"`
	ToolsRequested        []string        `json:"tools_requested"`
	ToolsStripped         []string        `json:"tools_stripped"`
	Ts                    string          `json:"ts"`
	Verdict               string          `json:"verdict"`
	VerdictReasonCode     string          `json:"verdict_reason_code"`
	VerdictSource         string          `json:"verdict_source"`
}

func strs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func entries(e []ToolCallEntry) []ToolCallEntry {
	if e == nil {
		return []ToolCallEntry{}
	}
	return e
}

// EffectiveHashVersion returns the canonical format used by r. Zero means a
// transient record that has not been persisted yet and therefore uses the
// current format. Rows loaded from storage always carry an explicit version.
func (r Record) EffectiveHashVersion() int {
	if r.HashVersion == 0 {
		return CurrentHashVersion
	}
	return r.HashVersion
}

// CanonicalJSON returns deterministic, versioned JSON for r, excluding
// PrevHash and ThisHash. Byte slices are hex-encoded; timestamps are
// RFC3339Nano UTC; nil slices become [].
func (r Record) CanonicalJSON() ([]byte, error) {
	legacy := canonicalFormV1{
		AuthMethod:            r.AuthMethod,
		CatalogVersion:        r.CatalogVersion,
		DetectionRulesMatched: strs(r.DetectionRulesMatched),
		DetectionVerdict:      r.DetectionVerdict,
		ID:                    r.ID,
		IdentityHMAC:          hex.EncodeToString(r.IdentityHMAC),
		LatencyMs:             r.LatencyMs,
		Model:                 r.Model,
		PolicyVersion:         r.PolicyVersion,
		Role:                  r.Role,
		RuleOutcomes:          ruleOutcomes(r.RuleOutcomes),
		SessionID:             r.SessionID,
		SourceIPHMAC:          hex.EncodeToString(r.SourceIPHMAC),
		Tenant:                r.Tenant,
		ToolCallsEmitted:      entries(r.ToolCallsEmitted),
		ToolsRequested:        strs(r.ToolsRequested),
		ToolsStripped:         strs(r.ToolsStripped),
		Ts:                    r.Ts.UTC().Format(time.RFC3339Nano),
		Verdict:               r.Verdict,
		VerdictReasonCode:     r.VerdictReasonCode,
		VerdictSource:         r.VerdictSource,
	}
	switch version := r.EffectiveHashVersion(); version {
	case LegacyHashVersion:
		// This must remain byte-for-byte identical to the historical canonical
		// representation. In particular, it has no hash_version member.
		return json.Marshal(legacy)
	case CurrentHashVersion:
		return json.Marshal(canonicalFormV2{
			AuthMethod:            legacy.AuthMethod,
			CatalogVersion:        legacy.CatalogVersion,
			DetectionRulesMatched: legacy.DetectionRulesMatched,
			DetectionVerdict:      legacy.DetectionVerdict,
			HashVersion:           CurrentHashVersion,
			ID:                    legacy.ID,
			IdentityHMAC:          legacy.IdentityHMAC,
			LatencyMs:             legacy.LatencyMs,
			Model:                 legacy.Model,
			PolicyVersion:         legacy.PolicyVersion,
			Role:                  legacy.Role,
			RuleOutcomes:          legacy.RuleOutcomes,
			SessionID:             legacy.SessionID,
			SourceIPHMAC:          legacy.SourceIPHMAC,
			Tenant:                legacy.Tenant,
			ToolCallsEmitted:      legacy.ToolCallsEmitted,
			ToolsRequested:        legacy.ToolsRequested,
			ToolsStripped:         legacy.ToolsStripped,
			Ts:                    legacy.Ts,
			Verdict:               legacy.Verdict,
			VerdictReasonCode:     legacy.VerdictReasonCode,
			VerdictSource:         legacy.VerdictSource,
		})
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedHashVersion, version)
	}
}

func ruleOutcomes(outcomes []RuleOutcome) []RuleOutcome {
	if len(outcomes) == 0 {
		// Omitting this newly introduced field preserves the canonical bytes and
		// hashes of records written before structured rule outcomes existed.
		return nil
	}
	return append([]RuleOutcome(nil), outcomes...)
}

// ComputeHash computes SHA-256(prevHash || canonicalJSON(r)).
// If PrevHash is nil, 32 zero bytes are used (first record in chain).
// The resulting 32-byte hash is returned but not stored on r.
func (r Record) ComputeHash() ([]byte, error) {
	prev := r.PrevHash
	if prev == nil {
		prev = make([]byte, 32)
	}

	cj, err := r.CanonicalJSON()
	if err != nil {
		return nil, err
	}

	h := sha256.New()
	h.Write(prev)
	h.Write(cj)
	return h.Sum(nil), nil
}
