package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func sampleRecord() Record {
	ts, _ := time.Parse(time.RFC3339Nano, "2026-01-15T10:30:00.123456789Z")
	return Record{
		ID:                    "rec-001",
		Ts:                    ts,
		Tenant:                "tenant-abc",
		IdentityHMAC:          []byte{0x01, 0x02, 0x03},
		AuthMethod:            "jwt",
		SourceIPHMAC:          []byte{0xde, 0xad, 0xbe, 0xef},
		SessionID:             "sess-xyz",
		Role:                  "analyst",
		PolicyVersion:         "v1.2.3",
		CatalogVersion:        "cat-456",
		Model:                 "claude-3-opus",
		ToolsRequested:        []string{"search", "calculator"},
		ToolsStripped:         []string{"exec"},
		ToolCallsEmitted:      []ToolCallEntry{{Name: "search", ArgHash: "aabbcc", Verdict: "allow"}},
		DetectionVerdict:      "clean",
		DetectionRulesMatched: []string{},
		Verdict:               "allow",
		VerdictSource:         "policy",
		VerdictReasonCode:     "role_allowed",
		LatencyMs:             42,
		PrevHash:              []byte{0xff, 0xee},
	}
}

func TestRecord_CanonicalJSON_Deterministic(t *testing.T) {
	r := sampleRecord()

	j1, err := r.CanonicalJSON()
	if err != nil {
		t.Fatalf("first CanonicalJSON: %v", err)
	}
	j2, err := r.CanonicalJSON()
	if err != nil {
		t.Fatalf("second CanonicalJSON: %v", err)
	}

	if !bytes.Equal(j1, j2) {
		t.Fatalf("CanonicalJSON not deterministic:\n  got1: %s\n  got2: %s", j1, j2)
	}
}

func TestRecord_CanonicalJSON_ValidJSON(t *testing.T) {
	r := sampleRecord()
	j, err := r.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}

	var out map[string]any
	if err := json.Unmarshal(j, &out); err != nil {
		t.Fatalf("output is not valid JSON: %v\noutput: %s", err, j)
	}

	// Spot-check a few expected fields are present.
	for _, key := range []string{"id", "ts", "tenant", "verdict"} {
		if _, ok := out[key]; !ok {
			t.Errorf("expected key %q missing from canonical JSON", key)
		}
	}
}

func TestRecord_CanonicalJSON_OmitsEmptyRuleOutcomesForCompatibility(t *testing.T) {
	r := sampleRecord()
	r.HashVersion = LegacyHashVersion
	r.RuleOutcomes = []RuleOutcome{}

	canonical, err := r.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(canonical, []byte(`"rule_outcomes"`)) {
		t.Fatalf("empty rule outcomes changed legacy canonical form: %s", canonical)
	}
}

func TestRecord_CanonicalJSON_VersionsAreExplicitAndCompatible(t *testing.T) {
	legacy := sampleRecord()
	legacy.HashVersion = LegacyHashVersion
	legacyJSON, err := legacy.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacyJSON, []byte(`"hash_version"`)) {
		t.Fatalf("legacy canonical JSON changed: %s", legacyJSON)
	}

	current := legacy
	current.HashVersion = CurrentHashVersion
	currentJSON, err := current.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(currentJSON, []byte(`"hash_version":2`)) {
		t.Fatalf("current canonical JSON does not bind its version: %s", currentJSON)
	}
	legacyHash, err := legacy.ComputeHash()
	if err != nil {
		t.Fatal(err)
	}
	currentHash, err := current.ComputeHash()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(legacyHash, currentHash) {
		t.Fatal("different canonical hash versions produced the same hash")
	}
}

func TestRecord_CanonicalJSON_RejectsUnknownHashVersion(t *testing.T) {
	r := sampleRecord()
	r.HashVersion = 99
	if _, err := r.ComputeHash(); !errors.Is(err, ErrUnsupportedHashVersion) {
		t.Fatalf("ComputeHash error = %v, want ErrUnsupportedHashVersion", err)
	}
}

func TestRecord_ComputeHash_IncludesRuleOutcomeMetadata(t *testing.T) {
	base := sampleRecord()
	base.RuleOutcomes = []RuleOutcome{{
		RuleID: "R-EN-PE-001", RuleVersion: "pack-v1", ConfiguredAction: "monitor",
		EffectiveAction: "block", Outcome: "block", OverrideApplied: true,
	}}
	want, err := base.ComputeHash()
	if err != nil {
		t.Fatal(err)
	}

	mutations := []struct {
		name   string
		mutate func(*RuleOutcome)
	}{
		{"rule id", func(outcome *RuleOutcome) { outcome.RuleID = "R-EN-PE-002" }},
		{"rule version", func(outcome *RuleOutcome) { outcome.RuleVersion = "pack-v2" }},
		{"configured action", func(outcome *RuleOutcome) { outcome.ConfiguredAction = "block" }},
		{"effective action", func(outcome *RuleOutcome) { outcome.EffectiveAction = "monitor" }},
		{"outcome", func(outcome *RuleOutcome) { outcome.Outcome = "monitor" }},
		{"override", func(outcome *RuleOutcome) { outcome.OverrideApplied = false }},
	}
	for _, test := range mutations {
		t.Run(test.name, func(t *testing.T) {
			changed := base
			changed.RuleOutcomes = append([]RuleOutcome(nil), base.RuleOutcomes...)
			test.mutate(&changed.RuleOutcomes[0])
			got, hashErr := changed.ComputeHash()
			if hashErr != nil {
				t.Fatal(hashErr)
			}
			if bytes.Equal(got, want) {
				t.Fatal("rule outcome mutation did not change the audit hash")
			}
		})
	}
}

func TestRecord_ComputeHash_ChainsPrevHash(t *testing.T) {
	r1 := sampleRecord()
	r1.PrevHash = []byte{0x01}
	h1, err := r1.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash r1: %v", err)
	}

	r2 := sampleRecord()
	r2.PrevHash = []byte{0x02}
	h2, err := r2.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash r2: %v", err)
	}

	if bytes.Equal(h1, h2) {
		t.Fatal("different PrevHash should produce different ThisHash, but got equal hashes")
	}
}

func TestRecord_ComputeHash_NilPrevHash(t *testing.T) {
	r := sampleRecord()
	r.PrevHash = nil

	h, err := r.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash: %v", err)
	}

	if len(h) != 32 {
		t.Fatalf("expected 32-byte hash, got %d bytes", len(h))
	}
}

func TestRecord_ComputeHash_Deterministic(t *testing.T) {
	r := sampleRecord()

	h1, err := r.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash first: %v", err)
	}
	h2, err := r.ComputeHash()
	if err != nil {
		t.Fatalf("ComputeHash second: %v", err)
	}

	if !bytes.Equal(h1, h2) {
		t.Fatalf("ComputeHash not deterministic: %x vs %x", h1, h2)
	}
}
