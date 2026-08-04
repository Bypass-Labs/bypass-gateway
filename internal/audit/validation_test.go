package audit

import (
	"errors"
	"testing"
)

func TestValidateRecord(t *testing.T) {
	valid := &Record{
		ID: "record", Tenant: "tenant", IdentityHMAC: make([]byte, 32), PolicyVersion: "policy-v1",
		RuleOutcomes: []RuleOutcome{{
			RuleID: "rule-1", RuleVersion: "1", ConfiguredAction: "monitor",
			EffectiveAction: "block", Outcome: "block", OverrideApplied: true,
		}},
	}
	if err := ValidateRecord(valid); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Record)
	}{
		{name: "missing id", mutate: func(r *Record) { r.ID = " " }},
		{name: "missing tenant", mutate: func(r *Record) { r.Tenant = "" }},
		{name: "missing identity hmac", mutate: func(r *Record) { r.IdentityHMAC = nil }},
		{name: "short identity hmac", mutate: func(r *Record) { r.IdentityHMAC = make([]byte, 31) }},
		{name: "short source ip hmac", mutate: func(r *Record) { r.SourceIPHMAC = make([]byte, 31) }},
		{name: "unsupported hash version", mutate: func(r *Record) { r.HashVersion = 99 }},
		{name: "invalid rule id", mutate: func(r *Record) { r.RuleOutcomes[0].RuleID = " rule-1" }},
		{name: "invalid rule version", mutate: func(r *Record) { r.RuleOutcomes[0].RuleVersion = "" }},
		{name: "invalid configured action", mutate: func(r *Record) { r.RuleOutcomes[0].ConfiguredAction = "allow" }},
		{name: "outcome differs from effective", mutate: func(r *Record) { r.RuleOutcomes[0].Outcome = "monitor" }},
		{name: "override mismatch", mutate: func(r *Record) { r.RuleOutcomes[0].OverrideApplied = false }},
		{name: "missing policy version", mutate: func(r *Record) { r.PolicyVersion = "" }},
		{name: "duplicate rule", mutate: func(r *Record) { r.RuleOutcomes = append(r.RuleOutcomes, r.RuleOutcomes[0]) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := *valid
			record.RuleOutcomes = append([]RuleOutcome(nil), valid.RuleOutcomes...)
			tt.mutate(&record)
			if err := ValidateRecord(&record); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("ValidateRecord error = %v, want ErrInvalidRecord", err)
			}
		})
	}
}
