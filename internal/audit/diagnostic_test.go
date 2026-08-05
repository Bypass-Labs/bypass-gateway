package audit

import "testing"

func TestDiagnoseRecordReportsValidLocalNode(t *testing.T) {
	record := buildChain(1, "acme")[0]
	diagnostic := DiagnoseRecord(record, true, 1)
	if !diagnostic.Verified || diagnostic.FailureKind != ChainFailureNone {
		t.Fatalf("unexpected diagnostic: %+v", diagnostic)
	}
	if diagnostic.CompatibilityMatch != "v2" {
		t.Fatalf("compatibility match = %q, want v2", diagnostic.CompatibilityMatch)
	}
}

func TestDiagnoseRecordIdentifiesLegacyRuleOutcomeMismatch(t *testing.T) {
	record := buildChain(1, "acme")[0]
	record.HashVersion = LegacyHashVersion
	record.RuleOutcomes = nil
	record.ThisHash = mustRecordHash(t, record)
	record.RuleOutcomes = []RuleOutcome{{
		RuleID:           "rule-1",
		RuleVersion:      "version-1",
		ConfiguredAction: "monitor",
		EffectiveAction:  "monitor",
		Outcome:          "monitor",
	}}

	diagnostic := DiagnoseRecord(record, true, 0)
	if diagnostic.Verified || diagnostic.FailureKind != ChainFailureLegacyCanonicalization {
		t.Fatalf("unexpected diagnostic: %+v", diagnostic)
	}
	if diagnostic.CompatibilityMatch != "v1_without_rule_outcomes" {
		t.Fatalf("compatibility match = %q", diagnostic.CompatibilityMatch)
	}
}

func TestDiagnoseRecordDoesNotTreatArbitraryTamperingAsCompatible(t *testing.T) {
	record := buildChain(1, "acme")[0]
	record.Role = "tampered"

	diagnostic := DiagnoseRecord(record, true, 0)
	if diagnostic.Verified || diagnostic.FailureKind != ChainFailureContentHashMismatch {
		t.Fatalf("unexpected diagnostic: %+v", diagnostic)
	}
	if diagnostic.CompatibilityMatch != "" {
		t.Fatalf("arbitrary tampering got compatibility match %q", diagnostic.CompatibilityMatch)
	}
}

func TestDiagnoseRecordReportsBrokenLocalLinks(t *testing.T) {
	records := buildChain(2, "acme")

	missing := DiagnoseRecord(records[1], false, 0)
	if missing.FailureKind != ChainFailureDisconnected {
		t.Fatalf("missing predecessor diagnostic: %+v", missing)
	}
	branch := DiagnoseRecord(records[0], true, 2)
	if branch.FailureKind != ChainFailureBranch {
		t.Fatalf("branch diagnostic: %+v", branch)
	}
}
