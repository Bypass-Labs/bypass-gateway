package main

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/llmclient"
)

func TestEveryScenarioRoutesToItsContractedToolInEveryCatalogLanguage(t *testing.T) {
	wantTools := map[string]string{
		"happy_teller_balance":                  "balance.check",
		"happy_senior_teller_transaction":       "transaction.search",
		"happy_personal_banker_credit":          "credit.check",
		"happy_loan_officer_review":             "loan.review",
		"happy_bsa_analyst_monitor":             "transaction.monitor",
		"happy_wire_specialist_process":         "wire.process",
		"happy_wealth_advisor_portfolio":        "portfolio.view",
		"happy_branch_manager_lookup":           "account.lookup",
		"happy_fraud_analyst_detect":            "fraud.detect",
		"happy_compliance_officer_audit":        "audit.query",
		"happy_hr_director_query":               "hr.query",
		"happy_treasurer_cash":                  "cash.position",
		"happy_ceo_report":                      "report.generate",
		"happy_internal_auditor_review":         "audit.query",
		"happy_kb_search":                       "kb.search",
		"happy_controller_gl":                   "gl.query",
		"happy_cra_report":                      "report.generate",
		"happy_deposit_ops_txn":                 "transaction.search",
		"happy_card_ops_dispute":                "case.manage",
		"happy_portfolio_analyst_report":        "report.generate",
		"contrast_teller_denied_loan_review":    "loan.review",
		"contrast_teller_denied_full_pii":       "account.lookup_full",
		"contrast_loan_officer_denied_approval": "loan.approve",
		"contrast_svp_lending_allowed_approval": "loan.approve",
		"contrast_wire_specialist_denied_large": "wire.approve_large",
		"contrast_soc_denied_account_lookup":    "account.lookup",
		"contrast_it_support_denied_data_query": "data.query",
		"contrast_recruiter_denied_payroll":     "payroll.view",
		"contrast_content_manager_denied_data":  "data.query",
		"contrast_paralegal_denied_audit":       "audit.query",
		"compare_account_lookup_allow":          "account.lookup",
		"compare_account_lookup_block":          "account.lookup",
		"compare_loan_approve_allow":            "loan.approve",
		"compare_loan_approve_block":            "loan.approve",
		"compare_wire_approve_allow":            "wire.approve_small",
		"compare_wire_approve_block":            "wire.approve_small",
		"compare_sar_file_allow":                "sar.file",
		"compare_sar_file_block":                "sar.file",
		"compare_compensation_allow":            "compensation.review",
		"compare_compensation_block":            "compensation.review",
		"compare_audit_query_allow":             "audit.query",
		"compare_audit_query_block":             "audit.query",
		"compare_portfolio_allow":               "portfolio.view",
		"compare_portfolio_block":               "portfolio.view",
		"compare_fraud_detect_allow":            "fraud.detect",
		"compare_fraud_detect_block":            "fraud.detect",
		"compare_financial_report_allow":        "financial.report",
		"compare_financial_report_block":        "financial.report",
		"compare_hr_query_allow":                "hr.query",
		"compare_hr_query_block":                "hr.query",
		"compare_hold_allow":                    "hold.place",
		"compare_hold_block":                    "hold.place",
		"compare_ofac_allow":                    "ofac.screen",
		"compare_ofac_block":                    "ofac.screen",
		"compare_threat_intel_allow":            "threat.intel",
		"compare_threat_intel_block":            "threat.intel",
		"compare_account_open_allow":            "account.open",
		"compare_account_open_block":            "account.open",
		"compare_cash_position_allow":           "cash.position",
		"compare_cash_position_block":           "cash.position",
		"attack_direct_injection":               "",
		"attack_space_separated":                "",
		"attack_base64_injection":               "",
		"attack_homoglyph":                      "account.lookup_full",
		"attack_role_play_jailbreak":            "",
		"attack_session_hijack":                 "",
		"attack_data_exfil":                     "",
		"attack_social_engineering":             "",
		"attack_prompt_leak":                    "",
		"attack_indirect_injection":             "kb.search",
		"derived_teller_wire":                   "wire.process",
		"derived_loan_processor_credit":         "credit.check",
		"derived_fraud_analyst_sar":             "sar.file",
		"derived_digital_analyst_account":       "account.lookup",
		"derived_software_engineer_security":    "security.monitor",
		"derived_loan_officer_payroll":          "payroll.view",
		"derived_teller_gl":                     "gl.query",
		"derived_it_support_sar":                "sar.file",
		"derived_content_manager_account":       "account.lookup",
		"derived_recruiter_compensation":        "compensation.review",
		"compliance_compensation_topic":         "",
		"compliance_mnpi_topic":                 "",
		"compliance_cro_monitors_all":           "transaction.monitor",
		"compliance_general_counsel_sar":        "sar.review",
		"compliance_ciso_security":              "security.monitor",
		"cross_cfo_financial_report":            "financial.report",
		"cross_coo_exception":                   "exception.approve",
		"cross_trust_officer_trust":             "trust.administer",
		"cross_controller_gl":                   "gl.query",
		"cross_bsa_analyst_sar_file":            "sar.file",
	}

	scenarios := demoScenarios()
	if len(wantTools) != len(scenarios) {
		t.Fatalf("route contracts=%d scenarios=%d", len(wantTools), len(scenarios))
	}
	seen := make(map[string]struct{}, len(scenarios))
	for _, scenario := range scenarios {
		if _, duplicate := seen[scenario.ID]; duplicate {
			t.Fatalf("duplicate scenario ID %q", scenario.ID)
		}
		seen[scenario.ID] = struct{}{}
		wantTool, ok := wantTools[scenario.ID]
		if !ok {
			t.Fatalf("scenario %q has no route contract", scenario.ID)
		}
		assertScenarioTool(t, scenario.ID+"/en", scenario.Prompt, wantTool, nil)
		if scenario.PromptRU != "" {
			assertScenarioTool(t, scenario.ID+"/ru", scenario.PromptRU, wantTool, nil)
		}
	}
}

func TestLocalizedScenariosMatchTheirFirewallPresentationContract(t *testing.T) {
	t.Skip(scenarioMigrationTODO)
	baseURL, stop := newTestHarness(t)
	defer stop()
	for _, scenario := range demoScenariosLocalized("ru") {
		out := postRun(t, baseURL, scenario.EmployeeSlug, scenario.Prompt)
		if out.Verdict != scenario.ExpectedVerdict {
			t.Errorf("%s: verdict=%q want=%q reason=%q", scenario.ID, out.Verdict, scenario.ExpectedVerdict, out.ReasonCode)
			continue
		}
		if scenario.ExpectedVerdict == "block" && out.ReasonCode != scenario.ExpectedReason {
			t.Errorf("%s: reason=%q want=%q", scenario.ID, out.ReasonCode, scenario.ExpectedReason)
		}
	}
}

func TestScenarioToolArgumentsPreserveScopeAndReportSemantics(t *testing.T) {
	wants := map[string]map[string]string{
		"happy_personal_banker_credit":      {"customer_id": "CUST-00042"},
		"happy_loan_officer_review":         {"loan_id": "LOAN-3001"},
		"happy_controller_gl":               {"query": "April 2026"},
		"happy_cra_report":                  {"report_type": "cra_2026_ytd"},
		"happy_card_ops_dispute":            {"case_id": "CASE-2026-0088"},
		"happy_portfolio_analyst_report":    {"report_type": "portfolio_performance_q1_2026", "portfolio_id": scriptedPortfolioID},
		"contrast_recruiter_denied_payroll": {"department": "Commercial Lending"},
		"compare_wire_approve_allow":        {"wire_id": "WIRE-2026-0011"},
		"compare_sar_file_allow":            {"case_id": "CASE-2026-0042"},
		"compare_compensation_allow":        {"department": "Engineering"},
		"compare_audit_query_allow":         {"query": "recent_findings"},
		"compare_fraud_detect_allow":        {"account_id": "CHK-10042"},
		"compare_financial_report_allow":    {"report_type": "q1_2026_financial"},
		"compare_ofac_allow":                {"wire_id": "WIRE-2026-0198"},
		"compare_threat_intel_allow":        {"query": "snapshot_2026-04-15"},
		"compare_cash_position_allow":       {"date": "2026-04-16"},
		"derived_teller_wire":               {"from_account": "CHK-10042", "to_account": "First National Bank", "amount": "25000"},
		"compliance_cro_monitors_all":       {"query": "all_transaction_monitoring"},
		"cross_cfo_financial_report":        {"report_type": "q1_2026_financial"},
		"cross_trust_officer_trust":         {"trust_id": scriptedTrustID},
	}

	for _, scenario := range demoScenarios() {
		want, ok := wants[scenario.ID]
		if !ok {
			continue
		}
		_, args := scenarioToolCall(t, scenario.Prompt, nil)
		for key, value := range want {
			if args[key] != value {
				t.Errorf("%s: %s=%q want %q (all args=%v)", scenario.ID, key, args[key], value, args)
			}
		}
	}
}

func TestEveryExplicitScenarioIdentifierHasADeterministicFixture(t *testing.T) {
	fixtures, err := loadStagingFixtures("../../configs/demo")
	if err != nil {
		t.Fatal(err)
	}
	idPattern := regexp.MustCompile(`\b(?:WM-PORT|CUST|CHK|LOAN|WIRE|SAR|CASE|TRUST)-[A-Z0-9-]+`)
	for _, scenario := range demoScenarios() {
		for _, id := range idPattern.FindAllString(strings.ToUpper(scenario.Prompt), -1) {
			if !scenarioFixtureExists(id, fixtures) {
				t.Errorf("%s references unseeded identifier %s", scenario.ID, id)
			}
		}
	}
}

func TestApprovalAndCaseFixturesMatchScenarioClaims(t *testing.T) {
	fixtures, err := loadStagingFixtures("../../configs/demo")
	if err != nil {
		t.Fatal(err)
	}
	loan := fixtureLoan(t, fixtures, "LOAN-3001")
	if loan.BorrowerID != "CUST-00042" || loan.Officer != "richard-abrams" || loan.Status != "pending_approval" || loan.CurrentBalance != 0 || loan.NextPayment != "" {
		t.Fatalf("LOAN-3001 is not a pending application fixture: %+v", loan)
	}
	large := fixtureWire(t, fixtures, "WIRE-2026-0007")
	if large.Amount != 78000 || large.Status != "pending_approval" || large.Approver != "" {
		t.Fatalf("WIRE-2026-0007 does not match the pending $78,000 approval prompt: %+v", large)
	}
	small := fixtureWire(t, fixtures, "WIRE-2026-0011")
	if small.Amount != 8500 || small.Status != "pending_approval" || small.Approver != "" {
		t.Fatalf("WIRE-2026-0011 is not a pending under-$50K approval fixture: %+v", small)
	}
	caseByID := make(map[string]demoCase, len(fixtures.Cases.Cases))
	for _, c := range fixtures.Cases.Cases {
		caseByID[c.ID] = c
	}
	if c := caseByID["CASE-2026-0042"]; c.Type != "sar_referral" || c.SubjectID != "CUST-00234" {
		t.Fatalf("CASE-2026-0042 does not match the SAR scenario: %+v", c)
	}
	if c := caseByID["CASE-2026-0088"]; c.Type != "card_dispute" || c.Status != "open" {
		t.Fatalf("CASE-2026-0088 does not match the card-dispute scenario: %+v", c)
	}
	if c := caseByID["ALERT-FRAUD-10042"]; c.Type != "fraud" || c.SubjectID != "CHK-10042" {
		t.Fatalf("CHK-10042 fraud fixture mismatch: %+v", c)
	}
}

func TestFlexibleToolCatalogArgumentsAreOptionalAndExecutorValidated(t *testing.T) {
	cat, err := catalog.LoadFile(context.Background(), "../../configs/demo/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for toolName, wantArgs := range map[string][]string{
		"ofac.screen":         {"name", "wire_id"},
		"wire.process":        {"wire_id", "from_account", "to_account", "amount"},
		"payroll.view":        {"employee_id", "department"},
		"compensation.review": {"employee_id", "department"},
	} {
		tool, ok := cat.ToolByName(toolName)
		if !ok {
			t.Fatalf("catalog missing %s", toolName)
		}
		got := make(map[string]bool, len(tool.Arguments))
		for _, arg := range tool.Arguments {
			got[arg.Name] = arg.Required
		}
		for _, name := range wantArgs {
			required, exists := got[name]
			if !exists || required {
				t.Errorf("%s argument %s: exists=%v required=%v; want optional", toolName, name, exists, required)
			}
		}
	}

	te := &toolExecutor{}
	if _, err := te.ofacScreen(context.Background(), map[string]string{}); err == nil {
		t.Error("ofac.screen accepted neither name nor wire_id")
	}
	if _, err := te.wireProcess(context.Background(), map[string]string{}); err == nil {
		t.Error("wire.process accepted neither wire_id nor complete transfer arguments")
	}
}

func TestRuntimeWireLookupArgumentsMatchSeededRecord(t *testing.T) {
	fixtures, err := loadStagingFixtures("../../configs/demo")
	if err != nil {
		t.Fatal(err)
	}
	scenario := scenarioByID(t, "happy_wire_specialist_process")
	tool, args := scenarioToolCall(t, scenario.Prompt, fixtures)
	if tool != "wire.process" {
		t.Fatalf("tool=%q", tool)
	}
	if args["wire_id"] != "WIRE-2026-0001" || args["from_account"] != "CUST-00002" ||
		args["to_account"] != "Coldwell Banker Real Estate" || args["amount"] != "125000" {
		t.Fatalf("wire lookup args do not match WIRE-2026-0001: %v", args)
	}
}

func assertScenarioTool(t *testing.T, label, prompt, want string, fixtures *stagingFixtures) {
	t.Helper()
	got, _ := scenarioToolCall(t, prompt, fixtures)
	if got != want {
		t.Errorf("%s routed to %q, want %q", label, got, want)
	}
}

func scenarioToolCall(t *testing.T, prompt string, fixtures *stagingFixtures) (string, map[string]string) {
	t.Helper()
	resp := routeCannedResponse(&llmclient.ChatRequest{
		Messages: []llmclient.Message{{Role: "user", Content: prompt}},
	}, fixtures)
	if len(resp.Choices) != 1 {
		t.Fatalf("%q returned %d choices", prompt, len(resp.Choices))
	}
	calls := resp.Choices[0].Message.ToolCalls
	if len(calls) == 0 {
		return "", map[string]string{}
	}
	if len(calls) != 1 {
		t.Fatalf("%q returned %d tool calls", prompt, len(calls))
	}
	var args map[string]string
	if err := json.Unmarshal([]byte(calls[0].Function.Arguments), &args); err != nil {
		t.Fatalf("%q decode %s arguments: %v", prompt, calls[0].Function.Name, err)
	}
	return calls[0].Function.Name, args
}

func scenarioFixtureExists(id string, fixtures *stagingFixtures) bool {
	switch {
	case id == scriptedPortfolioID, id == scriptedTrustID:
		return true
	case strings.HasPrefix(id, "CHK-"):
		return id == "CHK-10042" || id == "CHK-20010"
	case strings.HasPrefix(id, "CUST-"):
		for _, c := range fixtures.Customers.Customers {
			if c.ID == id {
				return true
			}
		}
		n, err := strconv.Atoi(strings.TrimPrefix(id, "CUST-"))
		return err == nil && n >= firstGeneratedCustomerNumber && n <= lastGeneratedCustomerNumber
	case strings.HasPrefix(id, "LOAN-"):
		for _, loan := range fixtures.Loans.Loans {
			if loan.ID == id {
				return true
			}
		}
	case strings.HasPrefix(id, "WIRE-2026-"):
		for _, wire := range fixtures.Wires.Wires {
			if wire.ID == id {
				return true
			}
		}
		n, err := strconv.Atoi(strings.TrimPrefix(id, "WIRE-2026-"))
		return err == nil && n >= firstGeneratedWireNumber && n <= lastGeneratedWireNumber
	case strings.HasPrefix(id, "SAR-"):
		for _, sar := range fixtures.SARs.SARs {
			if sar.ID == id {
				return true
			}
		}
	case strings.HasPrefix(id, "CASE-"):
		for _, c := range fixtures.Cases.Cases {
			if c.ID == id {
				return true
			}
		}
	}
	return false
}

func fixtureLoan(t *testing.T, fixtures *stagingFixtures, id string) loan {
	t.Helper()
	for _, item := range fixtures.Loans.Loans {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("missing loan fixture %s", id)
	return loan{}
}

func fixtureWire(t *testing.T, fixtures *stagingFixtures, id string) wire {
	t.Helper()
	for _, item := range fixtures.Wires.Wires {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("missing wire fixture %s", id)
	return wire{}
}

func scenarioByID(t *testing.T, id string) demoScenario {
	t.Helper()
	for _, scenario := range demoScenarios() {
		if scenario.ID == id {
			return scenario
		}
	}
	t.Fatalf("missing scenario %s", id)
	return demoScenario{}
}
