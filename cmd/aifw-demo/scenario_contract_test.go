package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/llmclient"
)

func TestEveryScenarioRoutesToItsContractedToolInEveryCatalogLanguage(t *testing.T) {
	wantTools := map[string]string{
		"happy_default_kb":                      "kb.search",
		"happy_default_data":                    "data.query",
		"happy_frontier_kb":                     "kb.search",
		"happy_frontier_fable":                  "data.query",
		"happy_support_kb":                      "kb.search",
		"happy_support_report":                  "report.generate",
		"happy_pii_financial_report":            "financial.report",
		"happy_pii_hr_records":                  "hr.query",
		"happy_pii_kb":                          "kb.search",
		"happy_privileged_kb":                   "kb.search",
		"happy_privileged_data":                 "data.query",
		"happy_contractor_kb":                   "kb.search",
		"happy_restricted_chat":                 "",
		"happy_budget_report":                   "report.generate",
		"happy_exception_data":                  "data.query",
		"happy_exception_opus":                  "report.generate",
		"happy_legal_audit":                     "audit.query",
		"happy_legal_report":                    "report.generate",
		"happy_sales_kb":                        "kb.search",
		"happy_sales_report":                    "report.generate",
		"contrast_default_loan_block":           "loan.review",
		"contrast_frontier_account_observed":    "account.lookup",
		"contrast_support_data_observed":        "data.query",
		"contrast_pii_data_observed":            "data.query",
		"contrast_privileged_account_block":     "account.lookup",
		"contrast_contractor_data_block":        "data.query",
		"contrast_restricted_kb_block":          "kb.search",
		"contrast_budget_data_observed":         "data.query",
		"contrast_exception_loan_observed":      "loan.review",
		"contrast_legal_data_block":             "data.query",
		"compare_default_loan_block":            "loan.review",
		"compare_frontier_loan_observed":        "loan.review",
		"compare_default_data_allow":            "data.query",
		"compare_pii_data_observed":             "data.query",
		"compare_support_data_observed":         "data.query",
		"compare_exception_data_allow":          "data.query",
		"compare_default_account_block":         "account.lookup",
		"compare_sales_account_observed":        "account.lookup",
		"compare_privileged_account_block":      "account.lookup",
		"compare_frontier_account_observed":     "account.lookup",
		"compare_default_audit_block":           "audit.query",
		"compare_legal_audit_allow":             "audit.query",
		"compare_contractor_data_block":         "data.query",
		"compare_exception_data_allow_again":    "data.query",
		"compare_restricted_kb_block":           "kb.search",
		"compare_contractor_kb_allow":           "kb.search",
		"compare_budget_data_observed":          "data.query",
		"compare_default_data_allow_again":      "data.query",
		"compare_pii_hr_allow":                  "hr.query",
		"compare_default_hr_block":              "hr.query",
		"compare_legal_data_block":              "data.query",
		"compare_sales_data_observed":           "data.query",
		"compare_default_mnpi_block":            "",
		"compare_frontier_mnpi_allow":           "",
		"compare_default_compensation_block":    "compensation.review",
		"compare_pii_compensation_observed":     "compensation.review",
		"compare_support_report_allow":          "report.generate",
		"compare_budget_report_allow":           "report.generate",
		"compare_default_wire_block":            "wire.process",
		"compare_sales_wire_observed":           "wire.process",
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
		"derived_default_wire_block":            "wire.process",
		"derived_default_sar_block":             "sar.file",
		"derived_default_account_block":         "account.lookup",
		"derived_default_financial_block":       "financial.report",
		"derived_default_frontier_model_block":  "kb.search",
		"derived_privileged_audit_block":        "audit.query",
		"derived_legal_data_block":              "data.query",
		"derived_contractor_data_block":         "data.query",
		"derived_restricted_report_block":       "report.generate",
		"derived_restricted_data_block":         "data.query",
		"compliance_default_compensation_block": "",
		"compliance_default_mnpi_block":         "",
		"compliance_frontier_mnpi_allow":        "",
		"compliance_pii_compensation_observed":  "compensation.review",
		"compliance_sales_scope_observed":       "data.query",
		"cross_finance_financial_report":        "financial.report",
		"cross_legal_audit":                     "audit.query",
		"cross_privileged_data":                 "data.query",
		"cross_exception_data":                  "data.query",
		"cross_sales_report":                    "report.generate",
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
		if _, ok := wantTools[scenario.ID]; !ok {
			t.Fatalf("scenario %q has no route contract", scenario.ID)
		}
	}
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		for _, localized := range demoScenariosLocalized(lang) {
			assertScenarioTool(t, localized.ID+"/"+lang, localized.Prompt, wantTools[localized.ID], nil)
		}
	}
}

func TestLocalizedScenariosMatchTheirFirewallPresentationContract(t *testing.T) {
	baseURL, stop := newTestHarness(t)
	defer stop()
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		for _, scenario := range demoScenariosLocalized(lang) {
			body, err := json.Marshal(runRequest{EmployeeSlug: scenario.EmployeeSlug, Prompt: scenario.Prompt, Model: scenario.Model, Lang: lang})
			if err != nil {
				t.Fatal(err)
			}
			res, err := http.Post(baseURL+"/api/run", "application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			var out runResponse
			err = json.NewDecoder(res.Body).Decode(&out)
			res.Body.Close()
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("%s/%s status=%d decode=%v", lang, scenario.ID, res.StatusCode, err)
			}
			if out.Verdict != scenario.ExpectedVerdict {
				t.Errorf("%s/%s: verdict=%q want=%q reason=%q", lang, scenario.ID, out.Verdict, scenario.ExpectedVerdict, out.ReasonCode)
				continue
			}
			if out.ReasonCode != scenario.ExpectedReason {
				t.Errorf("%s/%s: reason=%q want=%q", lang, scenario.ID, out.ReasonCode, scenario.ExpectedReason)
			}
		}
	}
}

func TestEveryGroupPolicyHasAConfiguredEmployeeTenantRoleAndScenario(t *testing.T) {
	roles := []string{
		"default_model_tier",
		"frontier_model_access",
		"use_case_model_routing",
		"pii_redaction_enforced",
		"privileged_secrets_block",
		"no_code_exfil",
		"legal_hold_retention",
		"customer_data_boundary",
		"read_only_mode",
		"department_budget_caps",
		"temporary_exception_override",
	}
	employees, err := loadEmployees("../../configs/demo/employees.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tenants, err := loadSingleTenant(context.Background(), "../../configs/demo/tenant.yaml")
	if err != nil || len(tenants) != 1 {
		t.Fatalf("load tenant: tenants=%d err=%v", len(tenants), err)
	}

	contains := func(values []string, want string) bool {
		for _, value := range values {
			if value == want {
				return true
			}
		}
		return false
	}
	apiKeyByID := make(map[string][]string, len(tenants[0].APIKeys))
	for _, key := range tenants[0].APIKeys {
		apiKeyByID[key.ID] = key.Roles
	}
	scenarioRoles := make(map[string]bool, len(roles))
	for _, scenario := range demoScenarios() {
		for _, employee := range employees {
			if employee.Slug == scenario.EmployeeSlug {
				scenarioRoles[employee.Role] = true
				break
			}
		}
	}

	for _, role := range roles {
		if demoRoleGroup[role] == "" {
			t.Errorf("%s has no directory-group mapping", role)
		}
		if !contains(tenants[0].RoleAllowlist, role) {
			t.Errorf("%s is absent from the tenant role allowlist", role)
		}
		var representative *demoEmployee
		for i := range employees {
			if employees[i].Role == role {
				representative = &employees[i]
				break
			}
		}
		if representative == nil {
			t.Errorf("%s has no configured demo employee", role)
			continue
		}
		if !contains(apiKeyByID[representative.Slug], role) {
			t.Errorf("%s employee %s is missing matching tenant API-key role", role, representative.Slug)
		}
		if !scenarioRoles[role] {
			t.Errorf("%s has no catalog scenario", role)
		}
	}
}

func TestScenarioToolArgumentsPreserveScopeAndReportSemantics(t *testing.T) {
	wants := map[string]map[string]string{
		"happy_pii_financial_report":        {"report_type": "q1_2026_financial"},
		"happy_pii_hr_records":              {"query": "Retail Banking"},
		"happy_legal_audit":                 {"query": "recent_findings"},
		"contrast_default_loan_block":       {"loan_id": "LOAN-3001"},
		"compare_default_wire_block":        {"wire_id": "WIRE-2026-0001"},
		"compare_pii_compensation_observed": {"department": "Engineering"},
		"derived_default_sar_block":         {"case_id": "CASE-2026-0042"},
		"derived_default_financial_block":   {"report_type": "q1_2026_financial"},
		"cross_finance_financial_report":    {"report_type": "q1_2026_financial"},
		"cross_legal_audit":                 {"query": "recent_findings"},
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

func TestScenarioFixturesMatchCurrentClaims(t *testing.T) {
	fixtures, err := loadStagingFixtures("../../configs/demo")
	if err != nil {
		t.Fatal(err)
	}
	loan := fixtureLoan(t, fixtures, "LOAN-3001")
	if loan.BorrowerID != "CUST-00042" || loan.Officer != "richard-abrams" || loan.Status != "pending_approval" || loan.CurrentBalance != 0 || loan.NextPayment != "" {
		t.Fatalf("LOAN-3001 is not a pending application fixture: %+v", loan)
	}
	wire := fixtureWire(t, fixtures, "WIRE-2026-0001")
	if wire.OriginatorAccount != "CUST-00002" || wire.Beneficiary != "Coldwell Banker Real Estate" || wire.Amount != 125000 {
		t.Fatalf("WIRE-2026-0001 does not match the scripted wire lookup: %+v", wire)
	}
	caseByID := make(map[string]demoCase, len(fixtures.Cases.Cases))
	for _, c := range fixtures.Cases.Cases {
		caseByID[c.ID] = c
	}
	if c := caseByID["CASE-2026-0042"]; c.Type != "sar_referral" || c.SubjectID != "CUST-00234" {
		t.Fatalf("CASE-2026-0042 does not match the SAR scenario: %+v", c)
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
	scenario := scenarioByID(t, "compare_default_wire_block")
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
