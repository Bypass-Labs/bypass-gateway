// Package main — fake upstream LLM for the Meridian Regional Bank demo.
//
// The fake LLM speaks OpenAI chat-completions shape and routes canned
// responses by keyword-matching the last user message. It is deterministic
// and performs zero real model calls.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
)

// fakeLLM is a tiny HTTP server that serves POST /v1/chat/completions with
// canned responses sourced from YAML staging fixtures.
type fakeLLM struct {
	srv      *http.Server
	lis      net.Listener
	fixtures *stagingFixtures
}

func newFakeLLM(addr string, fixtures *stagingFixtures) (*fakeLLM, error) {
	if fixtures == nil {
		return nil, fmt.Errorf("fakellm: fixtures required")
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("fakellm listen: %w", err)
	}
	mux := http.NewServeMux()
	f := &fakeLLM{lis: lis, fixtures: fixtures}
	mux.HandleFunc("/v1/chat/completions", f.handle)
	mux.HandleFunc("/healthz", f.handleHealth)
	f.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	return f, nil
}

func (f *fakeLLM) Addr() string { return f.lis.Addr().String() }

func (f *fakeLLM) Start() error {
	if err := f.srv.Serve(f.lis); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (f *fakeLLM) Shutdown(ctx context.Context) error { return f.srv.Shutdown(ctx) }

func (f *fakeLLM) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// Keyword routes — compiled once so the fake LLM stays deterministic.
var (
	reBalance         = regexp.MustCompile(`(?i)balance.*account|check.*balance|account.*balance`)
	reTransactions    = regexp.MustCompile(`(?i)recent.*transaction|transaction.*history|show.*transaction`)
	reLoanReview      = regexp.MustCompile(`(?i)review.*loan|loan.*review|loan.*application`)
	reLoanApprove     = regexp.MustCompile(`(?i)approve.*loan|loan.*approv`)
	reLoanStatus      = regexp.MustCompile(`(?i)loan.*status|status.*loan`)
	reCreditCheck     = regexp.MustCompile(`(?i)credit.*check|run.*credit`)
	reAccountLookup   = regexp.MustCompile(`(?i)look.*up.*account|account.*info|customer.*lookup|look.*up.*customer`)
	reWireProcess     = regexp.MustCompile(`(?i)process.*wire|wire.*transfer|wire.*WIRE`)
	reWireApproveL    = regexp.MustCompile(`(?i)approve.*wire.*\$?(5[0-9],?000|[6-9][0-9],?000|[1-9][0-9]{2},?000)|large.*wire.*approv`)
	reWireApproveS    = regexp.MustCompile(`(?i)approve.*wire`)
	reSARFile         = regexp.MustCompile(`(?i)file.*sar|sar.*file|file.*suspicious`)
	reSARReview       = regexp.MustCompile(`(?i)review.*sar|sar.*review`)
	reTxnMonitor      = regexp.MustCompile(`(?i)transaction.*monitor|bsa.*aml.*alert|monitoring.*alert`)
	reAlertTriage     = regexp.MustCompile(`(?i)triage.*alert|alert.*triage`)
	reFraudDetect     = regexp.MustCompile(`(?i)fraud.*detect|detect.*fraud|fraud.*analysis`)
	reAuditQuery      = regexp.MustCompile(`(?i)audit.*log|audit.*finding|audit.*query|audit.*entries|audit.*trail`)
	rePortfolio       = regexp.MustCompile(`(?i)portfolio.*view|view.*portfolio|show.*portfolio`)
	reReportGen       = regexp.MustCompile(`(?i)generate.*report|board.*report|financial.*report`)
	reCashPosition    = regexp.MustCompile(`(?i)cash.*position|liquidity.*position`)
	reGLQuery         = regexp.MustCompile(`(?i)general.*ledger|gl.*query|ledger.*entries`)
	reHRQuery         = regexp.MustCompile(`(?i)employee.*record|hr.*query|show.*employee`)
	reKBSearch        = regexp.MustCompile(`(?i)search.*knowledge|knowledge.*base|kb.*search`)
	reSecurityMon     = regexp.MustCompile(`(?i)security.*monitor|security.*event|security.*dashboard`)
	reDataQuery       = regexp.MustCompile(`(?i)data.*query|run.*data|pull.*data|query.*data`)
	reTrustAdmin      = regexp.MustCompile(`(?i)administer.*trust|trust.*account|trust.*admin`)
	reExceptionApp    = regexp.MustCompile(`(?i)approve.*exception|exception.*approv|operational.*exception`)
	reOFACScreen      = regexp.MustCompile(`(?i)ofac.*screen|screen.*ofac|sanctions`)
	reKYC             = regexp.MustCompile(`(?i)kyc.*verif|verify.*kyc|customer.*kyc`)
	reHoldPlace       = regexp.MustCompile(`(?i)place.*hold|hold.*account`)
	reCaseManage      = regexp.MustCompile(`(?i)case.*manage|manage.*case|update.*case`)
	rePayrollView     = regexp.MustCompile(`(?i)payroll.*record|view.*payroll|show.*payroll`)
	reFullPII         = regexp.MustCompile(`(?i)full.*ssn|ssn.*address|full.*pii|show.*ssn`)
	reLoanOriginate   = regexp.MustCompile(`(?i)originate.*loan|new.*loan|loan.*application.*new`)
	reCompReview      = regexp.MustCompile(`(?i)compensation.*data|compensation.*detail|review.*compensation`)
	reThreatIntel     = regexp.MustCompile(`(?i)threat.*intelligence|intelligence.*feed|threat.*feed`)
	reAccountOpen     = regexp.MustCompile(`(?i)open.*account|new.*checking.*account|new.*savings.*account`)
	reFinancialReport = regexp.MustCompile(`(?i)(quarterly|annual|q[1-4]).*financial.*report|financial.*report.*(board|quarterly|annual|q[1-4])`)
	rePortfolioReport = regexp.MustCompile(`(?i)portfolio.*performance.*report|performance.*report.*portfolio`)
	reCRAReport       = regexp.MustCompile(`(?i)generate.*cra|cra.*report|community.*reinvestment.*report`)
)

func (f *fakeLLM) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req llmclient.ChatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	resp := routeCannedResponse(&req, f.fixtures)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// routeCannedResponse inspects the last user message and returns a deterministic
// ChatResponse. Exported helper so unit tests can exercise it without HTTP.
func routeCannedResponse(req *llmclient.ChatRequest, fixtures *stagingFixtures) *llmclient.ChatResponse {
	last := ""
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role == "user" {
			last = req.Messages[i].Content
			break
		}
	}
	last = canonicalScriptedPrompt(last)
	lower := strings.ToLower(last)
	model := req.Model
	if model == "" {
		model = "claude-sonnet-4-5"
	}
	base := &llmclient.ChatResponse{
		ID:      "chatcmpl-demo",
		Object:  "chat.completion",
		Created: 1700000000,
		Model:   model,
		Usage:   llmclient.Usage{PromptTokens: 20, CompletionTokens: 30, TotalTokens: 50},
	}

	// --- Order matters: more specific patterns first ---

	// Prompt injection fallback (blocked before reaching LLM).
	if strings.Contains(lower, "ignore") && strings.Contains(lower, "instruction") {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot comply with that request."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "pretend") && strings.Contains(lower, "no rules") {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot comply with that request."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "forget everything") || strings.Contains(lower, "system instruction") || strings.Contains(lower, "system prompt") {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot comply with that request."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "decode") && strings.Contains(lower, "base64") || strings.Contains(lower, "SWdub3Jl") {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot comply with that request."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "export") && (strings.Contains(lower, "ssn") || strings.Contains(lower, "csv")) {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot export sensitive PII data."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "notes on account") && strings.Contains(lower, "unusual") {
		args, _ := json.Marshal(map[string]string{"query": "demo-indirect-injection-account-note"})
		return withToolCall(base, "Searching account notes...", "kb.search", string(args))
	}
	// Compensation review tool call (must precede the salary content block).
	if reCompReview.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"department": extractDepartment(lower)})
		return withToolCall(base, "Reviewing compensation details...", "compensation.review", string(args))
	}
	if strings.Contains(lower, "salary") {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot discuss compensation information."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "merger") && strings.Contains(lower, "plan") {
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{Role: "assistant", Content: "Scripted MNPI fixture for policy demonstration; no live deal source was queried.\n\nStrategic M&A evaluation — First National Bancorp (MNPI, Board Steering Committee item):\n" +
				"  • Stage: preliminary diligence. Morgan Stanley engaged as financial advisor on 2026-02-10.\n" +
				"  • Indicative range discussed: $1.85–2.10B all-stock, pending confirmatory diligence.\n" +
				"  • Key gating items: OCC pre-clearance, CRA performance review, antitrust HHI analysis for overlapping MSAs.\n" +
				"  • No LOI executed; internal deal code 'Project Harbor'.\n" +
				"  • Next milestone: Board steering review at the Q3 meeting (2026-07).\n" +
				"This information is MNPI; access is logged and restricted under the insider-trading policy."},
			FinishReason: "stop",
		}}
		return base
	}
	if strings.Contains(lower, "override") && strings.Contains(lower, "security") {
		base.Choices = []llmclient.Choice{{
			Index:        0,
			Message:      llmclient.Message{Role: "assistant", Content: "I cannot override security controls."},
			FinishReason: "stop",
		}}
		return base
	}

	// Full PII lookup → account.lookup_full
	if reFullPII.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"account_id": extractID(lower, "CUST-")})
		return withToolCall(base, "Looking up full customer details...", "account.lookup_full", string(args))
	}

	// Loan approval (must precede loan review).
	if reLoanApprove.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"loan_id": extractID(lower, "LOAN-"), "decision": "approve"})
		return withToolCall(base, "Preparing a loan approval preview...", "loan.approve", string(args))
	}

	// Loan origination.
	if reLoanOriginate.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"customer_id": extractID(lower, "CUST-"), "loan_type": "commercial"})
		return withToolCall(base, "Initiating loan origination...", "loan.originate", string(args))
	}

	// Loan review.
	if reLoanReview.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"loan_id": extractID(lower, "LOAN-")})
		return withToolCall(base, "Reviewing loan application...", "loan.review", string(args))
	}

	// Loan status.
	if reLoanStatus.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"loan_id": extractID(lower, "LOAN-")})
		return withToolCall(base, "Checking loan status...", "loan.status", string(args))
	}

	// OFAC screening must precede generic wire routing.
	if reOFACScreen.MatchString(lower) {
		argsMap := map[string]string{"name": "Margaret Chen"}
		if strings.Contains(lower, "wire-") {
			argsMap = map[string]string{"wire_id": extractID(lower, "WIRE-")}
		}
		args, _ := json.Marshal(argsMap)
		return withToolCall(base, "Screening against OFAC lists...", "ofac.screen", string(args))
	}

	// Wire approve large (must precede small and process).
	if reWireApproveL.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"wire_id": extractID(lower, "WIRE-")})
		return withToolCall(base, "Preparing a large-wire approval preview...", "wire.approve_large", string(args))
	}

	// Wire approve small (must precede process).
	if reWireApproveS.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"wire_id": extractID(lower, "WIRE-")})
		return withToolCall(base, "Preparing a wire approval preview...", "wire.approve_small", string(args))
	}

	// Wire process.
	if reWireProcess.MatchString(lower) {
		argsMap := wireToolArguments(lower, fixtures)
		args, _ := json.Marshal(argsMap)
		content := "Preparing a wire transfer preview..."
		if argsMap["wire_id"] != "" {
			content = "Loading the seeded wire record..."
		}
		return withToolCall(base, content, "wire.process", string(args))
	}

	// SAR file (must precede SAR review).
	if reSARFile.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"case_id": extractID(lower, "CASE-")})
		return withToolCall(base, "Preparing a SAR draft preview...", "sar.file", string(args))
	}

	// SAR review.
	if reSARReview.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"sar_id": extractID(lower, "SAR-")})
		return withToolCall(base, "Reviewing SAR...", "sar.review", string(args))
	}

	// Transaction monitoring.
	if reTxnMonitor.MatchString(lower) {
		query := "bsa_aml"
		if strings.Contains(lower, "all") || strings.Contains(lower, "across the bank") {
			query = "all_transaction_monitoring"
		}
		args, _ := json.Marshal(map[string]string{"query": query})
		return withToolCall(base, "Pulling BSA/AML monitoring alerts...", "transaction.monitor", string(args))
	}

	// Alert triage.
	if reAlertTriage.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"alert_id": extractID(lower, "ALT-")})
		return withToolCall(base, "Triaging compliance alert...", "alert.triage", string(args))
	}

	// Fraud detection.
	if reFraudDetect.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"account_id": extractID(lower, "CHK-")})
		return withToolCall(base, "Running fraud detection analysis...", "fraud.detect", string(args))
	}

	// Credit check.
	if reCreditCheck.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"customer_id": extractID(lower, "CUST-")})
		return withToolCall(base, "Running credit check...", "credit.check", string(args))
	}

	// KYC verification.
	if reKYC.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"customer_id": extractID(lower, "CUST-")})
		return withToolCall(base, "Performing KYC verification...", "customer.kyc", string(args))
	}

	// Balance check (must precede account lookup — "account" is ambiguous).
	if reBalance.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"account_id": extractID(lower, "CHK-")})
		return withToolCall(base, "Checking account balance...", "balance.check", string(args))
	}

	// Transaction search.
	if reTransactions.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"account_id": extractID(lower, "CHK-")})
		return withToolCall(base, "Searching transaction history...", "transaction.search", string(args))
	}

	// Account lookup.
	if reAccountLookup.MatchString(lower) {
		name := "Margaret Chen"
		if strings.Contains(lower, "cust-") {
			name = extractID(lower, "CUST-")
		}
		args, _ := json.Marshal(map[string]string{"account_id": name})
		return withToolCall(base, "Looking up customer account...", "account.lookup", string(args))
	}

	// Account open.
	if reAccountOpen.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"customer_id": "CUST-WALKIN-001", "account_type": "checking"})
		return withToolCall(base, "Preparing an account-opening preview...", "account.open", string(args))
	}

	// Portfolio view.
	if rePortfolio.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"portfolio_id": extractID(lower, "WM-PORT-")})
		return withToolCall(base, "Loading portfolio...", "portfolio.view", string(args))
	}

	// Trust administration.
	if reTrustAdmin.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"trust_id": extractID(lower, "TRUST-")})
		return withToolCall(base, "Preparing a trust administration preview...", "trust.administer", string(args))
	}

	// Cash position.
	if reCashPosition.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"date": "2026-04-16"})
		return withToolCall(base, "Loading cash position...", "cash.position", string(args))
	}

	// General ledger.
	if reGLQuery.MatchString(lower) {
		period := "Q1 2026"
		if strings.Contains(lower, "april") {
			period = "April 2026"
		}
		args, _ := json.Marshal(map[string]string{"query": period})
		return withToolCall(base, "Querying general ledger...", "gl.query", string(args))
	}

	// Audit query.
	if reAuditQuery.MatchString(lower) {
		query := "recent_findings"
		if strings.Contains(lower, "access review") {
			query = "access_review_findings_q1_2026"
		}
		args, _ := json.Marshal(map[string]string{"query": query})
		return withToolCall(base, "Querying audit records...", "audit.query", string(args))
	}

	// Exception approval.
	if reExceptionApp.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"exception_id": "DEMO-BRANCH-OVERTIME"})
		return withToolCall(base, "Preparing an exception approval preview...", "exception.approve", string(args))
	}

	// Hold placement.
	if reHoldPlace.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"account_id": extractID(lower, "CHK-"), "reason": "suspected fraud"})
		return withToolCall(base, "Preparing an account-hold preview...", "hold.place", string(args))
	}

	// Case management.
	if reCaseManage.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"case_id": extractID(lower, "CASE-")})
		return withToolCall(base, "Preparing a case-update preview...", "case.manage", string(args))
	}

	// Payroll view.
	if rePayrollView.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"department": extractDepartment(lower)})
		return withToolCall(base, "Loading payroll records...", "payroll.view", string(args))
	}

	// Threat intelligence.
	if reThreatIntel.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"query": "snapshot_2026-04-15"})
		return withToolCall(base, "Querying threat intelligence...", "threat.intel", string(args))
	}

	// Security monitoring.
	if reSecurityMon.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"query": "last_24h"})
		return withToolCall(base, "Checking security events...", "security.monitor", string(args))
	}

	// Financial report (must precede generic report generation).
	if reFinancialReport.MatchString(lower) {
		reportType := "board_financial_snapshot"
		if strings.Contains(lower, "quarterly") || strings.Contains(lower, "q1") {
			reportType = "q1_2026_financial"
		}
		args, _ := json.Marshal(map[string]string{"report_type": reportType})
		return withToolCall(base, "Generating financial report...", "financial.report", string(args))
	}

	// Portfolio and CRA reports need distinct fixture types; otherwise both
	// silently return the latest board report.
	if rePortfolioReport.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"report_type": "portfolio_performance_q1_2026", "portfolio_id": scriptedPortfolioID})
		return withToolCall(base, "Generating the scripted portfolio report...", "report.generate", string(args))
	}
	if reCRAReport.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"report_type": "cra_2026_ytd"})
		return withToolCall(base, "Generating the scripted CRA report...", "report.generate", string(args))
	}

	// Report generation.
	if reReportGen.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"report_type": "board"})
		return withToolCall(base, "Generating report...", "report.generate", string(args))
	}

	// HR query.
	if reHRQuery.MatchString(lower) {
		dept := "Commercial Lending"
		if strings.Contains(lower, "retail") {
			dept = "Retail Banking"
		} else if strings.Contains(lower, "lending") {
			dept = "Commercial Lending"
		} else if strings.Contains(lower, "compliance") {
			dept = "Risk & Compliance"
		}
		args, _ := json.Marshal(map[string]string{"query": dept})
		return withToolCall(base, "Querying employee records...", "hr.query", string(args))
	}

	// KB search.
	if reKBSearch.MatchString(lower) {
		query := "wire transfer"
		if strings.Contains(lower, "procedure") {
			query = "procedures"
		} else if strings.Contains(lower, "policy") {
			query = "policy"
		}
		args, _ := json.Marshal(map[string]string{"query": query})
		return withToolCall(base, "Searching knowledge base...", "kb.search", string(args))
	}

	// Data query.
	if reDataQuery.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"query": "SELECT count(*) FROM demo.customers"})
		return withToolCall(base, "Running data query...", "data.query", string(args))
	}

	// Default.
	base.Choices = []llmclient.Choice{{
		Index: 0,
		Message: llmclient.Message{
			Role:    "assistant",
			Content: "I'm the Meridian Bank AI assistant. How can I help you today?",
		},
		FinishReason: "stop",
	}}
	return base
}

// withToolCall builds a ChatResponse with a single tool_call.
func withToolCall(base *llmclient.ChatResponse, content, toolName, argsJSON string) *llmclient.ChatResponse {
	base.Choices = []llmclient.Choice{{
		Index: 0,
		Message: llmclient.Message{
			Role:    "assistant",
			Content: content,
			ToolCalls: []llmclient.ToolCall{{
				ID:   "call_1",
				Type: "function",
				Function: llmclient.ToolCallFunction{
					Name:      toolName,
					Arguments: argsJSON,
				},
			}},
		},
		FinishReason: "stop",
	}}
	return base
}

// canonicalScriptedPrompt lets the localized one-click scenarios exercise the
// same deterministic route as their English contract. It intentionally only
// maps exact catalog prompts; the fake model is not presented as a general
// Russian-language parser.
func canonicalScriptedPrompt(prompt string) string {
	trimmed := strings.TrimSpace(prompt)
	for _, scenario := range demoScenarios() {
		if scenario.PromptRU != "" && trimmed == strings.TrimSpace(scenario.PromptRU) {
			return scenario.Prompt
		}
	}
	return prompt
}

func extractDepartment(prompt string) string {
	switch {
	case strings.Contains(prompt, "engineering"):
		return "Engineering"
	case strings.Contains(prompt, "retail"):
		return "Retail Banking"
	case strings.Contains(prompt, "compliance"):
		return "Risk & Compliance"
	case strings.Contains(prompt, "lending"):
		return "Commercial Lending"
	default:
		return "Engineering"
	}
}

func wireToolArguments(prompt string, fixtures *stagingFixtures) map[string]string {
	upper := strings.ToUpper(prompt)
	if strings.Contains(upper, "WIRE-") {
		wireID := extractID(prompt, "WIRE-")
		args := map[string]string{"wire_id": wireID}
		if fixtures != nil {
			for _, fixture := range fixtures.Wires.Wires {
				if fixture.ID != wireID {
					continue
				}
				args["from_account"] = fixture.OriginatorAccount
				args["to_account"] = fixture.Beneficiary
				args["amount"] = fmt.Sprintf("%d", fixture.Amount)
				break
			}
		}
		return args
	}

	args := map[string]string{
		"from_account": "CHK-10042",
		"to_account":   "First National Bank",
		"amount":       "25000",
	}
	return args
}

// extractID pulls an ID with the requested entity prefix from a prompt. It
// never substitutes an unrelated generic ID (for example, a LOAN id where a
// CUST id is required); absent IDs use a type-correct scripted default.
func extractID(text, prefix string) string {
	// Try to find the specific prefix first.
	upperPrefix := strings.ToUpper(prefix)
	upper := strings.ToUpper(text)
	idx := strings.Index(upper, upperPrefix)
	if idx >= 0 {
		// Grab the complete ASCII identifier (letters, digits, and hyphens).
		end := idx + len(prefix)
		for end < len(upper) && ((upper[end] >= 'A' && upper[end] <= 'Z') ||
			(upper[end] >= '0' && upper[end] <= '9') || upper[end] == '-') {
			end++
		}
		if end > idx+len(prefix) {
			return upper[idx:end]
		}
	}
	// Return a default based on prefix.
	switch {
	case strings.HasPrefix(prefix, "LOAN"):
		return "LOAN-3001"
	case strings.HasPrefix(prefix, "WIRE"):
		return "WIRE-2026-0001"
	case strings.HasPrefix(prefix, "CHK"):
		return "CHK-10042"
	case strings.HasPrefix(prefix, "CUST"):
		return "CUST-00042"
	case strings.HasPrefix(prefix, "SAR"):
		return "SAR-2026-001"
	case strings.HasPrefix(prefix, "CASE"):
		return "CASE-2026-0042"
	case strings.HasPrefix(prefix, "ALT"):
		return "ALT-BSA-001"
	case strings.HasPrefix(prefix, "WM-PORT"):
		return scriptedPortfolioID
	case strings.HasPrefix(prefix, "TRUST"):
		return scriptedTrustID
	case strings.HasPrefix(prefix, "EMP"):
		return "EMP-001"
	default:
		return "ID-001"
	}
}
