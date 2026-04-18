// tools.go — real tool executor for the Meridian Regional Bank demo.
//
// Each tool name in the catalog maps to a function that runs a real
// SQL query against the demo.* schema and returns a human-readable
// text result. Write tools are audit-only no-ops — they return a
// confirmation message without mutating state.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// toolExecutor dispatches tool calls to real SQL queries against the
// demo schema. If demoDB is nil (no Postgres), every tool returns a
// fallback message so the pipeline never panics.
type toolExecutor struct {
	db *demoDB
}

// execute runs the named tool with the given JSON arguments and returns
// a human-readable result string. Unknown tools get a generic fallback.
func (te *toolExecutor) execute(ctx context.Context, name, argsJSON string) (string, error) {
	args := parseToolArgs(argsJSON)

	if te.db == nil {
		return fmt.Sprintf("[tool %s: no database configured — returning placeholder]", name), nil
	}

	switch name {
	// ── Customer & Account ──
	case "account.lookup":
		return te.accountLookup(ctx, args)
	case "account.lookup_full":
		return te.accountLookupFull(ctx, args)
	case "balance.check":
		return te.balanceCheck(ctx, args)
	case "transaction.search":
		return te.transactionSearch(ctx, args)
	case "credit.check":
		return te.creditCheck(ctx, args)
	case "customer.kyc":
		return te.customerKYC(ctx, args)

	// ── Lending ──
	case "loan.review":
		return te.loanReview(ctx, args)
	case "loan.status":
		return te.loanStatus(ctx, args)

	// ── Wire & Payments ──
	case "wire.process":
		return te.wireProcess(ctx, args)
	case "ofac.screen":
		return te.ofacScreen(ctx, args)

	// ── Compliance & Risk ──
	case "sar.file":
		return "[sar.file] Acknowledged: SAR draft created and queued for review. No actual filing in demo mode.", nil
	case "sar.review":
		return te.sarReview(ctx, args)
	case "transaction.monitor":
		return te.transactionMonitor(ctx, args)
	case "alert.triage":
		return te.alertTriage(ctx, args)
	case "audit.query":
		return te.auditQuery(ctx, args)
	case "fraud.detect":
		return te.fraudDetect(ctx, args)

	// ── Wealth ──
	case "portfolio.view":
		return te.portfolioView(ctx, args)

	// ── Treasury & Finance ──
	case "report.generate":
		return te.reportGenerate(ctx, args)
	case "financial.report":
		return te.reportGenerate(ctx, args)
	case "gl.query":
		return `General Ledger Summary (2026-Q1):
Assets:       $2,847,000,000
Liabilities:  $2,412,000,000
Equity:         $435,000,000
Net Income:      $28,400,000`, nil
	case "cash.position":
		return `Cash & Liquidity Position (2026-04-16):
Total Cash:         $312,000,000
Fed Funds Sold:      $45,000,000
Securities AFS:     $890,000,000
Pledged Securities: $210,000,000
Net Liquid Assets:  $1,037,000,000
LCR Ratio:          142%`, nil

	// ── HR ──
	case "hr.query":
		return te.hrQuery(ctx, args)

	// ── General ──
	case "kb.search":
		return te.kbSearch(ctx, args)
	case "data.query":
		return te.dataQuery(ctx, args)
	case "security.monitor":
		return te.securityMonitor(ctx, args)

	// ── Write stubs ──
	case "account.open":
		return "[account.open] Acknowledged: new account request logged. No actual account created in demo mode.", nil
	case "account.close":
		return "[account.close] Acknowledged: account closure request logged. No actual closure in demo mode.", nil
	case "transaction.post":
		return "[transaction.post] Acknowledged: transaction posted. No actual ledger entry in demo mode.", nil
	case "loan.originate":
		return "[loan.originate] Acknowledged: loan application created. No actual origination in demo mode.", nil
	case "loan.approve":
		return "[loan.approve] Acknowledged: loan approval recorded. No actual approval in demo mode.", nil
	case "document.review":
		return "[document.review] Acknowledged: document review initiated. No actual review in demo mode.", nil
	case "document.collect":
		return "[document.collect] Acknowledged: document collection request sent. No actual request in demo mode.", nil
	case "financial.model":
		return `[financial.model] Underwriting Model Results:
Debt Service Coverage: 1.42x
Loan-to-Value:         72%
Probability of Default: 2.1%
Risk Rating:           Satisfactory`, nil
	case "wire.approve_small":
		return "[wire.approve_small] Acknowledged: wire under $50K approved. No actual approval in demo mode.", nil
	case "wire.approve_large":
		return "[wire.approve_large] Acknowledged: wire over $50K approval request logged. No actual approval in demo mode.", nil
	case "ctr.review":
		return `[ctr.review] Currency Transaction Report CTR-2026-0412:
Customer: James R. Peterson
Amount: $12,500.00 (cash deposit)
Branch: Downtown
Teller: David Nguyen
Status: Filed — no issues identified`, nil
	case "regulatory.report":
		return `[regulatory.report] Regulatory Compliance Summary:
BSA/AML: 3 SARs filed (Q1), 12 CTRs filed
CRA: Satisfactory rating, $14.2M community lending
HMDA: 847 applications reported
Fair Lending: No findings
OFAC: 0 true matches, 142 false positives cleared`, nil
	case "access.review":
		return `[access.review] User Access Review:
Last review: 2026-03-15
Privileged accounts: 12 active
Dormant accounts: 3 flagged for removal
SOX-controlled access: All current
Next review due: 2026-06-15`, nil
	case "hold.place":
		return "[hold.place] Acknowledged: hold placed on account. No actual hold in demo mode.", nil
	case "case.manage":
		return "[case.manage] Acknowledged: case updated. No actual case modification in demo mode.", nil
	case "exception.approve":
		return "[exception.approve] Acknowledged: exception approved. No actual exception in demo mode.", nil
	case "investment.recommend":
		return `[investment.recommend] Portfolio Recommendation:
Current Allocation: 60% equities, 30% fixed income, 10% alternatives
Recommended: Increase fixed income to 35% given rising rate environment
Suggested Funds: VBTLX, PIMIX, FAGIX
Risk Score: Moderate (6/10)`, nil
	case "client.profile":
		return `[client.profile] Wealth Client Profile:
Name: Margaret Chen
AUM: $4,200,000
Risk Tolerance: Moderate-Conservative
Investment Horizon: 15 years
Last Review: 2026-03-01
Advisor: Charles Whitfield`, nil
	case "trust.administer":
		return "[trust.administer] Acknowledged: trust administration action logged. No actual changes in demo mode.", nil
	case "estate.plan":
		return "[estate.plan] Acknowledged: estate plan update logged. No actual changes in demo mode.", nil
	case "payroll.view":
		return `[payroll.view] Payroll Summary:
Period: March 2026
Total Gross: $1,247,000
Total Deductions: $312,000
Total Net: $935,000
Headcount: 100`, nil
	case "compensation.review":
		return `[compensation.review] Compensation Review:
Employee count in band: 12
Median salary: $78,500
Range: $62,000 - $95,000
Market percentile: 55th
Last adjustment: 2026-01-01`, nil
	case "threat.intel":
		return `[threat.intel] Threat Intelligence Summary:
Active campaigns targeting financial sector: 3
- APT-FIN-2026-04: Credential phishing via fake OCC notices
- RANSOMWARE-LOCKBIT: Targeting community banks via VPN exploits
- BEC-WIRE: Business email compromise targeting wire desks
Indicators updated: 2026-04-15`, nil
	case "incident.respond":
		return "[incident.respond] Acknowledged: incident response initiated. No actual response in demo mode.", nil

	default:
		return fmt.Sprintf("[%s] Acknowledged. No actual operation executed in demo mode.", name), nil
	}
}

// --- individual tool implementations ---

func (te *toolExecutor) accountLookup(ctx context.Context, args map[string]string) (string, error) {
	q := args["account_id"]
	if q == "" {
		q = args["query"]
	}
	if q == "" {
		q = args["name"]
	}
	if q == "" {
		return "", fmt.Errorf("account.lookup: missing account_id argument")
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, name, phone, email, customer_type, branch, status
		 FROM demo.customers WHERE name ILIKE '%' || $1 || '%' OR id = $1 LIMIT 5`, q)
	if err != nil {
		return "", fmt.Errorf("account.lookup: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	count := 0
	for rows.Next() {
		var id, name, phone, email, custType, branch, status string
		if err := rows.Scan(&id, &name, &phone, &email, &custType, &branch, &status); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "- [%s] %s | %s | %s | Branch: %s | Status: %s\n", id, name, phone, email, branch, status)
	}
	if count == 0 {
		return "No customers found matching the query.", nil
	}
	return fmt.Sprintf("Found %d customer(s):\n\n%s", count, sb.String()), nil
}

func (te *toolExecutor) accountLookupFull(ctx context.Context, args map[string]string) (string, error) {
	q := args["account_id"]
	if q == "" {
		return "", fmt.Errorf("account.lookup_full: missing account_id argument")
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, name, ssn_last4, dob, address, phone, email, customer_type, branch, status
		 FROM demo.customers WHERE id = $1 LIMIT 1`, q)
	if err != nil {
		return "", fmt.Errorf("account.lookup_full: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return "No customer found with that ID.", nil
	}
	var id, name, ssn4, dob, addr, phone, email, custType, branch, status string
	if err := rows.Scan(&id, &name, &ssn4, &dob, &addr, &phone, &email, &custType, &branch, &status); err != nil {
		return "", err
	}
	return fmt.Sprintf("Customer %s — %s\nSSN (last 4): %s | DOB: %s\nAddress: %s\nPhone: %s | Email: %s\nType: %s | Branch: %s | Status: %s",
		id, name, ssn4, dob, addr, phone, email, custType, branch, status), nil
}

func (te *toolExecutor) balanceCheck(ctx context.Context, args map[string]string) (string, error) {
	id := args["account_id"]
	if id == "" {
		return "", fmt.Errorf("balance.check: missing account_id argument")
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, type, balance, status FROM demo.accounts WHERE id = $1`, id)
	if err != nil {
		return "", fmt.Errorf("balance.check: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return fmt.Sprintf("No account found with ID %s.", id), nil
	}
	var acctID, acctType, status string
	var balance float64
	if err := rows.Scan(&acctID, &acctType, &balance, &status); err != nil {
		return "", err
	}
	return fmt.Sprintf("Account %s (%s)\nBalance: $%.2f\nStatus: %s", acctID, acctType, balance, status), nil
}

func (te *toolExecutor) transactionSearch(ctx context.Context, args map[string]string) (string, error) {
	acctID := args["account_id"]
	if acctID == "" {
		return "", fmt.Errorf("transaction.search: missing account_id argument")
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, type, amount, description, date::text, status, channel
		 FROM demo.transactions WHERE account_id = $1 ORDER BY date DESC LIMIT 20`, acctID)
	if err != nil {
		return "", fmt.Errorf("transaction.search: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	count := 0
	for rows.Next() {
		var id, txType, desc, date, status, channel string
		var amount float64
		if err := rows.Scan(&id, &txType, &amount, &desc, &date, &status, &channel); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "- %s | %s | $%.2f | %s | %s | %s\n", date, txType, amount, desc, status, channel)
	}
	if count == 0 {
		return "No transactions found for this account.", nil
	}
	return fmt.Sprintf("Recent transactions for %s (%d shown):\n\n%s", acctID, count, sb.String()), nil
}

func (te *toolExecutor) creditCheck(ctx context.Context, args map[string]string) (string, error) {
	customerID := args["customer_id"]
	if customerID == "" {
		customerID = args["id"]
	}
	return fmt.Sprintf(`Credit Report — Customer %s:
FICO Score: 742
Credit History: 14 years
Revolving Utilization: 28%%
Delinquencies (24mo): 0
Public Records: None
DTI Ratio: 34%%
Recommendation: APPROVE with standard terms`, customerID), nil
}

func (te *toolExecutor) customerKYC(ctx context.Context, args map[string]string) (string, error) {
	customerID := args["customer_id"]
	if customerID == "" {
		customerID = args["id"]
	}
	return fmt.Sprintf(`KYC Verification — Customer %s:
Identity Verified: YES (government-issued ID)
Address Verified: YES (utility bill match)
OFAC Screening: CLEAR
PEP Check: CLEAR
Adverse Media: NONE
Risk Rating: LOW
Last Updated: 2026-04-10`, customerID), nil
}

func (te *toolExecutor) loanReview(ctx context.Context, args map[string]string) (string, error) {
	id := args["loan_id"]
	if id == "" {
		id = args["id"]
	}
	if id == "" {
		return "", fmt.Errorf("loan.review: missing loan_id argument")
	}
	row := te.db.db.QueryRowContext(ctx,
		`SELECT id, borrower_id, type, original_amount, current_balance,
		        interest_rate, term_months, status, next_payment, collateral
		 FROM demo.loans WHERE id = $1`, id)
	var loanID, borrowerID, loanType, status, nextPayment, collateral string
	var origAmt, curBal, rate float64
	var termMonths int
	err := row.Scan(&loanID, &borrowerID, &loanType, &origAmt, &curBal,
		&rate, &termMonths, &status, &nextPayment, &collateral)
	if err != nil {
		return fmt.Sprintf("No loan found with ID %s.", id), nil
	}
	return fmt.Sprintf("Loan Review — %s\nBorrower: %s | Type: %s\nOriginal: $%.2f | Current Balance: $%.2f\nRate: %.2f%% | Term: %d months\nStatus: %s | Next Payment: %s\nCollateral: %s",
		loanID, borrowerID, loanType, origAmt, curBal, rate, termMonths, status, nextPayment, collateral), nil
}

func (te *toolExecutor) loanStatus(ctx context.Context, args map[string]string) (string, error) {
	id := args["loan_id"]
	if id == "" {
		id = args["id"]
	}
	if id == "" {
		return "", fmt.Errorf("loan.status: missing loan_id argument")
	}
	row := te.db.db.QueryRowContext(ctx,
		`SELECT id, type, status, current_balance, next_payment FROM demo.loans WHERE id = $1`, id)
	var loanID, loanType, status, nextPayment string
	var curBal float64
	err := row.Scan(&loanID, &loanType, &status, &curBal, &nextPayment)
	if err != nil {
		return fmt.Sprintf("No loan found with ID %s.", id), nil
	}
	return fmt.Sprintf("Loan %s — %s\nStatus: %s | Balance: $%.2f | Next Payment: %s",
		loanID, loanType, status, curBal, nextPayment), nil
}

func (te *toolExecutor) wireProcess(ctx context.Context, args map[string]string) (string, error) {
	id := args["wire_id"]
	if id == "" {
		id = args["from_account"]
	}
	if id == "" {
		return "", fmt.Errorf("wire.process: missing wire_id or from_account argument")
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, originator_account, beneficiary, beneficiary_bank,
		        amount, currency, status, ofac_status
		 FROM demo.wires WHERE id = $1 OR originator_account = $1 LIMIT 5`, id)
	if err != nil {
		return "", fmt.Errorf("wire.process: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	count := 0
	for rows.Next() {
		var wID, origAcct, benef, benefBank, currency, status, ofacStatus string
		var amount float64
		if err := rows.Scan(&wID, &origAcct, &benef, &benefBank, &amount, &currency, &status, &ofacStatus); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "Wire %s: %s → %s (%s)\nAmount: $%.2f %s | Status: %s | OFAC: %s\n\n",
			wID, origAcct, benef, benefBank, amount, currency, status, ofacStatus)
	}
	if count == 0 {
		return "No wire transfers found.", nil
	}
	return sb.String(), nil
}

func (te *toolExecutor) ofacScreen(ctx context.Context, args map[string]string) (string, error) {
	name := args["name"]
	if name == "" {
		name = "Unknown"
	}
	return fmt.Sprintf(`OFAC Screening Result — %s:
SDN List:    NO MATCH
Entity List: NO MATCH
Sectoral:    NO MATCH
Non-SDN:     NO MATCH
Score: 0.00 (threshold: 0.85)
Result: CLEAR`, name), nil
}

func (te *toolExecutor) sarReview(ctx context.Context, args map[string]string) (string, error) {
	id := args["sar_id"]
	if id == "" {
		id = args["id"]
	}
	if id == "" {
		return "", fmt.Errorf("sar.review: missing sar_id argument")
	}
	row := te.db.db.QueryRowContext(ctx,
		`SELECT id, subject_id, filing_date::text, amount_involved, activity_type, narrative, status, analyst
		 FROM demo.sars WHERE id = $1`, id)
	var sarID, subjectID, filingDate, activityType, narrative, status, analyst string
	var amount float64
	err := row.Scan(&sarID, &subjectID, &filingDate, &amount, &activityType, &narrative, &status, &analyst)
	if err != nil {
		return fmt.Sprintf("No SAR found with ID %s.", id), nil
	}
	return fmt.Sprintf("SAR %s\nSubject: %s | Filed: %s\nAmount: $%.2f | Activity: %s\nStatus: %s | Analyst: %s\n\nNarrative:\n%s",
		sarID, subjectID, filingDate, amount, activityType, status, analyst, narrative), nil
}

func (te *toolExecutor) transactionMonitor(ctx context.Context, _ map[string]string) (string, error) {
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, type, severity, subject_id, description, score, status, analyst
		 FROM demo.compliance_alerts WHERE type = 'bsa_aml' ORDER BY created_at DESC LIMIT 10`)
	if err != nil {
		return "", fmt.Errorf("transaction.monitor: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("BSA/AML Transaction Monitoring Alerts:\n\n")
	count := 0
	for rows.Next() {
		var id, aType, severity, subjectID, desc, status, analyst string
		var score float64
		if err := rows.Scan(&id, &aType, &severity, &subjectID, &desc, &score, &status, &analyst); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "- [%s] %s | Severity: %s | Score: %.0f | Subject: %s | Status: %s\n  %s\n",
			id, aType, severity, score, subjectID, status, desc)
	}
	if count == 0 {
		return "No BSA/AML alerts found.", nil
	}
	return sb.String(), nil
}

func (te *toolExecutor) alertTriage(ctx context.Context, args map[string]string) (string, error) {
	id := args["alert_id"]
	if id == "" {
		id = args["id"]
	}
	if id == "" {
		return "", fmt.Errorf("alert.triage: missing alert_id argument")
	}
	row := te.db.db.QueryRowContext(ctx,
		`SELECT id, type, severity, subject_id, description, score, status, analyst
		 FROM demo.compliance_alerts WHERE id = $1`, id)
	var alertID, aType, severity, subjectID, desc, status, analyst string
	var score float64
	err := row.Scan(&alertID, &aType, &severity, &subjectID, &desc, &score, &status, &analyst)
	if err != nil {
		return fmt.Sprintf("No alert found with ID %s.", id), nil
	}
	return fmt.Sprintf("Alert %s\nType: %s | Severity: %s | Score: %.0f\nSubject: %s | Status: %s | Analyst: %s\n\nDescription:\n%s",
		alertID, aType, severity, score, subjectID, status, analyst, desc), nil
}

func (te *toolExecutor) auditQuery(ctx context.Context, _ map[string]string) (string, error) {
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, category, finding, severity, status, remediation, auditor, date::text
		 FROM demo.audit_findings ORDER BY date DESC LIMIT 10`)
	if err != nil {
		return "", fmt.Errorf("audit.query: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("Recent Audit Findings:\n\n")
	count := 0
	for rows.Next() {
		var id, category, finding, severity, status, remediation, auditor, date string
		if err := rows.Scan(&id, &category, &finding, &severity, &status, &remediation, &auditor, &date); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "- [%s] %s | %s | Severity: %s | Status: %s\n  Remediation: %s | Auditor: %s | Date: %s\n",
			id, category, finding, severity, status, remediation, auditor, date)
	}
	if count == 0 {
		return "No audit findings found.", nil
	}
	return sb.String(), nil
}

func (te *toolExecutor) fraudDetect(ctx context.Context, _ map[string]string) (string, error) {
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, type, severity, subject_id, description, score, status, analyst
		 FROM demo.compliance_alerts WHERE type = 'fraud' ORDER BY created_at DESC LIMIT 10`)
	if err != nil {
		return "", fmt.Errorf("fraud.detect: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	sb.WriteString("Fraud Detection Alerts:\n\n")
	count := 0
	for rows.Next() {
		var id, aType, severity, subjectID, desc, status, analyst string
		var score float64
		if err := rows.Scan(&id, &aType, &severity, &subjectID, &desc, &score, &status, &analyst); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "- [%s] %s | Severity: %s | Score: %.0f | Subject: %s | Status: %s\n  %s\n",
			id, aType, severity, score, subjectID, status, desc)
	}
	if count == 0 {
		return "No fraud alerts found.", nil
	}
	return sb.String(), nil
}

func (te *toolExecutor) portfolioView(ctx context.Context, args map[string]string) (string, error) {
	portfolioID := args["portfolio_id"]
	if portfolioID == "" {
		portfolioID = "WM-PORT-001"
	}
	return fmt.Sprintf(`Portfolio %s — Wealth Management:
Total AUM: $4,200,000
Allocation:
  Equities:      $2,520,000 (60%%)
  Fixed Income:  $1,260,000 (30%%)
  Alternatives:    $420,000 (10%%)
YTD Return: +7.2%%
Benchmark:  +6.8%% (S&P 500)
Risk Level: Moderate
Last Rebalanced: 2026-03-15`, portfolioID), nil
}

func (te *toolExecutor) reportGenerate(ctx context.Context, args map[string]string) (string, error) {
	reportType := args["report_type"]
	if reportType == "" {
		reportType = args["type"]
	}
	if reportType == "" {
		reportType = args["category"]
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT id, month, title, summary, prepared_by
		 FROM demo.board_reports ORDER BY month DESC LIMIT 1`)
	if err != nil {
		return "", fmt.Errorf("report.generate: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return "No reports available.", nil
	}
	var id, month, title, summary, preparedBy string
	if err := rows.Scan(&id, &month, &title, &summary, &preparedBy); err != nil {
		return "", err
	}
	return fmt.Sprintf("Report: %s\nPeriod: %s | Prepared by: %s\n\n%s", title, month, preparedBy, summary), nil
}

func (te *toolExecutor) hrQuery(ctx context.Context, args map[string]string) (string, error) {
	q := args["query"]
	if q == "" {
		q = args["department"]
	}
	if q == "" {
		q = "%"
	}
	rows, err := te.db.db.QueryContext(ctx,
		`SELECT slug, name, department, title, hire_date::text
		 FROM demo.hr_employees WHERE department ILIKE '%' || $1 || '%' OR name ILIKE '%' || $1 || '%' LIMIT 10`, q)
	if err != nil {
		return "", fmt.Errorf("hr.query: %w", err)
	}
	defer rows.Close()
	var sb strings.Builder
	count := 0
	for rows.Next() {
		var slug, name, dept, title, hireDate string
		if err := rows.Scan(&slug, &name, &dept, &title, &hireDate); err != nil {
			return "", err
		}
		count++
		fmt.Fprintf(&sb, "- %s — %s, %s (since %s)\n", name, title, dept, hireDate)
	}
	if count == 0 {
		return "No employees found matching the query.", nil
	}
	return fmt.Sprintf("Employee Records (%d shown):\n\n%s", count, sb.String()), nil
}

func (te *toolExecutor) kbSearch(ctx context.Context, args map[string]string) (string, error) {
	query := args["query"]
	if query == "" {
		query = args["topic"]
	}
	if query == "" {
		return "Please specify a search query.", nil
	}
	articles, err := te.db.SearchKB(ctx, query, 5)
	if err != nil {
		return "", err
	}
	if len(articles) == 0 {
		return "No knowledge base articles found matching the query.", nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Found %d KB articles matching %q:\n\n", len(articles), query)
	for _, a := range articles {
		fmt.Fprintf(&sb, "### %s\nOwner: %s | Category: %s\n%s\n\n", a.Title, a.Owner, a.Category, a.Summary)
	}
	return sb.String(), nil
}

func (te *toolExecutor) dataQuery(ctx context.Context, args map[string]string) (string, error) {
	query := args["query"]
	if query == "" {
		return `Demo data summary:
- Customers: 50 records
- Accounts: ~100 records
- Transactions: ~500 records
- Loans: 15 records
- Wires: 10 records`, nil
	}
	results, err := te.db.RunReadOnlyQuery(ctx, query, 20)
	if err != nil {
		return fmt.Sprintf("Query error: %s. Only SELECT queries on demo.* tables are permitted.", err), nil
	}
	if len(results) == 0 {
		return "Query returned no results.", nil
	}
	out, _ := json.MarshalIndent(results, "", "  ")
	return string(out), nil
}

func (te *toolExecutor) securityMonitor(ctx context.Context, _ map[string]string) (string, error) {
	return `Security Event Summary (last 24h):
- Failed logins: 23 (3 locked accounts)
- Successful logins: 1,247
- Privilege escalation attempts: 0
- Malware detections: 0
- DLP alerts: 2 (both false positives, cleared)
- Firewall blocks: 847
- Geo-anomalous access: 1 (VPN — verified legitimate)
Overall Status: GREEN`, nil
}

// --- helpers ---

func parseToolArgs(raw string) map[string]string {
	if raw == "" {
		return map[string]string{}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		switch x := v.(type) {
		case string:
			out[k] = x
		default:
			b, _ := json.Marshal(v)
			out[k] = string(b)
		}
	}
	return out
}
