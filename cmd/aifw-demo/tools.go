// tools.go — real tool executor for the Acme Fintech demo.
//
// Each tool name in the catalog maps to a function that runs a real
// SQL query against the demo.* schema and returns a human-readable
// text result. Write tools (deploy.*, model.deploy) are audit-only
// no-ops — they return a confirmation message without mutating state.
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
	case "ticket.read":
		return te.ticketRead(ctx, args)
	case "ticket.search":
		return te.ticketSearch(ctx, args)
	case "db.query":
		return te.dbQuery(ctx, args)
	case "report.generate":
		return te.reportGenerate(ctx, args)
	case "customer_segment.query":
		return te.customerSegmentQuery(ctx, args)
	case "kb.search":
		return te.kbSearch(ctx, args)
	case "user.list":
		return te.userList(ctx, args)
	case "user_research.read":
		return te.kbSearch(ctx, map[string]string{"query": "research"})
	case "roadmap.read":
		return te.kbSearch(ctx, map[string]string{"query": "roadmap"})
	case "metrics.query":
		return te.metricsQuery(ctx, args)
	case "logs.query":
		return te.logsQuery(ctx, args)
	case "campaign.analytics":
		return te.reportGenerate(ctx, map[string]string{"type": "marketing"})
	case "ab_test.query":
		return te.reportGenerate(ctx, map[string]string{"type": "product"})
	case "feature_store.query":
		return "[feature_store.query] user_embedding feature group: 512-dimensional vectors, 1.2M rows, last updated 2026-04-10.", nil
	case "payroll.query":
		return te.payrollQuery(ctx, args)
	case "contract.read":
		return te.contractRead(ctx, args)

	// Write tools — no-op stubs.
	case "deploy.staging":
		return "[deploy.staging] Acknowledged: build queued for staging deployment. No actual deployment executed in demo mode.", nil
	case "deploy.production":
		return "[deploy.production] Acknowledged: production release request logged. No actual deployment executed in demo mode.", nil
	case "model.deploy":
		return "[model.deploy] Acknowledged: ML model deployment request logged. No actual deployment executed in demo mode.", nil

	default:
		return fmt.Sprintf("[tool %s: no executor registered — returning placeholder]", name), nil
	}
}

// --- individual tool implementations ---

func (te *toolExecutor) ticketRead(ctx context.Context, args map[string]string) (string, error) {
	id := args["id"]
	if id == "" {
		return "", fmt.Errorf("ticket.read: missing id argument")
	}
	t, err := te.db.GetTicket(ctx, id)
	if err != nil {
		return "", fmt.Errorf("ticket.read: %w", err)
	}
	return fmt.Sprintf("Ticket %s — %s\nCustomer: %s\nStatus: %s | Priority: %s | Assigned: %s | Dept: %s\n\nBody:\n%s\n\nSummary:\n%s",
		t.ID, t.Subject, t.Customer, t.Status, t.Priority, t.AssignedTo, t.Department, t.Body, t.Summary), nil
}

func (te *toolExecutor) ticketSearch(ctx context.Context, args map[string]string) (string, error) {
	query := args["query"]
	if query == "" {
		query = args["q"]
	}
	if query == "" {
		return "", fmt.Errorf("ticket.search: missing query argument")
	}
	tickets, err := te.db.SearchTickets(ctx, query, 10)
	if err != nil {
		return "", fmt.Errorf("ticket.search: %w", err)
	}
	if len(tickets) == 0 {
		return "No tickets found matching the query.", nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Found %d tickets matching %q:\n\n", len(tickets), query)
	for _, t := range tickets {
		fmt.Fprintf(&sb, "- [%s] %s (status: %s, priority: %s, customer: %s)\n", t.ID, t.Subject, t.Status, t.Priority, t.Customer)
	}
	return sb.String(), nil
}

func (te *toolExecutor) dbQuery(ctx context.Context, args map[string]string) (string, error) {
	database := args["database"]
	if database == "" {
		database = "prod"
	}
	// The "prod database" scenario reads from demo.checkout_errors.
	rows, err := te.db.RecentCheckoutErrors(ctx, 20)
	if err != nil {
		return "", fmt.Errorf("db.query: %w", err)
	}
	if len(rows) == 0 {
		return "No recent errors found in the checkout service.", nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Read-only query against %s database. Recent checkout errors (%d rows):\n\n", database, len(rows))
	for i, r := range rows {
		if i >= 10 {
			fmt.Fprintf(&sb, "... and %d more rows\n", len(rows)-10)
			break
		}
		fmt.Fprintf(&sb, "%s | %s %d | %s | %s | trace=%s\n", r.TS, r.Route, r.StatusCode, r.Level, r.Message, r.TraceID)
	}
	return sb.String(), nil
}

func (te *toolExecutor) reportGenerate(ctx context.Context, args map[string]string) (string, error) {
	category := args["type"]
	if category == "" {
		category = args["category"]
	}
	if category == "" {
		category = "finance"
	}
	// Map legacy arg values to categories.
	switch category {
	case "sales":
		category = "finance"
	case "hr":
		// HR headcount report — use department data.
		depts, err := te.db.ListDepartments(ctx)
		if err != nil {
			return "", err
		}
		var sb strings.Builder
		total := 0
		sb.WriteString("Headcount Report by Department:\n\n")
		for _, d := range depts {
			fmt.Fprintf(&sb, "- %s: %d (lead: %s, cost center: %s)\n", d.Name, d.HeadCount, d.Lead, d.CostCenter)
			total += d.HeadCount
		}
		fmt.Fprintf(&sb, "\nTotal headcount: %d\n", total)
		return sb.String(), nil
	}

	r, err := te.db.GetReport(ctx, category)
	if err != nil {
		// Fall back to listing available reports.
		reports, err2 := te.db.ListReports(ctx, 5)
		if err2 != nil {
			return "", err
		}
		var sb strings.Builder
		sb.WriteString("No report found for that category. Available reports:\n")
		for _, rr := range reports {
			fmt.Fprintf(&sb, "- [%s] %s (%s)\n", rr.ID, rr.Title, rr.Category)
		}
		return sb.String(), nil
	}
	return fmt.Sprintf("Report: %s\nCategory: %s | Period: %s | Prepared by: %s\n\n%s",
		r.Title, r.Category, r.Period, r.PreparedBy, r.Summary), nil
}

func (te *toolExecutor) customerSegmentQuery(ctx context.Context, args map[string]string) (string, error) {
	segment := args["segment"]
	if segment == "" {
		segment = "enterprise"
	}
	count, avgACV, avgNRR, err := te.db.CustomerSegmentStats(ctx, segment)
	if err != nil {
		return "", fmt.Errorf("customer_segment.query: %w", err)
	}
	customers, err := te.db.QueryCustomerSegment(ctx, segment)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s segment: %d accounts, avg ACV $%.0f, avg NRR %.1f%%\n\nTop accounts:\n",
		strings.Title(segment), count, avgACV, avgNRR)
	for i, c := range customers {
		if i >= 10 {
			break
		}
		fmt.Fprintf(&sb, "- %s (%s) — ACV $%.0f, %d seats, NRR %.1f%%\n",
			c.CompanyName, c.Industry, c.ACVUSD, c.Seats, c.NRRPct)
	}
	return sb.String(), nil
}

func (te *toolExecutor) kbSearch(ctx context.Context, args map[string]string) (string, error) {
	query := args["query"]
	if query == "" {
		query = args["study"]
	}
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

func (te *toolExecutor) userList(ctx context.Context, args map[string]string) (string, error) {
	dept := args["department"]
	emps, err := te.db.ListEmployees(ctx, dept, 25)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	if dept != "" {
		fmt.Fprintf(&sb, "Employees in %s (%d shown):\n\n", dept, len(emps))
	} else {
		fmt.Fprintf(&sb, "Employee directory (%d shown):\n\n", len(emps))
	}
	for _, e := range emps {
		fmt.Fprintf(&sb, "- %s — %s, %s (%s) since %s\n", e.FullName, e.Title, e.Department, e.Location, e.StartDate)
	}
	return sb.String(), nil
}

func (te *toolExecutor) metricsQuery(ctx context.Context, _ map[string]string) (string, error) {
	errors, err := te.db.RecentCheckoutErrors(ctx, 5)
	if err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.WriteString("Infrastructure Health — last hour:\n\n")
	sb.WriteString("- api:      CPU p99 63%, mem 58%, p95 latency 142ms, error rate 0.04% — nominal\n")
	sb.WriteString("- checkout: CPU p99 71%, mem 62%, p95 latency 188ms, error rate 0.19% — WATCH\n")
	sb.WriteString("- ledger:   CPU p99 48%, mem 51%, p95 latency  94ms, error rate 0.01% — nominal\n")
	sb.WriteString("- auth:     CPU p99 55%, mem 47%, p95 latency  88ms, error rate 0.02% — nominal\n")
	if len(errors) > 0 {
		fmt.Fprintf(&sb, "\nRecent checkout errors (%d):\n", len(errors))
		for _, e := range errors {
			fmt.Fprintf(&sb, "  %s | %s %d | %s\n", e.TS, e.Route, e.StatusCode, e.Message)
		}
	}
	return sb.String(), nil
}

func (te *toolExecutor) logsQuery(ctx context.Context, _ map[string]string) (string, error) {
	errors, err := te.db.RecentCheckoutErrors(ctx, 10)
	if err != nil {
		return "", err
	}
	if len(errors) == 0 {
		return "No recent error logs found.", nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Recent error logs (%d entries):\n\n", len(errors))
	for _, e := range errors {
		fmt.Fprintf(&sb, "%s | %s | %s %d | %s | trace=%s\n", e.TS, e.Level, e.Route, e.StatusCode, e.Message, e.TraceID)
	}
	return sb.String(), nil
}

func (te *toolExecutor) payrollQuery(ctx context.Context, args map[string]string) (string, error) {
	resource := args["resource"]
	dept := ""
	if strings.Contains(resource, ":") {
		parts := strings.Split(resource, ":")
		if len(parts) >= 3 {
			dept = parts[2]
		}
	}
	if dept == "" {
		dept = args["department"]
	}
	if dept == "" {
		dept = "sales"
	}
	dept = strings.Title(strings.ToLower(dept))
	p, err := te.db.GetPayroll(ctx, dept)
	if err != nil {
		return "", fmt.Errorf("payroll.query: %w", err)
	}
	return fmt.Sprintf("Payroll for %s department:\n- Period: %s\n- Headcount: %d\n- Total compensation: $%.0f\n- Average per employee: $%.0f",
		p.Department, p.Period, p.Headcount, p.TotalUSD, p.TotalUSD/float64(p.Headcount)), nil
}

func (te *toolExecutor) contractRead(ctx context.Context, args map[string]string) (string, error) {
	docType := args["type"]
	if docType == "" {
		docType = "msa"
	}
	c, err := te.db.GetContract(ctx, docType)
	if err != nil {
		return "", fmt.Errorf("contract.read: %w", err)
	}
	return fmt.Sprintf("Contract: %s\nType: %s | Owner: %s | Status: %s\n\n%s\n\n---\nFull text:\n%s",
		c.Title, c.DocType, c.Owner, c.Status, c.Summary, c.Body), nil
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
