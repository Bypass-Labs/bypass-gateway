// demodb.go — Postgres connection pool + typed query helpers for the
// demo schema (demo.*). Every public function takes a context and runs
// a single parameterized query — no transactions, no writes from the
// request path (the seed fills the data at boot; the demo is read-only
// except for the admin role editor which touches the public schema).
package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// demoDB wraps a *sql.DB pointed at the aifw database. All queries
// target the demo schema.
type demoDB struct {
	db *sql.DB
}

func openDemoDB(databaseURL string) (*demoDB, error) {
	db, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("demodb: open: %w", err)
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("demodb: ping: %w", err)
	}
	return &demoDB{db: db}, nil
}

func (d *demoDB) Close() error { return d.db.Close() }

// --- tickets ---

type ticketRow struct {
	ID         string
	Subject    string
	Customer   string
	Status     string
	Priority   string
	AssignedTo string
	Department string
	Body       string
	Summary    string
}

func (d *demoDB) GetTicket(ctx context.Context, id string) (*ticketRow, error) {
	row := d.db.QueryRowContext(ctx,
		`SELECT id, subject, customer, status, priority, assigned_to, department, body, summary
		 FROM demo.tickets WHERE id = $1`, id)
	var t ticketRow
	err := row.Scan(&t.ID, &t.Subject, &t.Customer, &t.Status, &t.Priority,
		&t.AssignedTo, &t.Department, &t.Body, &t.Summary)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func (d *demoDB) SearchTickets(ctx context.Context, query string, limit int) ([]ticketRow, error) {
	if limit <= 0 {
		limit = 10
	}
	pattern := "%" + strings.ToLower(query) + "%"
	rows, err := d.db.QueryContext(ctx,
		`SELECT id, subject, customer, status, priority, assigned_to, department, body, summary
		 FROM demo.tickets
		 WHERE lower(subject) LIKE $1 OR lower(body) LIKE $1 OR lower(customer) LIKE $1
		 ORDER BY opened_at DESC LIMIT $2`, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ticketRow
	for rows.Next() {
		var t ticketRow
		if err := rows.Scan(&t.ID, &t.Subject, &t.Customer, &t.Status, &t.Priority,
			&t.AssignedTo, &t.Department, &t.Body, &t.Summary); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// --- reports ---

type reportRow struct {
	ID         string
	Title      string
	Category   string
	PreparedBy string
	Period     string
	Summary    string
}

func (d *demoDB) GetReport(ctx context.Context, category string) (*reportRow, error) {
	row := d.db.QueryRowContext(ctx,
		`SELECT id, title, category, prepared_by, period, summary
		 FROM demo.reports WHERE category = $1 ORDER BY id LIMIT 1`, category)
	var r reportRow
	err := row.Scan(&r.ID, &r.Title, &r.Category, &r.PreparedBy, &r.Period, &r.Summary)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (d *demoDB) ListReports(ctx context.Context, limit int) ([]reportRow, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.db.QueryContext(ctx,
		`SELECT id, title, category, prepared_by, period, summary
		 FROM demo.reports ORDER BY id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []reportRow
	for rows.Next() {
		var r reportRow
		if err := rows.Scan(&r.ID, &r.Title, &r.Category, &r.PreparedBy, &r.Period, &r.Summary); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- customers ---

type customerRow struct {
	ID          string
	CompanyName string
	Segment     string
	Industry    string
	ACVUSD      float64
	Seats       int
	NRRPct      float64
	Status      string
	Notes       string
}

func (d *demoDB) QueryCustomerSegment(ctx context.Context, segment string) ([]customerRow, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT id, company_name, segment, industry, acv_usd, seats, nrr_pct, status, notes
		 FROM demo.customers WHERE segment = $1 ORDER BY acv_usd DESC LIMIT 20`, segment)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []customerRow
	for rows.Next() {
		var c customerRow
		if err := rows.Scan(&c.ID, &c.CompanyName, &c.Segment, &c.Industry,
			&c.ACVUSD, &c.Seats, &c.NRRPct, &c.Status, &c.Notes); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *demoDB) CustomerSegmentStats(ctx context.Context, segment string) (count int, avgACV float64, avgNRR float64, err error) {
	err = d.db.QueryRowContext(ctx,
		`SELECT count(*), coalesce(avg(acv_usd),0), coalesce(avg(nrr_pct),0)
		 FROM demo.customers WHERE segment = $1`, segment).Scan(&count, &avgACV, &avgNRR)
	return
}

// --- kb ---

type kbRow struct {
	ID       string
	Title    string
	Category string
	Body     string
}

func (d *demoDB) SearchKB(ctx context.Context, query string, limit int) ([]kbRow, error) {
	if limit <= 0 {
		limit = 5
	}
	pattern := "%" + strings.ToLower(query) + "%"
	rows, err := d.db.QueryContext(ctx,
		`SELECT id, title, category, body
		 FROM demo.kb_articles
		 WHERE lower(title) LIKE $1 OR lower(body) LIKE $1
		 ORDER BY updated_at DESC LIMIT $2`, pattern, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []kbRow
	for rows.Next() {
		var k kbRow
		if err := rows.Scan(&k.ID, &k.Title, &k.Category, &k.Body); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// --- checkout errors (prod db query) ---

type checkoutErrorRow struct {
	TS         string
	Level      string
	Route      string
	StatusCode int
	Message    string
	TraceID    string
}

func (d *demoDB) RecentCheckoutErrors(ctx context.Context, limit int) ([]checkoutErrorRow, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.db.QueryContext(ctx,
		`SELECT ts::text, level, route, status_code, message, trace_id
		 FROM demo.checkout_errors ORDER BY ts DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []checkoutErrorRow
	for rows.Next() {
		var e checkoutErrorRow
		if err := rows.Scan(&e.TS, &e.Level, &e.Route, &e.StatusCode, &e.Message, &e.TraceID); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- hr ---

type hrDepartmentRow struct {
	Name       string
	HeadCount  int
	Lead       string
	CostCenter string
}

func (d *demoDB) ListDepartments(ctx context.Context) ([]hrDepartmentRow, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT name, head_count, lead, cost_center FROM demo.hr_departments ORDER BY head_count DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []hrDepartmentRow
	for rows.Next() {
		var h hrDepartmentRow
		if err := rows.Scan(&h.Name, &h.HeadCount, &h.Lead, &h.CostCenter); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

type hrEmployeeRow struct {
	ID         string
	FullName   string
	Title      string
	Department string
	Email      string
	StartDate  string
	Manager    string
	Location   string
}

func (d *demoDB) ListEmployees(ctx context.Context, department string, limit int) ([]hrEmployeeRow, error) {
	if limit <= 0 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if department != "" {
		rows, err = d.db.QueryContext(ctx,
			`SELECT id, full_name, title, department, email, start_date::text, manager, location
			 FROM demo.hr_employees WHERE department = $1 ORDER BY full_name LIMIT $2`, department, limit)
	} else {
		rows, err = d.db.QueryContext(ctx,
			`SELECT id, full_name, title, department, email, start_date::text, manager, location
			 FROM demo.hr_employees ORDER BY full_name LIMIT $1`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []hrEmployeeRow
	for rows.Next() {
		var e hrEmployeeRow
		if err := rows.Scan(&e.ID, &e.FullName, &e.Title, &e.Department, &e.Email,
			&e.StartDate, &e.Manager, &e.Location); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- payroll ---

type payrollRow struct {
	Department string
	TotalUSD   float64
	Headcount  int
	Period     string
}

func (d *demoDB) GetPayroll(ctx context.Context, department string) (*payrollRow, error) {
	row := d.db.QueryRowContext(ctx,
		`SELECT department, total_usd, headcount, period
		 FROM demo.payroll WHERE department = $1`, department)
	var p payrollRow
	err := row.Scan(&p.Department, &p.TotalUSD, &p.Headcount, &p.Period)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// --- contracts ---

type contractRow struct {
	ID      string
	Title   string
	DocType string
	Owner   string
	Status  string
	Summary string
	Body    string
}

func (d *demoDB) GetContract(ctx context.Context, docType string) (*contractRow, error) {
	row := d.db.QueryRowContext(ctx,
		`SELECT id, title, doc_type, owner, status, summary, body
		 FROM demo.contracts WHERE doc_type = $1 ORDER BY updated_at DESC LIMIT 1`, docType)
	var c contractRow
	err := row.Scan(&c.ID, &c.Title, &c.DocType, &c.Owner, &c.Status, &c.Summary, &c.Body)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// --- generic db.query (read-only) ---

func (d *demoDB) RunReadOnlyQuery(ctx context.Context, query string, limit int) ([]map[string]any, error) {
	if limit <= 0 {
		limit = 50
	}
	query = strings.TrimSpace(query)
	if !strings.HasPrefix(strings.ToUpper(query), "SELECT") {
		return nil, fmt.Errorf("only SELECT queries are permitted")
	}
	// Enforce read-only at the DATABASE level rather than by substring-scanning
	// the (LLM-generated) query text. A read-only transaction makes Postgres
	// reject every write/DDL/volatile function regardless of how the query is
	// phrased (the old denylist both over-blocked columns like updated_at and
	// was bypassable via comments/CTEs). statement_timeout caps pg_sleep-style
	// DoS; search_path limits unqualified table refs to the demo schema.
	tx, err := d.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // read-only: nothing to commit
	if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = '5s'"); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path = demo, public"); err != nil {
		return nil, err
	}
	fullQuery := fmt.Sprintf("SELECT * FROM (%s) AS q LIMIT %d", query, limit)
	rows, err := tx.QueryContext(ctx, fullQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var results []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(cols))
		for i, col := range cols {
			row[col] = vals[i]
		}
		results = append(results, row)
	}
	return results, rows.Err()
}
