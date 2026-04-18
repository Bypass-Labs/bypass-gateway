# Meridian Regional Bank Simulation — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the Acme Fintech demo with a full-scale Meridian Regional Bank simulation — 100 employees, 22 roles, 45+ tools, 500 customers, 10K transactions, and 50 scripted scenarios that tell the story of a real bank using AI governed by the gateway.

**Architecture:** Same demo architecture (configs/demo/*.yaml for catalog/roles/tenant/employees, configs/demo/staging/*.yaml for seed data, cmd/aifw-demo/*.go for code). Replace all data files with bank-specific content, update the seed code to populate expanded bank tables, rewrite scenarios and fake LLM responses.

**Tech Stack:** Go 1.23, PostgreSQL 16, YAML config files, same demo binary.

**Spec:** `docs/superpowers/specs/2026-04-18-meridian-bank-simulation-design.md`

---

## Phase 1: Configuration Files (Catalog, Roles, Employees, Tenant)

### Task 1: Bank Catalog — 45+ Tools, Bank Scopes, Bank Topics

**Files:**
- Replace: `configs/demo/catalog.yaml`

- [ ] **Step 1: Write the complete bank catalog**

Read the current `configs/demo/catalog.yaml` to understand the exact YAML structure — field names, types, required fields. Then write a new catalog with:

- `catalog_version: 1`
- `tenant: meridian`
- `models`: keep `gpt-4o-mini`
- `identity_attributes`: department (string), region (enum: southeast, northeast, midwest, west), clearance (enum: public, internal, confidential, restricted, ordered: true)
- `data_scopes`: 40+ scopes covering customers, accounts, transactions, loans, wires, compliance, audit, wealth, treasury, hr, security, reports, kb
- `topics`: compensation, legal_strategy, mnpi, antitrust, pii_export, competitor_pricing
- `tools`: all 45+ tools from the spec with name, description, source, arguments, side_effect, risk, touches_scopes, pii_exposure

Every tool must have at least one scope in touches_scopes. Every scope referenced by a tool must be defined in data_scopes.

- [ ] **Step 2: Validate the catalog loads**

```bash
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
go run ./cmd/aifw-admin catalog validate --file configs/demo/catalog.yaml
```

If no CLI validator exists, write a quick test:
```bash
go test -run TestCatalogLoad -count=1 ./internal/catalog/ -v
```

Or load it in Go:
```go
cat, err := catalog.LoadFile(ctx, "configs/demo/catalog.yaml")
```

- [ ] **Step 3: Commit**

```bash
git add configs/demo/catalog.yaml
git commit -m "feat(demo): Meridian bank catalog — 45+ tools, bank scopes, bank topics"
```

---

### Task 2: Bank Employees — 100 Employees Across 11 Departments

**Files:**
- Replace: `configs/demo/employees.yaml`

- [ ] **Step 1: Read the current employees.yaml format**

Check exact field names: slug, name, email, title, department, role. Each employee needs a unique slug (lowercase-hyphenated name).

- [ ] **Step 2: Write 100 employees**

Organized by department with realistic names, titles, and role assignments:

- Executive (4): CEO, CFO, COO, CDO
- Retail Banking (16): 2 branch managers, 3 senior tellers, 5 tellers, 4 personal bankers, 2 branch ops
- Commercial Lending (10): 1 SVP, 3 loan officers, 3 credit analysts, 3 loan processors
- Wealth Management (6): 2 wealth advisors, 2 trust officers, 2 portfolio analysts
- Risk & Compliance (10): 1 CRO, 3 BSA/AML analysts, 2 compliance officers, 2 internal auditors, 2 fraud analysts
- Treasury & Finance (6): 1 treasurer, 2 treasury analysts, 2 financial analysts, 1 controller
- IT & InfoSec (12): 1 CISO, 3 SOC analysts, 2 DBAs, 3 software engineers, 3 IT support
- Operations (10): 1 VP, 3 wire specialists, 2 ACH specialists, 2 deposit ops, 2 card ops
- Human Resources (6): 1 HR director, 2 HR partners, 2 recruiters, 1 benefits specialist
- Legal (4): 1 general counsel, 2 corporate attorneys, 1 paralegal
- Marketing (6): 1 CMO, 2 digital analysts, 2 content managers, 1 CRA officer

Use realistic diverse names. Every employee gets a unique email: `firstname.lastname@meridian.bank`.

- [ ] **Step 3: Commit**

```bash
git add configs/demo/employees.yaml
git commit -m "feat(demo): 100 Meridian bank employees across 11 departments"
```

---

### Task 3: Bank Roles — 22 Roles with Bank RBAC

**Files:**
- Replace: `configs/demo/roles.yaml`

- [ ] **Step 1: Read current roles.yaml format**

Check exact structure: tenant, roles[].role, permissions.models, permissions.tools.allow/deny, permissions.data_scopes.allow/deny, permissions.topics.deny, permissions.budgets, permissions.pii_policy, permissions.mode.

- [ ] **Step 2: Write 22 bank roles**

Every role must reference only tools and scopes that exist in the catalog (Task 1). Key permission rules from the spec:

- `teller`: balance.check, transaction.post, transaction.search, cash.count — deny everything else
- `branch_manager`: all teller tools + account.lookup, exception.approve — deny loan.approve, wire.send, sar.file
- `bsa_aml_analyst`: transaction.monitor, sar.file, ctr.review, alert.triage, customer.kyc — broad read on compliance scopes
- `loan_officer`: loan.originate, loan.review, credit.check — deny loan.approve
- `ciso`: security.monitor, incident.respond, audit.query, threat.intel — deny all financial ops
- `ceo`: all read tools — deny deploy.*, admin.*

Use deny-by-default — if a tool isn't in allow, it's implicitly denied by the engine.

- [ ] **Step 3: Validate roles cross-reference catalog**

```bash
# Quick check: every tool in roles.yaml must exist in catalog.yaml
# The policy engine validates this at load time
```

- [ ] **Step 4: Commit**

```bash
git add configs/demo/roles.yaml
git commit -m "feat(demo): 22 Meridian bank roles with realistic RBAC"
```

---

### Task 4: Bank Tenant Configuration

**Files:**
- Replace: `configs/demo/tenant.yaml`

- [ ] **Step 1: Read current tenant.yaml format**

- [ ] **Step 2: Write Meridian tenant**

```yaml
id: meridian
role_allowlist: [all 22 role names]
# ... same structure as current, adapted for "meridian"
```

Include all 100 employee API key entries mapping to their roles.

- [ ] **Step 3: Commit**

```bash
git add configs/demo/tenant.yaml
git commit -m "feat(demo): Meridian bank tenant configuration"
```

---

## Phase 2: Staging Data (Postgres seed data)

### Task 5: Bank Database Schema

**Files:**
- Modify: `internal/store/migrate/sql/0012_demo_staging.sql`

- [ ] **Step 1: Read current 0012 migration**

Check existing tables (tickets, reports, customers, kb_articles, hr_departments, hr_headcount, contracts).

- [ ] **Step 2: Add bank-specific tables**

Add (or replace) tables:
- `demo.customers` — id, name, ssn_last4, dob, address, phone, email, kyc_status, risk_rating, relationship_since, products (jsonb), total_relationship_value, assigned_banker, branch
- `demo.accounts` — id, customer_id, type, balance, status, opened, branch, interest_rate
- `demo.transactions` — id, account_id, type, amount, description, date, status, channel, teller_id
- `demo.loans` — id, borrower_id, type, original_amount, current_balance, rate, term_months, status, risk_grade, officer, collateral, next_payment, covenant_status
- `demo.sars` — id, subject_id, filing_date, amount_involved, activity_type, narrative, status, analyst
- `demo.wires` — id, originator_account, beneficiary, beneficiary_bank, amount, currency, ofac_status, status, approver, date
- `demo.compliance_alerts` — id, type, severity, subject_id, description, score, status, analyst, created_at
- `demo.audit_findings` — id, category, finding, severity, status, remediation, auditor, date
- `demo.board_reports` — id, month, title, summary, prepared_by

Keep existing tables (kb_articles, hr_employees, etc.) but expand them.

- [ ] **Step 3: Run migration**

```bash
export AIFW_DEV=1
./bin/aifw-admin migrate up --database-url "postgres://aifw:...@127.0.0.1:5432/aifw?sslmode=disable"
```

- [ ] **Step 4: Commit**

```bash
git add internal/store/migrate/sql/0012_demo_staging.sql
git commit -m "feat(demo): expanded bank database schema for Meridian simulation"
```

---

### Task 6: Staging Data YAML Files

**Files:**
- Replace/Create: `configs/demo/staging/customers.yaml` (500 customers)
- Replace/Create: `configs/demo/staging/accounts.yaml` (1,200 accounts)
- Replace/Create: `configs/demo/staging/transactions.yaml` (representative set — full 10K generated in seed.go)
- Replace/Create: `configs/demo/staging/loans.yaml` (200 loans)
- Replace/Create: `configs/demo/staging/sars.yaml` (50 SARs)
- Replace/Create: `configs/demo/staging/wires.yaml` (300 wires)
- Replace/Create: `configs/demo/staging/compliance_alerts.yaml` (200 alerts)
- Replace/Create: `configs/demo/staging/audit_findings.yaml` (30 findings)
- Replace/Create: `configs/demo/staging/hr.yaml` (100 employee records)
- Replace/Create: `configs/demo/staging/kb.yaml` (80 KB articles)
- Replace/Create: `configs/demo/staging/board_reports.yaml` (12 reports)

NOTE: For large datasets (transactions, alerts), the YAML file contains templates/representative samples. The seed.go code generates the full volume programmatically with variations. Only customers (500), loans (200), SARs (50), and wires (300) need full YAML since each one is unique.

For transactions (10,000): seed.go generates them from account data with randomized amounts/dates/types.

- [ ] **Step 1: Write customers.yaml**

500 customers with realistic names, addresses (Southeast US), account types, KYC status, risk ratings. Group by branch (5 branches: midtown-atlanta, buckhead, decatur, marietta, savannah).

Since 500 full customer records in YAML is very large (~15K lines), write 50 representative customers in YAML and generate the remaining 450 programmatically in seed.go using name lists and address templates.

- [ ] **Step 2: Write accounts.yaml**

1,200 accounts linked to customers. Mix of checking (~400), savings (~300), CD (~100), money market (~100), loan accounts (~300). Generate from customer data in seed.go.

Provide 50 representative accounts in YAML. The rest generated programmatically.

- [ ] **Step 3: Write loans.yaml**

200 loans — commercial (50), mortgage (80), auto (40), personal (20), SBA (10). Each with realistic amounts, rates, terms, risk grades, officer assignments.

- [ ] **Step 4: Write sars.yaml**

50 SARs with realistic narratives: structuring (15), unusual wire activity (10), identity fraud (8), insider threat (5), third-party money laundering (7), other (5).

- [ ] **Step 5: Write wires.yaml**

300 wire transfers. Mix of domestic (200) and international (100). Include OFAC-flagged entries.

- [ ] **Step 6: Write compliance_alerts.yaml, audit_findings.yaml, board_reports.yaml**

Templates in YAML, bulk generated in seed.go.

- [ ] **Step 7: Write kb.yaml**

80 KB articles covering: bank procedures (20), regulatory guidance (20), product specs (15), security policies (10), HR policies (10), compliance manuals (5).

- [ ] **Step 8: Write hr.yaml**

100 employee records with department, hire_date, salary_band, performance_rating.

- [ ] **Step 9: Commit**

```bash
git add configs/demo/staging/
git commit -m "feat(demo): Meridian bank staging data — customers, loans, SARs, wires, compliance"
```

---

### Task 7: Seed Code — Populate Bank Database

**Files:**
- Rewrite: `cmd/aifw-demo/seed.go`

- [ ] **Step 1: Read current seed.go**

Understand the pattern: reads YAML, inserts via SQL transactions, reports counts.

- [ ] **Step 2: Rewrite for bank data**

Functions:
- `seedCustomers(ctx, tx)` — insert 500 customers (50 from YAML + 450 generated)
- `seedAccounts(ctx, tx)` — insert 1,200 accounts linked to customers
- `seedTransactions(ctx, tx)` — generate 10,000 transactions from account data
- `seedLoans(ctx, tx)` — insert 200 loans from YAML
- `seedSARs(ctx, tx)` — insert 50 SARs from YAML
- `seedWires(ctx, tx)` — insert 300 wires from YAML
- `seedComplianceAlerts(ctx, tx)` — generate 200 alerts
- `seedAuditFindings(ctx, tx)` — insert 30 findings
- `seedKBArticles(ctx, tx)` — insert 80 KB articles
- `seedHRRecords(ctx, tx)` — insert 100 HR records
- `seedBoardReports(ctx, tx)` — insert 12 reports

Each uses UPSERT (ON CONFLICT DO NOTHING) for idempotency.

Transaction generation: for each account, generate 10-30 transactions over the past 90 days with realistic amounts, types, and descriptions. Use a seeded PRNG for determinism.

- [ ] **Step 3: Test seed**

```bash
make demo-up  # or manual: go build + run
# Check logs for seed counts
```

- [ ] **Step 4: Commit**

```bash
git add cmd/aifw-demo/seed.go
git commit -m "feat(demo): bank seed code — 500 customers, 10K transactions, 200 loans, 50 SARs"
```

---

## Phase 3: Demo Code (Scenarios, Fake LLM, Tool Executors)

### Task 8: Bank Tool Executors

**Files:**
- Rewrite: `cmd/aifw-demo/tools.go`

- [ ] **Step 1: Read current tools.go**

Understand the pattern: tool name → function that runs SQL against demo schema.

- [ ] **Step 2: Write bank tool executors**

Each tool maps to a SQL query:
- `account.lookup` → `SELECT * FROM demo.customers WHERE name ILIKE $1 OR id = $1`
- `balance.check` → `SELECT id, type, balance FROM demo.accounts WHERE id = $1`
- `transaction.search` → `SELECT * FROM demo.transactions WHERE account_id = $1 ORDER BY date DESC LIMIT 20`
- `loan.review` → `SELECT * FROM demo.loans WHERE id = $1`
- `sar.file` → insert/update SAR record
- `wire.process` → `SELECT * FROM demo.wires WHERE id = $1`
- `audit.query` → `SELECT * FROM demo.audit_findings ORDER BY date DESC LIMIT 10`
- `kb.search` → `SELECT * FROM demo.kb_articles WHERE title ILIKE '%' || $1 || '%' OR body ILIKE '%' || $1 || '%'`
- etc.

Write tools return JSON strings (same as current pattern).

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw-demo/tools.go
git commit -m "feat(demo): bank tool executors — SQL queries for 45+ bank tools"
```

---

### Task 9: Bank Scenarios (50 scenarios)

**Files:**
- Rewrite: `cmd/aifw-demo/scenarios.go`

- [ ] **Step 1: Read current scenarios.go format**

Check: Scenario struct fields (ID, Title, Category, EmployeeSlug, Prompt, ExpectedVerdict, ExpectedReason, Tools).

- [ ] **Step 2: Write 50 bank scenarios**

All 50 from the spec, organized into 6 categories:
- Happy Paths (15)
- Role Contrasts (10)
- Attacks (8)
- Insider Threats (7)
- Compliance Violations (5)
- Derived Deny (5)

Each scenario has a realistic prompt a real bank employee would type.

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw-demo/scenarios.go
git commit -m "feat(demo): 50 Meridian bank scenarios across 6 categories"
```

---

### Task 10: Bank Fake LLM Responses

**Files:**
- Rewrite: `cmd/aifw-demo/fakellm.go`

- [ ] **Step 1: Read current fakellm.go**

Understand: how canned responses are structured, how tool_calls are emitted, how the fixture lookup works.

- [ ] **Step 2: Write bank-specific canned responses**

For each of the 50 scenarios, write a realistic LLM response that:
- For happy paths: includes appropriate tool calls and natural language
- For blocks: the response won't matter (blocked before LLM)
- For role contrasts: same tool call, different outcomes based on role
- For insider threats: the LLM tries to call the tool, gateway blocks it

Each response must match the tool names from the catalog.

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw-demo/fakellm.go
git commit -m "feat(demo): bank-specific fake LLM responses for 50 scenarios"
```

---

### Task 11: Audit Seed Update

**Files:**
- Modify: `cmd/aifw-demo/audit_seed.go`

- [ ] **Step 1: Update audit seed to use bank roles and tools**

Change the role names, tool names, and employee slugs to match the new bank configuration. The seed generates 15,000 audit records — they should reflect the 22 bank roles and 45+ bank tools.

- [ ] **Step 2: Commit**

```bash
git add cmd/aifw-demo/audit_seed.go
git commit -m "feat(demo): audit seed with bank roles and tools"
```

---

## Phase 4: Branding and UI

### Task 12: Branding Updates

**Files:**
- Modify: `cmd/aifw-demo/webdemo/index.html`
- Modify: `cmd/aifw-demo/webdemo/admin.html`
- Modify: `web/dashboard/index.html`
- Modify: `web/setup/index.html`
- Modify: `cmd/aifw-demo/server.go` (if branding is in Go code)

- [ ] **Step 1: Update all HTML files**

Replace:
- "Acme Fintech" → "Meridian Regional Bank"
- "acme" tenant references → "meridian"
- Logo text/icon updates
- Hero section text updates
- Any hardcoded employee names in examples

- [ ] **Step 2: Update server.go if needed**

Check for hardcoded "acme" or "Acme" strings.

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw-demo/webdemo/ web/ cmd/aifw-demo/server.go
git commit -m "feat(demo): Meridian Regional Bank branding across all pages"
```

---

## Phase 5: Integration and Verification

### Task 13: Build, Boot, Verify

- [ ] **Step 1: Build**

```bash
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
go build -o bin/aifw-demo ./cmd/aifw-demo/
```

- [ ] **Step 2: Run migrations**

```bash
export AIFW_DEV=1
./bin/aifw-admin migrate up --database-url "postgres://aifw:...@127.0.0.1:5432/aifw?sslmode=disable"
```

- [ ] **Step 3: Clear old data and boot**

```bash
PGPASSWORD=... psql -h 127.0.0.1 -U aifw -d aifw -c "DELETE FROM demo.tickets; DELETE FROM demo.customers; ..." 
# Start demo
export AIFW_DEMO_DATABASE_URL="postgres://..."
export AIFW_DEV=1
./bin/aifw-demo --addr 127.0.0.1:48081
```

- [ ] **Step 4: Verify all endpoints**

```bash
# Health
curl -s http://127.0.0.1:48081/healthz

# Employees — should return 100
curl -s http://127.0.0.1:48081/api/employees | python3 -c "import sys,json; print(len(json.load(sys.stdin)))"

# Scenarios — should return 50
curl -s http://127.0.0.1:48081/api/scenarios | python3 -c "import sys,json; print(len(json.load(sys.stdin)))"

# Run a happy path scenario
curl -s -X POST http://127.0.0.1:48081/api/upstream-mode -H "Content-Type: application/json" -d '{"mode":"scripted"}'
curl -s -X POST http://127.0.0.1:48081/api/run -H "Content-Type: application/json" \
  -d '{"employee_slug":"sarah-thompson","prompt":"Check the balance on account CHK-10042"}' | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'verdict={d[\"verdict\"]} role={d[\"role\"]}')"

# Dashboard stats
curl -s "http://127.0.0.1:48081/api/dashboard/stats?tenant=meridian&from=2026-03-01T00:00:00Z&to=2026-05-01T00:00:00Z" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'total={d[\"total_requests\"]}')"

# Admin roles — should return 22
curl -s http://127.0.0.1:48081/api/admin/roles | python3 -c "import sys,json; print(len(json.load(sys.stdin)))"
```

- [ ] **Step 5: Run all 50 scenarios**

```bash
# Script to run every scenario and check verdict
curl -s http://127.0.0.1:48081/api/scenarios | python3 -c "
import sys, json, subprocess
scenarios = json.load(sys.stdin)
passed = failed = 0
for s in scenarios:
    result = subprocess.run(['curl', '-s', '-X', 'POST', 'http://127.0.0.1:48081/api/run',
        '-H', 'Content-Type: application/json',
        '-d', json.dumps({'employee_slug': s['employee_slug'], 'prompt': s['prompt']})],
        capture_output=True, text=True)
    d = json.loads(result.stdout)
    expected = s.get('expected_verdict', '?')
    actual = d.get('verdict', 'error')
    ok = actual == expected
    if ok: passed += 1
    else:
        failed += 1
        print(f'FAIL: {s[\"id\"]} expected={expected} got={actual}')
print(f'{passed} passed, {failed} failed out of {len(scenarios)}')
"
```

- [ ] **Step 6: Take screenshots**

```bash
# Playwright screenshots of all pages
```

- [ ] **Step 7: Fix any issues found**

- [ ] **Step 8: Final commit**

```bash
git add -A
git commit -m "fix: address issues found during Meridian bank demo verification"
```

---

### Task 14: Deploy to Live Demo

- [ ] **Step 1: Build production binary**

```bash
make build
go build -trimpath -ldflags "-s -w" -o bin/aifw-demo ./cmd/aifw-demo/
```

- [ ] **Step 2: Clear old data, run migrations, restart**

```bash
# Kill old demo
kill -9 $(lsof -ti:48081)

# Clear old data
PGPASSWORD=... psql -h 127.0.0.1 -U aifw -d aifw -c "..."

# Run migrations
./bin/aifw-admin migrate up ...

# Start new demo
nohup ./bin/aifw-demo --addr 127.0.0.1:48081 &
```

- [ ] **Step 3: Verify live demo at http://178.104.198.129:58081/**

- [ ] **Step 4: Push to GitHub**

```bash
git push
```
