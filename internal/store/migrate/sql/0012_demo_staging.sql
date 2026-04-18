-- +goose Up
-- Slice 8 — demo staging schema.
--
-- These tables hold the synthetic business data behind the Meridian
-- Regional Bank demo. They live in a separate "demo" schema so they
-- never collide with the production authoring store in "public".

CREATE SCHEMA IF NOT EXISTS demo;

-- Bank customers
CREATE TABLE IF NOT EXISTS demo.customers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ssn_last4 TEXT,
    dob DATE,
    address TEXT,
    phone TEXT,
    email TEXT,
    kyc_status TEXT NOT NULL DEFAULT 'pending',
    risk_rating TEXT NOT NULL DEFAULT 'standard',
    relationship_since DATE,
    products JSONB NOT NULL DEFAULT '[]',
    total_relationship_value NUMERIC,
    assigned_banker TEXT,
    branch TEXT
);

-- Bank accounts
CREATE TABLE IF NOT EXISTS demo.accounts (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    type TEXT NOT NULL,
    balance NUMERIC NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    opened DATE,
    branch TEXT,
    interest_rate NUMERIC DEFAULT 0
);

-- Transactions
CREATE TABLE IF NOT EXISTS demo.transactions (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    type TEXT NOT NULL,
    amount NUMERIC NOT NULL,
    description TEXT,
    date DATE NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed',
    channel TEXT,
    teller_id TEXT
);

-- Loans
CREATE TABLE IF NOT EXISTS demo.loans (
    id TEXT PRIMARY KEY,
    borrower_id TEXT NOT NULL,
    type TEXT NOT NULL,
    original_amount NUMERIC NOT NULL,
    current_balance NUMERIC NOT NULL,
    rate NUMERIC NOT NULL,
    term_months INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'current',
    risk_grade TEXT,
    officer TEXT,
    collateral TEXT,
    next_payment DATE,
    covenant_status TEXT DEFAULT 'compliant'
);

-- Suspicious Activity Reports
CREATE TABLE IF NOT EXISTS demo.sars (
    id TEXT PRIMARY KEY,
    subject_id TEXT NOT NULL,
    filing_date DATE NOT NULL,
    amount_involved NUMERIC,
    activity_type TEXT NOT NULL,
    narrative TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'filed',
    analyst TEXT
);

-- Wire transfers
CREATE TABLE IF NOT EXISTS demo.wires (
    id TEXT PRIMARY KEY,
    originator_account TEXT NOT NULL,
    beneficiary TEXT NOT NULL,
    beneficiary_bank TEXT,
    amount NUMERIC NOT NULL,
    currency TEXT NOT NULL DEFAULT 'USD',
    ofac_status TEXT NOT NULL DEFAULT 'cleared',
    status TEXT NOT NULL DEFAULT 'completed',
    approver TEXT,
    date DATE NOT NULL
);

-- Compliance alerts
CREATE TABLE IF NOT EXISTS demo.compliance_alerts (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject_id TEXT,
    description TEXT NOT NULL,
    score NUMERIC,
    status TEXT NOT NULL DEFAULT 'open',
    analyst TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Audit findings
CREATE TABLE IF NOT EXISTS demo.audit_findings (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    finding TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    remediation TEXT,
    auditor TEXT,
    date DATE NOT NULL
);

-- KB articles (bank procedures, regulatory guidance)
CREATE TABLE IF NOT EXISTS demo.kb_articles (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    body TEXT NOT NULL,
    updated_at DATE
);

-- HR employee records
CREATE TABLE IF NOT EXISTS demo.hr_employees (
    slug TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    department TEXT NOT NULL,
    title TEXT NOT NULL,
    hire_date DATE,
    salary_band TEXT,
    performance_rating TEXT,
    manager TEXT
);

-- Board reports
CREATE TABLE IF NOT EXISTS demo.board_reports (
    id TEXT PRIMARY KEY,
    month TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    prepared_by TEXT
);

-- +goose Down
DROP SCHEMA IF EXISTS demo CASCADE;
