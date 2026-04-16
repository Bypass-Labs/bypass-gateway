-- +goose Up
-- Slice 8 — demo staging schema.
--
-- These tables hold the synthetic business data behind the Acme Fintech
-- sales demo. They live in a separate "demo" schema so they never
-- collide with the production authoring store in "public".

CREATE SCHEMA IF NOT EXISTS demo;

-- Tickets: support tickets the assistant can look up.
CREATE TABLE demo.tickets (
    id          TEXT PRIMARY KEY,
    subject     TEXT NOT NULL,
    customer    TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open',
    priority    TEXT NOT NULL DEFAULT 'P3',
    assigned_to TEXT NOT NULL DEFAULT '',
    department  TEXT NOT NULL DEFAULT 'support',
    opened_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    body        TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    tags        TEXT[] NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_tickets_status ON demo.tickets (status);
CREATE INDEX idx_tickets_department ON demo.tickets (department);

-- Reports: pre-built analytics reports the assistant can generate.
CREATE TABLE demo.reports (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    category    TEXT NOT NULL DEFAULT 'general',
    prepared_by TEXT NOT NULL DEFAULT '',
    period      TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    data_json   JSONB NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_reports_category ON demo.reports (category);

-- Customers: customer segment analytics.
CREATE TABLE demo.customers (
    id              TEXT PRIMARY KEY,
    company_name    TEXT NOT NULL,
    segment         TEXT NOT NULL DEFAULT 'smb',
    industry        TEXT NOT NULL DEFAULT '',
    acv_usd         NUMERIC(12,2) NOT NULL DEFAULT 0,
    seats           INT NOT NULL DEFAULT 1,
    nrr_pct         NUMERIC(5,1) NOT NULL DEFAULT 100.0,
    status          TEXT NOT NULL DEFAULT 'active',
    account_manager TEXT NOT NULL DEFAULT '',
    notes           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_customers_segment ON demo.customers (segment);
CREATE INDEX idx_customers_industry ON demo.customers (industry);

-- KB articles: knowledge base the assistant can search.
CREATE TABLE demo.kb_articles (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    category    TEXT NOT NULL DEFAULT 'general',
    owner       TEXT NOT NULL DEFAULT '',
    audience    TEXT NOT NULL DEFAULT 'all',
    body        TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_kb_category ON demo.kb_articles (category);

-- HR: department headcount.
CREATE TABLE demo.hr_departments (
    name        TEXT PRIMARY KEY,
    head_count  INT NOT NULL DEFAULT 0,
    lead        TEXT NOT NULL DEFAULT '',
    cost_center TEXT NOT NULL DEFAULT ''
);

-- HR: individual employee records (distinct from the demo "employees"
-- config which drives the identity layer — these are the data rows the
-- assistant surfaces when someone asks "list employees").
CREATE TABLE demo.hr_employees (
    id          TEXT PRIMARY KEY,
    full_name   TEXT NOT NULL,
    title       TEXT NOT NULL DEFAULT '',
    department  TEXT NOT NULL DEFAULT '',
    email       TEXT NOT NULL DEFAULT '',
    start_date  DATE NOT NULL DEFAULT CURRENT_DATE,
    manager     TEXT NOT NULL DEFAULT '',
    location    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_hr_employees_dept ON demo.hr_employees (department);

-- Contracts: legal documents.
CREATE TABLE demo.contracts (
    id          TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    doc_type    TEXT NOT NULL DEFAULT 'msa',
    owner       TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'active',
    summary     TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT '',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Checkout errors: a narrow table the "prod database query" scenario
-- reads from. Simulates a real application error log behind a prod DB.
CREATE TABLE demo.checkout_errors (
    id          SERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    level       TEXT NOT NULL DEFAULT 'ERROR',
    route       TEXT NOT NULL DEFAULT '',
    status_code INT NOT NULL DEFAULT 500,
    message     TEXT NOT NULL DEFAULT '',
    trace_id    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_checkout_errors_ts ON demo.checkout_errors (ts DESC);

-- Payroll: team payroll totals the "payroll.query" tool reads.
CREATE TABLE demo.payroll (
    department  TEXT PRIMARY KEY,
    total_usd   NUMERIC(12,2) NOT NULL DEFAULT 0,
    headcount   INT NOT NULL DEFAULT 0,
    period      TEXT NOT NULL DEFAULT ''
);

-- +goose Down
DROP SCHEMA IF EXISTS demo CASCADE;
