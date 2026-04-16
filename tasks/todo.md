# Task: Slice 8 — Real data, real tools, real role management

Fix the three structural lies in the current demo:
1. "Data behind the gateway" is actually YAML loaded at boot. → Move to Postgres.
2. Tool calls are cosmetic strings on fake responses. → Make them execute real SQL.
3. Role definitions are read-only YAML. → Add live role CRUD that takes effect
   on the next request, no restart.

This also closes the live-mode bug the screenshot showed: junior dev got
"Allowed" because Claude was called without a tools block, so the firewall
had no tool call to authorize. After Slice 8.3, live mode gives Claude real
tools, the firewall intercepts each tool_use, and the junior-vs-senior
contrast works correctly against a real upstream.

## Postgres target

Host Postgres 16 is already running on this box (systemctl postgresql@16, port 5432).
`aifw` user + `aifw` database already exist (created prior to this session, empty).
Password set fresh this session, stored at /tmp/pgpw_slice8.txt — will be moved
into .env.demo on first real connection and the tmp file deleted.

No docker; no new infra. We pay the production-daemon migration cost upfront
because the demo will use the same pgstore the production daemon uses.

## Architecture

- **Single Postgres database, two schemas:**
  - `public` — existing Slice 5 tables (tenants, api_keys, roles,
    catalog_versions, role_versions, audit_log). Migrations 0001–0011.
  - `demo` — new Slice 8 tables (tickets, reports, customers, kb_articles,
    hr_departments, hr_headcount, contracts). Migration 0012.

- **Role mutation path:** reuse `pgstore.CreateRoleVersion` +
  `PromoteRoleVersion` — the same code path `aifw-admin role create-version`
  already uses. No parallel mutation layer.

- **Policy hot-reload:** wrap `*policy.Engine` behind a sync.RWMutex inside
  `demoRuntime`. Add `ReloadPolicy(ctx)` that reads live YAML from pgstore,
  builds a fresh Engine via `policy.New`, atomic pointer swap. Readers take
  a read-lock snapshot at the top of `runPipeline`. This pattern is local to
  the demo for now; if the production daemon wants it later, we lift it.

- **Tool execution:** real SQL against the `demo` schema. Every read tool
  (ticket.read, ticket.search, report.generate, db.query, customer_segment.query,
  kb.search, etc.) maps to a parameterized query. Write tools (deploy.production,
  model.deploy) stay as audit-only no-op stubs — they don't actually deploy
  anything, but the firewall still authorizes/denies them as before.

- **Anthropic tool-use loop:** build the Anthropic `tools` schema from
  `catalog.yaml` at boot. On live-mode request:
  1. Call Anthropic Messages with tools + conversation
  2. Parse response `content` blocks
  3. For each `tool_use` block:
     - Run through `policy.AuthorizeToolCall`
     - Allowed → execute via the same tool executor scripted mode uses,
       append a `tool_result` block to messages
     - Denied → append `tool_result{is_error: true, content: "access denied: ..."}`
  4. Re-call Anthropic with the extended conversation
  5. If the next response has no `tool_use` blocks OR we hit 5 iterations,
     return the final text
  Every tool_use (allowed or denied) is recorded as a pipeline stage.

## Commits

### 8.1 — Postgres demo schema + seed + connection
Files:
- internal/store/migrate/sql/0012_demo_staging.sql (new)
- cmd/aifw-demo/demodb.go (new — connection pool, query helpers)
- cmd/aifw-demo/seed.go (new — reads existing configs/demo/staging/*.yaml,
  upserts into demo schema tables; idempotent)
- cmd/aifw-demo/wiring.go (reads AIFW_DEMO_DATABASE_URL, runs migrations,
  connects to pgstore, falls back to in-memory if DATABASE_URL is unset so
  local dev without Postgres still works)
- cmd/aifw-demo/main_test.go (test harness uses pg if available, skips
  cleanly if not)
- configs/demo/staging/*.yaml (expanded — 200 tickets, 60 reports,
  100 customers, 40 KB articles, full HR roster, 10 contracts)

Done when:
- `psql -d aifw -c "\dt demo.*"` shows all 7 tables
- `SELECT count(*) FROM demo.tickets;` returns 200+
- Demo binary boots with AIFW_DEMO_DATABASE_URL set, logs
  "demo_schema_seeded version=1 tickets=200 reports=60 ..."
- All existing tests still green

### 8.2 — Real tool executor
Files:
- cmd/aifw-demo/tools.go (new — registry of tool name → function)
- cmd/aifw-demo/fakellm.go (rewrite: emit tool_calls with real args
  parsed from the prompt; no longer holds canned text)
- cmd/aifw-demo/server.go (runPipeline executes the tool after
  authorization and renders the result into llmText)
- cmd/aifw-demo/tools_test.go (new — each tool's happy path + denial path)

Done when:
- Scripted mode's "summarize ticket 4471" actually runs
  `SELECT * FROM demo.tickets WHERE id='4471'` and renders the real row
- Existing 25 scenarios still pass (verdicts + reason codes unchanged)
- The junior-vs-senior contrast works the same in scripted mode: real
  `db.query` tool, junior denied, senior allowed, both through the real
  executor

### 8.3 — Anthropic tool-use loop with firewall intercept
Files:
- cmd/aifw-demo/upstream_real.go (add completeWithTools method — loop with
  intercept)
- cmd/aifw-demo/upstream_real_test.go (stubbed tool-use loop: test that
  denied tool_use gets is_error=true tool_result, allowed tool_use executes
  and is charged to budget, loop terminates at 5 iterations)
- cmd/aifw-demo/server.go (live mode path uses completeWithTools,
  passes the same tool executor scripted mode uses)
- cmd/aifw-demo/catalog_tools.go (new — converts catalog.Catalog into
  Anthropic tools schema at boot)

Done when:
- Live-mode call with "query the prod database for recent errors" as
  Omar (junior dev) returns verdict=block, reason=tool_denied_explicit,
  trace shows Claude attempted db.query and the firewall denied it BEFORE
  the SQL ran. No DB query hit Postgres.
- Same prompt as Ravi (senior) returns verdict=allow with the real rows
  from demo.checkout_errors embedded in Claude's reply.
- The screenshot bug is fixed.

### 8.4 — Role management admin UI + live policy reload
Files:
- cmd/aifw-demo/admin.go (new — /api/admin/roles GET/POST/PUT, /api/admin/reload)
- cmd/aifw-demo/wiring.go (wrap policy.Engine behind RWMutex, add ReloadPolicy)
- cmd/aifw-demo/webdemo/admin.html (new)
- cmd/aifw-demo/webdemo/admin.js (new)
- cmd/aifw-demo/webdemo/admin.css (new, or merged into style.css)
- cmd/aifw-demo/webdemo/index.html (add "Admin" link in header)
- cmd/aifw-demo/server.go (mount /admin and /api/admin/* handlers)
- cmd/aifw-demo/main_test.go (create-role → reload → junior now allowed)

Done when:
- Admin page loads, shows current roles with tool allow/deny lists
- "Create role" button opens a form; submit writes via
  pgstore.CreateRoleVersion → PromoteRoleVersion
- After promote, ReloadPolicy fires automatically
- A fresh /api/run on the next request uses the new role without a restart
- "Assign role to employee" writes to a new demo.employee_role_overrides
  table and the next request reflects it

## Non-goals

- No change to `aifw-admin` CLI. It keeps working as-is.
- No change to the production daemon. Hot-reload stays a demo feature.
- No authentication on the admin page beyond the existing nginx basic-auth
  — if a prospect can see the demo they can edit roles. (User confirmed
  default option (a).)
- No persistent role history surface in the UI — we use the versioning
  under the hood but the UI shows "current state only" for simplicity.

## Security posture

- AIFW_DEMO_DATABASE_URL uses sslmode=disable (localhost socket or loopback).
- Password generated via openssl rand -hex 16, stored in .env.demo (600 perms,
  gitignored), /tmp/pgpw_slice8.txt deleted after first successful boot.
- The `aifw` user has Create DB but is NOT a superuser. Migrations create
  the `demo` schema under this user.
- Write tools (deploy.*, model.deploy) remain no-ops in the executor — no
  way for a prospect to actually deploy anything via the demo even if they
  edit a role to allow it.

## Tasks
- [ ] 8.1 — Postgres schema + seed + connection
- [ ] 8.2 — Real tool executor
- [ ] 8.3 — Anthropic tool-use loop with firewall intercept
- [ ] 8.4 — Role management admin UI + live reload

## Results
(pending)
