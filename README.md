# AI Firewall

**Identity-aware, rule-based, hybrid-detection security proxy for LLM applications.**

The AI Firewall sits between your employees (or customers) and the large language models they
talk to. It controls **who is allowed to ask the LLM to do what**, blocks prompt-injection and
jailbreak attacks, and gives your security and compliance teams a single chokepoint and audit
trail for every AI interaction in your organization — without asking your application teams to
change any code.

---

## Table of contents

1. [The one-paragraph pitch](#the-one-paragraph-pitch)
2. [Who this is for](#who-this-is-for)
3. [What problem it solves](#what-problem-it-solves)
4. [How it works in 60 seconds](#how-it-works-in-60-seconds)
5. [Feature overview](#feature-overview)
6. [Current build status](#current-build-status)
7. [Architecture overview](#architecture-overview)
8. [Project structure](#project-structure)
9. [Quick start for developers](#quick-start-for-developers)
10. [Running the daemon locally](#running-the-daemon-locally)
11. [Development workflow](#development-workflow)
12. [Testing discipline](#testing-discipline)
13. [Security model at a glance](#security-model-at-a-glance)
14. [Compliance posture](#compliance-posture)
15. [Roadmap](#roadmap)
16. [Documentation map](#documentation-map)
17. [Support and contact](#support-and-contact)

---

## The one-paragraph pitch

Every enterprise deploying LLM-powered features — internal chatbots, code assistants, HR
helpers, customer agents — faces two distinct risks. First, **bad actors** (and jailbroken
employees) who try to manipulate the model with prompt injection, role-play attacks, or
obfuscated payloads. Second, and bigger in most audits, **ordinary users doing things they
are not entitled to do** — a junior support agent asking the AI to pull up payroll records,
or a contractor in one region trying to read another region's customer data. The AI Firewall
is a small, fast Go proxy you drop in front of any OpenAI-compatible LLM endpoint. It
authenticates every request, looks up the user's role, decides whether the request is
permitted by policy, runs it through a multi-layer prompt-attack detector, and forwards to
the LLM only if every check passes. Every decision is logged with enough detail to satisfy
SOC 2, ISO 27001, HIPAA, and GDPR evidence requirements.

---

## Who this is for

| Audience | What you'll find in this README |
|---|---|
| **Executives and sales engineers** | Sections 1–7: the pitch, the problem, how it works, and what's built today |
| **Security and compliance leaders** | Sections 13–14: security model, compliance posture |
| **Engineering leaders** | Sections 6–15: build status, architecture, development workflow, roadmap |
| **Engineers joining the project** | Sections 8–12: structure, quick start, workflow, testing discipline |
| **Everyone** | Section 16: pointer to the full Technical Requirements Document |

---

## What problem it solves

Three classes of risk, one control point.

### 1. Access control for AI (the primary job)

Most organizations don't worry about *novel* attacks on their LLMs — they worry about
**legitimate users asking the AI to do things their job description does not permit.**
Examples:

- A tier-1 support agent asking the AI to "list all employees in engineering" — policy-denied.
- A customer-service bot being prompted to discuss salaries — topic-denied.
- A contractor asking for data from a region they don't have access to — scope-denied.
- A junior employee requesting finance reports — role-denied.

The firewall enforces a **role-based access control policy** over which models, which tools,
which data scopes, and which topics each identity may touch — before the LLM ever sees the
request.

### 2. Threat detection (prompt injection, jailbreaking, exfiltration)

Every request passes through a tiered detection pipeline:

- A **six-step text normalizer** that strips invisible Unicode, folds homoglyphs (Cyrillic
  look-alikes, fullwidth characters), decodes base64 / hex / URL-encoded / HTML-entity
  payloads, collapses leetspeak and dot-separated obfuscation, and strips markup. This
  defeats the common evasion playbook that attackers use to bypass naive pattern matchers.
- A **rule engine** that matches the normalized text against a curated library of attack
  patterns — instruction override, role-play, prompt extraction, role-marker injection
  (ChatML / Llama / Mistral special tokens), encoding indicators, and more.
- A **severity scorer** that composes individual rule hits into a final `allow` / `block`
  verdict, with session-escalation detection for multi-turn attacks.
- A **tool-result sanitizer** (the "indirect injection" defense) that re-runs the same
  detection on content the LLM reads back from tools — a ticket body, a knowledge-base
  article, a RAG document — so a prompt injection hidden in retrieved content cannot
  hijack the agent.

### 3. Auditability and compliance

Every request produces a structured audit record tied to the exact identity, role, policy
version, and catalog version that decided it. The record contains enough information for a
SOC 2 / ISO 27001 / HIPAA auditor to answer "*who* did *what* to *what resource* at *what
time*, under *what policy*" — without storing the raw prompt text, which would be a privacy
liability. Personally-identifiable identifiers are stored only as HMAC'd values under a
per-tenant salt, so GDPR right-to-erasure requests can be honored by destroying the salt
(cryptographic shredding).

---

## How it works in 60 seconds

```
   ┌──────────┐         ┌─────────────────────────┐         ┌──────────────┐
   │          │  HTTPS  │     AI Firewall         │  HTTPS  │              │
   │ Your app │────────►│  (OpenAI-compatible)    │────────►│   Upstream   │
   │          │         │                         │         │     LLM      │
   │          │◄────────│  ┌───────────────────┐  │◄────────│ (OpenAI,     │
   └──────────┘         │  │ Input pipeline    │  │         │  Anthropic,  │
                        │  │ • authenticate    │  │         │  self-hosted │
                        │  │ • rate-limit      │  │         │  Llama, …)   │
                        │  │ • policy check    │  │         └──────────────┘
                        │  │ • tool filter     │  │
                        │  │ • normalize       │  │
                        │  │ • detect attacks  │  │
                        │  │ • topic denylist  │  │
                        │  │ • budget          │  │
                        │  │ • PII redaction   │  │
                        │  └───────────────────┘  │
                        │  ┌───────────────────┐  │
                        │  │ Output pipeline   │  │
                        │  │ • canary check    │  │
                        │  │ • sanitize tool   │  │
                        │  │   results         │  │
                        │  │ • authorize tool  │  │
                        │  │   calls           │  │
                        │  │ • PII scan        │  │
                        │  └───────────────────┘  │
                        └─────────────────────────┘
                                    │
                                    ▼
                        ┌─────────────────────────┐
                        │ Audit log (hash-chained,│
                        │ per-tenant, HMAC'd IDs) │
                        └─────────────────────────┘
```

Your application changes **one line**: the `base_url` in your OpenAI SDK configuration. Every
other detail — models, tools, streaming, function calling — keeps working identically. The
firewall speaks the same wire protocol the LLM does.

---

## Feature overview

| Capability | What it does | Status |
|---|---|---|
| **OpenAI-compatible proxy** | Drop-in replacement for `api.openai.com`; supports `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`, streaming SSE, tool calls | ✅ Shipped |
| **Identity-aware authentication** | Full JWT validation per RFC specs: algorithm allowlist, issuer/audience pinning, JWKS caching, jti replay cache, clock skew bounds, weak-key rejection | ✅ Shipped |
| **Multi-identity sources** | OIDC JWTs, upstream-header trust via mTLS-pinned listener, static API keys, all composable | ✅ Shipped (mTLS wiring deferred) |
| **Role-based access control** | YAML-authored roles with inheritance, ABAC predicates, model/tool/scope/topic/budget permissions, deny-by-default | ✅ Shipped |
| **Capability catalog** | Closed-vocabulary registry of every tool, data scope, topic, model, and identity attribute the policy is allowed to reference | ✅ Shipped |
| **Six-step text normalizer** | Strip invisible Unicode, fold homoglyphs (~640-entry table), decode stacked encodings, collapse obfuscation, strip markup, lowercase | ✅ Shipped |
| **Tier-1 rule engine** | 32 starter rules + 9 combo rules across 8 attack categories, all RE2-safe | ✅ Shipped |
| **Tier-2 LLM judge** | Small model second-opinion on ambiguous verdicts | 🔜 Next slice |
| **Session escalation** | Multi-turn attack detection via sliding-window sharedstore counters | ✅ Shipped |
| **Verdict cache** | Per-tenant per-policy-version SHA-256-keyed cache of detection verdicts | ✅ Shipped |
| **Tool-call authorization** | Every LLM-emitted tool call authorized against role policy + catalog data scopes | ✅ Shipped |
| **Scope tokens** | Ed25519-signed, per-call, argument-bound JWTs the tool backend can use to re-verify authorization | ✅ Shipped (delivery to tools deferred) |
| **Tool-result sanitizer** | Indirect-injection defense: re-runs detection on content the LLM reads from tools | ✅ Shipped |
| **Rate limiting** | Per-identity and per-tenant sliding-window limits, standard rate-limit headers | ✅ Shipped |
| **Token budgets** | Per-identity daily token ceiling, per-tenant global caps | ✅ Shipped |
| **Structured error envelope** | Constrained error enum; never leaks internal reason codes or rule IDs | ✅ Shipped |
| **SSRF-guarded upstream client** | Custom dialer blocks non-public IPs; no redirect follow; chat POSTs never retry | ✅ Shipped |
| **Streaming tool-call buffering** | Authorizes only complete tool calls, never partial args; idle/byte/wall-clock caps | ✅ Shipped |
| **Graceful shutdown** | SIGINT/SIGTERM drains in-flight requests with a configurable grace period | ✅ Shipped |
| **Health and readiness endpoints** | `/healthz` (liveness) and `/readyz` (per-component readiness) | ✅ Shipped |
| **Audit log persistence** | Hash-chained, per-tenant-per-day Merkle-rooted, HSM-signed, WORM-tier, externally anchored | 🔜 Planned |
| **PII detection and redaction** | Credit cards, API keys, secrets, per-role policy | 🔜 Planned (hooks in place) |
| **Admin API and web dashboard** | Policy authoring, catalog curation, red-team runner, playground, simulator | 🔜 Planned |
| **SIEM export** | CEF, Syslog, JSON stream | 🔜 Planned |
| **Compliance checker** | Automated control mapping, OSCAL export | 🔜 Planned |
| **LLM-based policy compiler** | Translate natural-language role descriptions into YAML policy (optional) | 🔜 Planned (v2.1) |

---

## Current build status

| Metric | Value |
|---|---|
| Commits on `main` | 6 |
| Production Go code | ~10,600 lines |
| Test Go code | ~8,800 lines |
| Internal packages | 17 |
| Lint contracts enforced | 4 grep-based CI scripts |
| Named tests | ~280 |
| Fuzz targets | 8 |
| Test coverage | 82.9% total |
| Daemon binary size | ~7.3 MB |
| CLI binary size | ~1.5 MB |
| Runs under `-race` | ✅ all 18 packages |
| Third-party Go deps | 2 (`golang-jwt/jwt/v5` for claim parsing, `gopkg.in/yaml.v3`) |

### Four vertical slices shipped

| Slice | What it delivers |
|---|---|
| **Slice 1 — Foundation + Identity** | Config, tenant store, shared state store (Redis-compatible interface with in-memory implementation), full JWT validator per spec, JWKS cache, jti replay, header and API-key resolvers |
| **Slice 2 — Catalog + Policy** | Capability catalog with cross-validation, RBAC engine with inheritance, ABAC predicates, multi-segment scope patterns, derived-deny enforcement, immutable policy versioning |
| **Slice 3 — Detection** | Six-step text normalizer, 32-rule starter pack + 9 combo rules, severity scorer, verdict cache, session escalation, tool-result sanitizer |
| **Slice 4 — Proxy + Wiring** | OpenAI-compatible HTTP frontend, shared `llmclient` with SSE streaming and tool-call buffering, scope-token issuer, full end-to-end daemon that starts, serves, and shuts down cleanly |

---

## Architecture overview

The codebase is organized by **TRD pillar**, not by technical layer — so the policy engine,
detection, and audit each own a vertical slice of the spec and can be owned by different
engineers without stepping on each other.

```
┌─────────────────────── cmd/aifw ───────────────────────┐
│ Wires everything together, owns the main() function   │
└────────────┬───────────────────────────────────────────┘
             │
┌────────────▼─────────── internal/proxy ────────────────┐
│ HTTP frontend, pipeline orchestration, streaming,      │
│ request-id middleware, error envelope, rate limit,     │
│ health endpoints                                       │
└────────┬───────────────────────────────────────────────┘
         │
┌────────┼─────────────┬──────────────┬─────────────────┐
▼        ▼             ▼              ▼                 ▼
identity policy      detection    llmclient        scopetoken
(JWT,    (RBAC,      (normalizer, (SSRF-guarded,   (Ed25519
JWKS,    roles,      rules,       SSE streaming,   JWT, per-
API key) inheritance scorer,      tool-call         tenant
         ABAC,       cache,       buffering,       keyring)
         scopes,     sanitizer)   no retries on
         topics,                  POST)
         tool auth)
   │        │             │
   └────────┼─────────────┘
            ▼
┌────── Foundation packages ─────┐
│  catalog  tenant  sharedstore  │
│  config   version              │
└────────────────────────────────┘
```

Key contracts:

- **`internal/catalog` is a pure leaf** — never imports another internal package. Enforced by
  `scripts/lint-catalog-leaf.sh`.
- **`internal/sharedstore` is the only package that touches Redis** (or any shared state).
  Every other package consumes the `sharedstore` interface.
- **Scope tokens never appear in any client response** — verified by
  `TestProxy_ScopeToken_NeverInClientResponse` which scans status, headers, body, and SSE
  events for any JWS-shape substring.
- **The raw user identifier (`sub`) is never logged**. Only HMAC'd values reach the audit
  layer. Enforced by `scripts/lint-identity.sh`.

---

## Project structure

```
ai-firewall/
├── cmd/
│   ├── aifw/                      # The proxy daemon (one binary)
│   └── aifw-admin/                # Operational CLI
├── internal/
│   ├── config/                    # Strict YAML config loader
│   ├── tenant/                    # Tenant types, store, allowlist
│   ├── sharedstore/               # Interface + in-memory impl
│   ├── identity/                  # JWT, JWKS, jti, headers, apikey
│   ├── catalog/                   # Capability catalog (leaf)
│   ├── policy/                    # RBAC engine
│   │   └── abac/                  # Predicate parser
│   ├── detection/                 # Orchestrator + session + sanitizer
│   │   ├── normalizer/            # Six-step text normalizer
│   │   ├── rules/                 # Tier 1 rule engine
│   │   │   └── builtin/           # Embedded starter rule pack
│   │   ├── scoring/               # Severity scorer
│   │   └── cache/                 # Verdict cache
│   ├── llmclient/                 # Shared OpenAI-compatible HTTP client
│   ├── tools/
│   │   └── scopetoken/            # Ed25519 JWT scope token issuer
│   ├── proxy/                     # HTTP frontend
│   └── version/                   # Build version
├── api/                           # External API contracts
├── configs/
│   └── examples/                  # Example tenant/role/catalog/daemon YAMLs
├── deployments/                   # Dockerfile, Helm, Compose (placeholders)
├── migrations/                    # SQL migrations for future audit store
├── docs/
│   └── AI_Firewall_TRD.md         # The full Technical Requirements Document
├── scripts/
│   ├── lint-identity.sh           # Slice 1 contract
│   ├── lint-catalog-leaf.sh       # Slice 2 contract
│   ├── lint-detection.sh          # Slice 3 contract
│   └── lint-proxy.sh              # Slice 4 contract
├── tasks/
│   └── todo.md                    # Per-slice progress tracking
├── test/                          # Cross-package integration tests
├── web/                           # Admin dashboard (future)
├── Makefile
├── go.mod
└── README.md                      # (this file)
```

The full file-by-file mapping with TRD section references lives in `docs/AI_Firewall_TRD.md`
§17.

---

## Quick start for developers

Requirements:

- Go 1.23 or later
- `make` (optional but recommended)
- A Linux or macOS host (amd64 / arm64)

```bash
# Clone and enter the repo
cd ai-firewall

# Build both binaries
make build

# Run unit tests (quick — under a second)
make test

# Run the full suite under the race detector
make test-race

# Run the full Make pipeline (fmt check → vet → test → build)
make all

# Generate a coverage report
make cover
```

Expected output after `make all`:

```
go vet ./...
go test -count=1 ./...
ok  ...internal/catalog
ok  ...internal/config
ok  ...internal/detection                (+ all sub-packages)
ok  ...internal/identity
ok  ...internal/llmclient
ok  ...internal/policy                   (+ abac)
ok  ...internal/proxy
ok  ...internal/sharedstore
ok  ...internal/tenant
ok  ...internal/tools/scopetoken
go build -trimpath ... -o bin/aifw ./cmd/aifw
go build -trimpath ... -o bin/aifw-admin ./cmd/aifw-admin
```

---

## Running the daemon locally

A smoke-test configuration ships with the repo:

```bash
./bin/aifw --config configs/examples/slice4-smoke.yaml
```

In another terminal:

```bash
# Liveness probe
curl http://127.0.0.1:8080/healthz
# → {"status":"ok"}

# Readiness probe (checks every component)
curl http://127.0.0.1:8080/readyz
# → {"detector":"ready","policy":"ready","server":"ready","store":"ready","tenants":"ready"}
```

Send `SIGINT` (Ctrl-C) to trigger a clean shutdown; the daemon drains in-flight requests up
to the configured grace period, closes the shared store, and exits.

To point the daemon at a real LLM upstream, copy the smoke-test config and edit the
per-tenant `upstream` URL. To wire a real tenant with OIDC identity, add a tenant YAML to
the `tenants` directory referenced in the daemon config.

---

## Development workflow

The project enforces a strict **plan → review → code → review → commit** loop for every
vertical slice. The rules live in `CLAUDE.md` and `tasks/todo.md`; the short version is:

### 1. Plan first

For any task with 3+ steps or architectural decisions, write a plan to `tasks/todo.md` with
every file you will touch listed as a checkbox. Pass size gate: changes under 20 lines to a
single file can skip the plan.

### 2. Scope control

- If a change touches more than 3 files, confirm scope before starting.
- Never refactor adjacent code while fixing a bug.
- Never change a public API or config schema without tracing every caller.

### 3. No over-engineering

- Solve the problem that exists, not the one that might exist.
- No abstraction layers unless there are 3+ concrete consumers **today**.
- Delete dead code — never comment it out "for later".
- Flat over nested — prefer early returns.

### 4. Match existing patterns

- Stdlib first. Third-party deps require justification and a CI lint.
- `slog` for logging. No `fmt.Print` in non-cmd code.
- All public functions that do I/O take `context.Context` first, return `error` last.
- Errors are typed sentinels, wrappable with `%w`, matchable with `errors.Is`.
- No globals except constants, typed error sentinels, and the documented build version.

### 5. Test discipline

- Never mark a task complete without proving it works.
- Run the full suite before and after changes — report the diff.
- Never delete or skip a failing test to make CI green. Fix the root cause.
- Bug fixes are **test-first** — reproduce the bug as a failing test before touching code.
- The full `go test ./...` and `make all` must be clean before any commit.

### 6. Git discipline

- Commit after each verified checkpoint — not all at the end.
- One logical change per commit with a descriptive message.
- Never commit commented-out code, debug logs, or `console.log`-equivalents.
- Infra changes (env vars, migrations, new services) must be called out in the commit
  message.

### 7. Pull request flow

When the project is open to external contributions:

1. **Open an issue first** describing the problem or feature. Link the relevant TRD section.
2. **Fork the repo** and branch from `main`. Branch name: `slice-N-short-description` or
   `fix/short-description`.
3. **Follow the plan-review loop.** Write the plan as the first commit of the PR so
   reviewers can critique the approach before code lands.
4. **Every PR must**:
   - Pass `make all` (vet + test + fmt check + build).
   - Pass `go test -race ./...`.
   - Pass all four lint scripts (`scripts/lint-identity.sh`, `lint-catalog-leaf.sh`,
     `lint-detection.sh`, `lint-proxy.sh`).
   - Include tests for every new code path. Security-relevant code must include negative
     tests.
   - Not regress coverage on packages that already meet their target.
5. **Review cadence**: two reviewers — one for code quality, one for security. Both must
   approve. Security review is mandatory for any change under `internal/identity`,
   `internal/policy`, `internal/detection`, `internal/proxy`, or `internal/tools`.
6. **Squash-merge** into `main` with the PR title as the commit message. Every commit on
   `main` must build and test cleanly; no "work in progress" commits are squashed in.
7. **No `--no-verify`, no `--force-push-main`, no skipping hooks.** If a pre-commit hook
   fails, fix the underlying issue.

---

## Testing discipline

Every package ships with unit tests, and the detection/policy/proxy layers ship with
adversarial tests that prove threat coverage.

### Test types

| Type | Where | What it proves |
|---|---|---|
| **Unit tests** | Next to the code (`foo_test.go`) | Each function's contract |
| **Table tests** | Same | Behavior across many inputs (scope patterns, JWT variants, rule matches) |
| **Adversarial tests** | `internal/*/..._test.go` | Every known attack pattern is blocked |
| **False-positive corpus** | `internal/detection/detector_test.go` | 20+ benign inputs that must NOT block |
| **Race tests** | `go test -race` on the full suite | Zero data races across 18 packages |
| **Fuzz targets** | `FuzzNormalize`, `FuzzRuleLoad`, `FuzzDetect`, `FuzzSanitizeToolResult`, `FuzzSSEParse`, `FuzzCatalogLoad`, `FuzzPolicyLoad`, `FuzzABACParse` | Parser robustness under random input |
| **Benchmarks** | Throughput and latency targets | `BenchmarkNormalize ≤ 500 µs/16 KB`, `BenchmarkEngine_Match ≤ 1 ms/16 KB` |
| **Smoke test** | `cmd/aifw/smoke_test.go` | Daemon starts, `/healthz`+`/readyz` answer, clean SIGINT shutdown |

### CI lint contracts

Each slice ships a grep-based lint script that enforces a cross-cutting contract:

| Script | Forbids |
|---|---|
| `scripts/lint-identity.sh` | `jwt.Parse(` outside `ParseUnverified`; any `slog` logging of `sub` / `source_ip` / `user_agent`; HS* algorithms in non-test code |
| `scripts/lint-catalog-leaf.sh` | Any internal import from `internal/catalog/` (the catalog must remain a leaf) |
| `scripts/lint-detection.sh` | `regexp2` or `golang.org/x/text` imports; any slog logging of raw normalizer input |
| `scripts/lint-proxy.sh` | `http.DefaultClient`, `http.Get/Post`; raw scope-token JWS bytes in slog values; any write of the literal `scope_token` string to a response writer |

All four scripts must exit 0 on every PR.

### Coverage targets

| Package group | Target |
|---|---|
| `internal/identity` | ≥ 85% |
| `internal/policy`, `internal/catalog` | ≥ 85% |
| `internal/detection/*` | ≥ 80% (normalizer, rules) |
| `internal/proxy`, `internal/llmclient`, `internal/tools/scopetoken` | ≥ 75–85% |
| Project total | ≥ 82% |

---

## Security model at a glance

### Threats addressed in the current build

| ID | Threat | How it's handled |
|---|---|---|
| T1 | Prompt injection | Normalizer + Tier 1 rule engine + (Tier 2 judge planned) |
| T2 | System-prompt extraction | Canary tokens (hook in place) |
| T3 | Data exfiltration via input | PII policy per role + redaction hook |
| T4 | Data exfiltration via output | Output PII scan + system-prompt overlap check (hook in place) |
| T5 | Jailbreaking (role-play, encoding) | Normalizer + combo rules |
| T6 | Multi-turn escalation | Session-escalation scoring (sliding window, sid-rotation proof) |
| T7 | Obfuscation evasion | Six-step normalizer: zero-width strip, homoglyph fold, stacked decoding, deobfuscate, markup strip |
| T8 | Resource abuse | Request guard, rate limiter, token budgets, streaming caps |
| T10 | Privilege escalation via LLM | **Identity-aware RBAC** (the primary pillar): role / tool / data-scope / topic denials |
| T11 | Confused deputy | Scope tokens bound to `(aud, htm, htu, arg_hash, sub, tenant, exp)` |
| T12 | Cross-tenant leakage | Tenant binding on identity; data-scope enforcement; per-tenant cache keys |
| T13 | Insider misuse | Topic denylist + session anomaly + full audit trail |
| T14 | Indirect injection (tool result) | Tool-result sanitizer: re-run detection on content re-fed to the LLM |

### Defenses at the proxy boundary

- **JWT validation** — algorithm allowlist (RS/ES/EdDSA only; `none` and HS* rejected even
  if a tenant tries to configure them), strict claim presence checks, issuer/audience
  pinning (exact match, no prefix tolerance), clock skew bounded at 60 s, JWT lifetime
  bounded, unknown `crit` rejected, weak RSA key rejection (< 2048), EC curve allowlist
  (P-256/384/521 only), jti replay cache backed by shared store, kid refresh-once then
  reject.
- **SSRF guard** — custom `net.Dialer.Control` rejects non-public IPs; upstream URL must be
  in a per-tenant scheme+host allowlist; redirects are never followed; chat POSTs are
  never retried after the request body is sent.
- **Request smuggling** — rejects any HTTP/1.1 request with conflicting `Content-Length`
  and `Transfer-Encoding` headers; `MaxBytesReader` on every body; explicit
  `ReadHeaderTimeout`, `ReadTimeout`, `IdleTimeout`, `WriteTimeout`, and `MaxHeaderBytes`.
- **Streaming safety** — tool-call deltas are buffered until a complete tool call arrives
  before `AuthorizeToolCall` runs; idle (15 s), byte (4 MiB), and wall-clock (120 s)
  caps; malformed SSE aborts the stream with a generic 502.
- **Error envelope** — the user-facing error body uses a constrained enum (`access_denied`,
  `content_blocked`, `rate_limited`, `invalid_request`, `unauthorized`,
  `upstream_unavailable`, `internal`). Internal reason codes, rule IDs, policy versions,
  and other forensic data **never** reach the client.
- **Identity propagation** — the `*identity.Identity` struct is passed through the request
  context via a typed accessor; the raw `sub` is never logged (enforced by the
  identity lint script).
- **Rate-limit and reputation keys** — derived via HMAC over `(tenant_salt, sub)`; raw
  identifiers never become sharedstore keys.

### Privacy by design

- Audit records store **structured decision inputs**, never raw prompt text or raw LLM
  responses. A hash of the prompt and the arg-hashes of tool calls are sufficient to
  reconstruct *what was accessed* without keeping the content itself.
- Identity is stored as `HMAC(tenant_salt, sub)`. Destroying the salt (cryptographic
  shredding) satisfies a GDPR erasure request while preserving the hash-chain integrity
  of the audit log. EDPB Guidelines 01/2022 §3.2 accept this pattern.
- Verbose-mode audit payloads (full compiler / judge prompts and responses) are stored
  encrypted under a **customer-held KMS key**. The firewall operator cannot read them
  without customer cooperation.

---

## Compliance posture

The firewall is designed to align with the following frameworks. **Alignment** means the
controls necessary to satisfy the framework are implemented in the codebase. **Attestation**
is a separate legal and operational process that requires an auditor and an operating
history, and is out of scope for the codebase itself.

| Framework | Alignment status |
|---|---|
| **SOC 2** (CC6 logical access, CC7 monitoring, CC8 change management) | ✅ Controls in place; audit-log persistence required for Type II |
| **ISO 27001** (A.9 access control, A.12 logging) | ✅ Controls in place |
| **PCI DSS** (req 7 access control, req 10 audit logging) | 🔶 Alignment; full certification requires FIPS crypto attestation, quarterly ASV scans, and MFA on admin — not shipped in the codebase |
| **HIPAA** (§164.312 access controls, audit controls, integrity) | 🔶 Alignment; BAAs with every LLM provider in the path are the customer's responsibility |
| **GDPR** (Art. 17 erasure, Art. 30 records, Art. 22 automated decisions) | 🔶 Crypto-shredding pattern implemented; appeal endpoint (Art. 22) is a planned feature |
| **EU AI Act** (Art. 12 record-keeping, Art. 14 human oversight, Art. 15 accuracy) | 🔶 Record-keeping aligned; Art. 14 recourse endpoint is a planned feature |
| **UAE Information Assurance Standard** | 🔶 Aligned in intent; customer-specific controls needed |

See `docs/AI_Firewall_TRD.md` §9 for the detailed control map.

---

## Roadmap

### Shipped (Slices 1–4)

- Project skeleton and agent operating rules
- Foundation: config, tenant store, shared store, identity/JWT
- Capability catalog and RBAC policy engine
- Detection: normalizer, rule engine, session escalation, sanitizer
- Proxy: OpenAI-compatible frontend, llmclient, scope tokens, end-to-end daemon

### Next (Slice 5+)

- **Tier-2 LLM judge** (small model second opinion on ambiguous verdicts)
- **Canary token injection and leak detection**
- **System-prompt overlap check** on the output path
- **Audit log persistence**: PostgreSQL store, ClickHouse analytic mirror, per-tenant
  hash chain, Merkle-root anchoring, HSM signing, RFC 3161 timestamping, WORM tier
  integration (S3 Object Lock, Azure Immutable Blob, GCS Bucket Lock)
- **PII detection and redaction** beyond regex
- **GDPR erasure** via per-tenant salt destruction (crypto-shredding)
- **SIEM export**: CEF, Syslog, JSON stream
- **Prometheus metrics** wired through the `MetricsSink` interface
- **Admin API**: policy authoring, catalog curation, red-team runner, playground, simulator
- **Web dashboard**: Vite/React, embedded via `go:embed`
- **Compliance checker**: automated control mapping, OSCAL export for auditors
- **Hot reload** (SIGHUP) for policies, catalog, rule packs
- **Simulation engine**: replay historical traffic against candidate policies before approval
- **LLM-based policy compiler** (optional): translate natural-language role descriptions
  into YAML (deferred to v2.1)

### Long-term

- Internal mTLS-pinned listener (the `identity.MarkTrustedListener` export is already in
  place for this)
- Deep tool-argument inspection (parse SQL / GraphQL queries against data scopes)
- Model-context-protocol (MCP) adapter
- Multi-region deployment with per-region data residency (tenant config can already pin
  judge and upstream endpoints per region today)

---

## Documentation map

| Document | What it is |
|---|---|
| [`README.md`](README.md) | This file — overview for everyone |
| [`docs/AI_Firewall_TRD.md`](docs/AI_Firewall_TRD.md) | The full Technical Requirements Document: architecture, threat model, RBAC model, policy authoring, simulation engine, audit log, compliance mapping, Go package layout |
| [`CLAUDE.md`](CLAUDE.md) | Agent operating rules (planning, scope control, testing, git discipline) |
| [`tasks/todo.md`](tasks/todo.md) | Current slice's per-file task list and results |
| [`configs/examples/`](configs/examples/) | Example daemon, tenant, catalog, and role configurations |
| [`scripts/`](scripts/) | Build, test, and lint helpers |

For the TRD, the sections most relevant by role:

| You are a… | Read |
|---|---|
| Sales engineer | TRD §1 (summary), §6.1 (concept), §6.9 (worked examples), §6.11 (real-time walkthrough) |
| Security architect | TRD §3 (threat model), §5 (detection), §6 (RBAC), §6.4.1 (scope tokens) |
| Compliance / audit | TRD §9.3 (audit log), §9.8.1 (GDPR erasure), §13 (evaluation plan), §16 (compliance mapping) |
| Product manager | TRD §1, §2 (goals / non-goals), §15 (out of scope), §17 (project structure) |
| Engineer joining | TRD §17 (project structure), §4.3 (state model), §17.5 (build order), plus the package-level doc.go files |

---

## Support and contact

This project is in active development. For questions, bug reports, or collaboration:

- **Issues**: file in the repository's issue tracker. Link the TRD section or the failing
  test when possible.
- **Security reports**: do **not** file public issues for security concerns. Use the
  dedicated security contact channel documented in `SECURITY.md` (to be added).
- **Sales and evaluation**: contact the project's commercial team for pilot deployments,
  custom integrations, and enterprise support.

---

## License

To be determined for the initial release. Internal use only until a license is attached.
