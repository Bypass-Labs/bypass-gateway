# Bypass Gateway — Technical Architecture

**Identity-aware, rule-based AI-security control plane for LLM traffic.**

This document explains how the product is built and how each client integrates:
the **gateway daemon**, the **desktop client** (Windows / macOS / Linux), the
**browser extension**, and the shared **enrollment / policy / telemetry** APIs.
It is written for engineers integrating a new client or operating the system.

The active canonical public hostname remains `gateway.webcook.app`. The future
`gateway.bypasslabs.ai` hostname requires DNS, TLS, and external sign-in activation
before changing canonical links or enrollment defaults, as described in the
[rebrand rollout](bypass-rebrand.md). Product naming does not rename persisted
client, trust, package, or repository identities.

---

## 1. System overview

There are **three ways AI traffic is brought under control**, all reporting to
one control plane and one admin dashboard:

```
                         ┌──────────────────────────── CONTROL PLANE ─────────────────────────────┐
                         │  aifw-demo (multi-tenant)  ·  Postgres  ·  admin dashboard  ·  onboarding │
                         │  /api/auth/*   /api/org/*   /api/client/*   /v1/sensor/*   /api/admin/*    │
                         └───────▲───────────────▲───────────────────▲────────────────────▲─────────┘
                                 │ enroll         │ enroll             │ enroll             │ query
                 telemetry+policy│                │telemetry+policy    │telemetry+bundle    │ (admin UI)
           ┌─────────────────────┴───┐   ┌────────┴──────────┐   ┌─────┴─────────────┐  ┌───┴─────────┐
           │  A. Gateway proxy       │   │ B. Desktop client │   │ C. Browser        │  │  Admin /    │
           │  (application-level,    │   │  (endpoint,       │   │    extension      │  │  Security   │
           │   inline, OpenAI-compat)│   │   inline MITM)    │   │  (endpoint,       │  │  team       │
           │                         │   │                   │   │   policy agent)   │  │             │
           │  app base_url ─► gateway│   │ OS proxy/PAC ─►    │   │ composer + fetch  │  └─────────────┘
           │  inspect+enforce+audit  │   │ localhost:8400 ─►  │   │ hook ─► enforce + │
           │  ─► upstream LLM        │   │ CA-MITM ─► inspect │   │ report             │
           └─────────────────────────┘   │ ─► upstream LLM   │   │ (ChatGPT, Claude, │
                                         └───────────────────┘   │  Gemini, …)       │
                                                                 └───────────────────┘
```

| Mode | Where it runs | How it sees traffic | Enforces inline? | Needs code change? |
|---|---|---|---|---|
| **A. Gateway proxy** | Server, in front of the LLM | App sets `base_url` to the gateway | **Yes** (blocks before upstream) | One line (`base_url`) |
| **B. Desktop client** | Employee laptop (service) | OS system proxy + PAC + own CA (MITM) | **Yes** (blocks at the endpoint) | No |
| **C. Browser extension** | Employee browser (MV3) | Composer interception, page `fetch` hook, and signed DNR application policy (no MITM) | **Yes, inside granted browser coverage** | No |

All three share the same **enrollment**, **policy/rule bundle**, **detection
engine**, and **telemetry schema**, so the admin dashboard sees a unified fleet.

---

## 2. The gateway daemon (`cmd/aifw`, `internal/*`)

An OpenAI-compatible reverse proxy. Every request walks a fixed pipeline before
it is allowed to reach the upstream model:

```
  client app ──HTTPS──►  ┌──────────────── internal/proxy ─────────────────┐  ──►  upstream LLM
  (base_url =            │  request-id · rate-limit · error envelope        │      (OpenAI / Anthropic
   the gateway)          │                                                  │       / self-hosted)
                         │  INPUT pipeline:                                  │
                         │   1. identity   (JWT/JWKS/jti · header · api-key) │
                         │   2. policy     (RBAC + OPA/Rego · deny-by-dflt)  │
                         │   3. tool filter (catalog-scoped)                 │
                         │   4. normalize  (6-step text normalizer)          │
                         │   5. detect     (49-rule engine + combos)         │
                         │   6. score      (severity → allow/block)          │
                         │   7. Tier-2 judge (optional small-model 2nd op)   │
                         │   8. budget / PII                                 │
                         │                                                  │
                         │  OUTPUT pipeline:                                 │
                         │   canary · sanitize tool results · authorize      │
                         │   tool calls · PII scan                           │
                         └───────────────────────┬──────────────────────────┘
                                                 ▼
                                   internal/audit  (hash-chained, per-tenant,
                                   Merkle-rooted, HMAC'd identities)
```

Key internal packages: `identity` (auth), `policy` (RBAC + `policy/opa` Rego),
`catalog` (closed vocabulary of tools/scopes/topics/models), `detection`
(normalizer + rules + scoring + judge + sanitizer), `llmclient` (SSRF-guarded
upstream), `audit` (tamper-evident log), `tenant` / `sharedstore` / `store`.

**Detection pipeline (shared by all clients — this is the core IP):**

```
  raw text
     │  internal/detection/normalizer  (6 steps)
     │   • strip invisible Unicode        • decode base64 / hex / URL / HTML-entity
     │   • fold homoglyphs (Cyrillic→Latin, fullwidth)   • collapse leet / dot-obfuscation
     │   • strip markup                   • lowercase
     ▼
  normalized text
     │  internal/detection/rules  (RE2-safe)
     │   • 42 regex rules across 8 categories: prompt-injection, extraction,
     │     role-play, obfuscation, refusal-manipulation, exfiltration, PII, jailbreak
     │   • 9 multi-signal COMBO rules (all members must appear)
     ▼
  matched_rules[]  ──►  scoring (severity compose)  ──►  verdict: allow | block
                                                          (+ optional Tier-2 LLM judge)
```

The **exact same rule pack** (`internal/detection/rules/builtin/starter.yaml`) is
compiled and shipped to the endpoint clients in the signed **sensor bundle** (§5),
so a browser or laptop makes the *same* decision the gateway would — offline.

---

## 3. The desktop client (`cmd/wcf-client`)

A single Go binary that runs in the signed-in user's session on Windows, macOS,
and Linux. The Windows installer launches it in the installing user's desktop
session; macOS uses a LaunchAgent and Linux uses a systemd user unit. Current
install paths deliberately do not create a machine service account. Unlike the
extension, it is an **inline MITM proxy**: it can *block*, and it covers browsers,
IDEs, CLI tools, and other applications selected by the signed routing posture.

### 3.1 How it intercepts traffic

```
  Any app on the laptop (browser, Cursor, curl, …)
        │  makes an HTTPS request to e.g. api.openai.com
        ▼
  ┌─────────────────── OS network stack ───────────────────┐
  │  System proxy / PAC set by the client:                 │
  │   • Windows: WinINET AutoConfigURL = http://localhost: │
  │              8401/proxy.pac  (ProxyEnable=0)            │
  │   • macOS:   networksetup -setautoproxyurl → /proxy.pac │
  │   • Linux: GNOME or KDE PAC settings plus the systemd   │
  │            user-manager proxy environment               │
  │   • ai_only routes the signed AI/application inventory; │
  │     all and application Allowlist/Monitor can widen it   │
  └───────────────────────────┬────────────────────────────┘
                              ▼  (only AI hosts)
  ┌──────────── cmd/wcf-client: local proxy (localhost:8400) ───────────┐
  │  proxy.go     — HTTP/HTTPS proxy; CONNECT tunnel for TLS            │
  │  tlsca.go     — generates a per-machine root CA, installed into the │
  │                 OS/browser trust stores (Windows/macOS/Linux), and │
  │                 mints per-host leaf certs on the fly → decrypts the  │
  │                 AI request  (MITM, scoped to AI hosts only)          │
  │  enforce.go   — runs the signed role policy + detection on the       │
  │                 decrypted prompt:  block | monitor | shadow          │
  │                 (model allowlists, PII block policy, role budgets,   │
  │                  managed/custom rules, application policy)           │
  │       ├─ allow   → re-encrypt, forward to the real upstream LLM      │
  │       └─ block   → return a policy error to the app (never reaches   │
  │                    the model)                                        │
  └───────────────────────────┬─────────────────────────────────────────┘
                              ▼
                     upstream LLM  +  telemetry to the gateway (§5)
```

### 3.2 Windows specifics
- Built `-H windowsgui` (windowless); a hidden message window catches
  logoff/shutdown so the proxy is always reverted (`hidewindow_windows.go`,
  `service_windows.go`).
- **Fail-safe cleanup**: `--clear-proxy` reverts WinINET; the MSI runs it on
  uninstall (impersonated custom action) so an uninstall/crash can never brick
  connectivity. Abnormal exits are covered by the PAC (dead proxy → DIRECT).
- The current MSI launches in the interactive user's session, and new
  LocalSystem service installation is explicitly refused. Legacy service-mode
  code remains for backward-compatible detection and removal; routing, CA
  identity, and cleanup must remain bound to the same user profile as WinINET
  and browsers.
- Distributed as a **code-signed** `.exe` + `.msi` (Azure Trusted Signing) — see
  `deployments/msi/` and the `build-windows` job in `.github/workflows/release.yml`.

### 3.3 macOS / Linux
- macOS: `networksetup` PAC (`proxyenv_darwin.go`), CA into login+System
  keychains (`truststore_darwin.go`), launchd service (`service_darwin.go`).
  Binary is a `lipo` universal (arm64+amd64).
- Linux: native `.deb`/`.rpm` packages install a CGO-free static binary and a
  systemd user unit. Transactional GNOME/KDE PAC routing, process proxy
  environment, Debian/RHEL system trust, and native or snap Chromium NSS trust
  must all verify before `enforcement_ready` becomes true. Exact ownership
  records prevent WCF from replacing or deleting foreign proxy/certificate
  state. See [Linux endpoint client](linux-client.md).

### 3.4 Local dashboard
`dashboard.go` serves a **loopback-only** (`127.0.0.1:8401`) web dashboard so the
employee can see their own captured AI traffic — this is the *conversation +
token + verdict* view that the web admin dashboard reaches parity with. Hardened
by `dashboard_security.go` (loopback bind, CSRF, nonce).

---

## 4. The browser extension (`extension/`, Chrome MV3)

A browser policy agent. It does not MITM TLS, but it is not passive: on covered
AI web applications it evaluates composer input before submission, blocks or
allows the user action, shows a reference-bearing policy overlay for blocks,
and captures allowed page API usage. Signed application policy also installs
atomic browser network controls for Allowlist, Denylist, dependency, and
monitor-only behavior. Coverage is limited to Chrome sites for which the user
has granted the extension host access.

```
  chatgpt.com page (main world)
     │  content_scripts: dist/content/bootstrap.js  (document_idle)
     │     └─ injects dist/content/fetch-hook.js into the PAGE's main world
     │        (via <script src=chrome.runtime.getURL(...)> + a per-load nonce)
     ▼
  fetch-hook.js  — wraps window.fetch; when the page calls an AI API path
     │   (/backend-api/conversation, /v1/chat/completions, …) it reads the
     │   request+response, extracts {model, prompt, response, tokens}, and
     │   window.postMessage(..., nonce) back to the content script
     ▼
  bootstrap.js  — verifies the nonce, forwards a REPORT_USAGE message
     │
  interceptor.ts — checks submit/click/Enter before replaying an allowed action
     │              or showing the policy block overlay
     ▼
  ┌──────────── dist/background/sw.js  (MV3 service worker) ─────────────┐
  │  auth.ts        — enroll (app_id → device token), refresh            │
  │  bundle-sync.ts — GET /v1/sensor/bundle  (signed rule policy)        │
  │  detector.ts    — loadRules(compiled_rules) → detect(text) LOCALLY   │
  │       ├─ CHECK_VERDICT: run the 42+9 rules on the input             │
  │       └─ verdict {action: allow|block, matched_rules[]}             │
  │  event-queue.ts — batch + POST /v1/sensor/events  (chrome.alarms;    │
  │                   survives SW restarts)                              │
  │  interceptor.ts / overlay.ts — enforce composer actions and show a   │
  │                   closed-shadow-DOM policy block overlay              │
  │  content-registration.ts — atomically install signed application      │
  │                   access/quarantine DNR + dynamic content controls     │
  └───────────────────────────┬─────────────────────────────────────────┘
                              ▼
        REPORT_USAGE ─► POST /api/client/usage   (rich per-conversation)
        detection    ─► POST /v1/sensor/events    (batched)
```

- **Detection is client-side**, using the verified signed bundle. Managed and
  custom matches share the gateway's priority order; Block wins only at equal
  priority. The extension reports ordered rule outcomes plus signed policy and
  application-policy evidence with device-authenticated telemetry.
- Manifest V3 ships with known AI-domain and loopback gateway access. Broad
  HTTP/HTTPS coverage is optional and activated only through Chrome's native
  host-permission consent flow when organization application policy needs it.
- Enrollment activates a quarantine-first transaction: a new identity cannot
  inherit the old organization's policy or silently run with partial required
  host coverage. Access tokens stay in session storage; the rotating refresh
  credential and verified last-known-good bundle survive a service-worker or
  browser restart.
- Distributed as `wcf-sensor-chrome.zip` (unpacked / sideload); IDs are
  per-install (see the CORS note in §5).

> **Known issue (fixed in v1.0.7):** the released v1.0.6 dist used an old rule
> loader (`parseRulesFromYAML`) that loaded only 1 rule; the current source uses
> `bundle.compiled_rules` and loads all 42+9. Always ship the current build.

---

## 5. Client integration — the shared contract

Any new client integrates by speaking these endpoints. Enrollment is gated by a
per-org **App ID secret** (issued at onboarding), not by origin.

### 5.1 Enrollment + token lifecycle

```
 client                                   gateway (aifw-demo)
   │  POST /api/client/enroll                        │
   │   {app_id, device_id,                          │
   │    device:{hostname,os,os_version,username}} ─►│  LookupByAppID(app_id)
   │                                                 │  RegisterDevice(...)  (fleet)
   │  ◄── {auth_token (ed25519 JWT, aud=aifw://<tenant>, role=device),
   │        refresh_token}                            │
   │                                                 │
   │  POST /api/client/refresh {refresh_token} ─────►│  rotate (replay-guarded)
   │  ◄── {auth_token, refresh_token}                │
```

- `device_id` is a stable client-generated ID (dedup). `auth_token` is a short
  (≈1 h) ed25519 JWT scoped to the tenant with role `device`.
- The **App ID** is a shared enrollment secret per org (rotate/replace with
  one-time grants for production — see presentation-readiness notes).

### 5.2 Policy / rule bundle sync

| Client | Endpoint | Interval | Payload |
|---|---|---|---|
| Desktop | `GET /api/client/policy-bundle?schema_version=2&capability=rule_priority_admin_v1` | ~15 s | **signed** assigned role, application policy, traffic posture, managed/custom lifecycle controls and priorities, policy/bundle versions, and device-bound evidence proof; the role-only `/api/client/policies` endpoint is a pre-v2 compatibility fallback only |
| Extension | `GET /v1/sensor/bundle?app_id=` | ~5 min | **signed** compiled detector, managed/custom lifecycle controls and priorities, assigned role, application policy, adapters, normalizer, policy/bundle versions, and evidence proof + ETag |

Both current bundle surfaces are **ed25519-signed** and content-versioned. A
policy change (role edit, enforcement mode, rule lifecycle, priority, or
application intent) changes the bundle identity, and clients re-sync on their
next poll. The extension uses conditional `If-None-Match`; the desktop also
persists an authenticated last-known-good v2 bundle for offline startup.

### 5.3 Telemetry

| Endpoint | From | Content |
|---|---|---|
| `POST /api/client/usage` | desktop + extension | one rich record per AI call: source/device, provider, model, host, path, tokens, verdict, ordered rule outcomes, signed policy identity, and non-allow application evidence; bounded prompt/response content, when supplied, is retained by default |
| `POST /v1/sensor/events` | extension | batched discovery/block/usage events |

Both feed the **fleet store** (dashboard Activity/Devices) and the **hash-chained
audit log**. Bounded prompt/response content is retained for the Activity
conversation view by default. Setting `AIFW_DEMO_CAPTURE_CONTENT=0` omits prompt,
response, and fallback body content from new usage records while retaining
permitted metadata. The extension includes extracted prompt/response content by
default; its explicit `capture_content=false` local setting omits that content
from usage payloads before transmission.

> **CORS:** endpoint clients live at `chrome-extension://…` (per-install IDs).
> `withCORS` allows any well-formed `chrome-extension://` origin to reach **only**
> `/api/client/*` and `/v1/sensor/*` (authenticated by the App-ID secret / device
> token — origin is not the auth boundary). Web/admin paths stay locked to
> same-origin + `AIFW_DEMO_CORS_ORIGINS`.

---

## 6. Identity & onboarding (native, non-Firebase — added v1.0.7)

Self-serve so any user can create an org without an external IdP:

```
  user                             aifw-demo
   │ POST /api/auth/register {email,password} ─►  bcrypt hash → demo.native_accounts
   │ ◄── {token (aud=aifw://_unassigned), needs_onboarding:true}
   │                                              (sentinel tenant is inert vs /api/admin/*)
   │ POST /api/org/provision {tenant_slug, admin_email} ─►  create org + App ID
   │ ◄── {app_id: wcf_…, tenant_id}
   │ (paste App ID into desktop client / extension → enroll → §5)
   │ later: POST /api/auth/login ─► resolves to the real tenant
```

- Also supported: Firebase/Google SSO, and a single built-in env admin.
- New users land on a reserved **`_unassigned`** tenant until they onboard —
  provably cannot reach any real org's admin API (`authenticateControlPlane`
  nulls roles for an unregistered tenant).

---

## 7. Observability (admin dashboard)

- **Fleet Activity** (`/api/admin/activity`) — per-event: user, device, provider,
  model, endpoint, verdict, tokens (in/out), **matched rule IDs**, and expandable
  prompt/response. Filters by provider/model/user/status/verdict.
- **Devices** (`/api/admin/devices`), **Fleet summary** (`/api/admin/fleet`).
- **Overview** (`/api/dashboard/stats`) — aggregate; **audit-backed** (gateway
  proxy decisions). *Known gap: this does not currently include endpoint client
  telemetry, so the Overview "Blocked" count can read 0 while Fleet Activity shows
  blocks — the two read from different stores (audit vs fleet).*
- **Audit chain** (`/api/dashboard/decisions`) — tamper-evident ledger; redacted
  by design (no raw prompts).

---

## 8. Build & release (`.github/workflows/release.yml`)

Tag `v*` → parallel jobs: `test` → `build-windows` (signed exe+MSI),
`build-macos` (universal), `build-linux` (amd64/arm64), `build-extension`
(`wcf-sensor-chrome.zip`) → `release` publishes to **GitHub Releases** +
**Cloudflare R2** (`/downloads/*` on the gateway redirect to R2). Gated by
`RELEASE_PUBLISH_ENABLED` + `AZURE_SIGNING_ENABLED`.

---

## Appendix — component / port map

| Component | Binary / dir | Listens | Role |
|---|---|---|---|
| Gateway daemon | `cmd/aifw` | :8080 (configurable) | inline OpenAI-compatible proxy |
| Control plane + demo | `cmd/aifw-demo` | :8081 | multi-tenant API, admin dashboard, onboarding, enrollment |
| Desktop client proxy | `cmd/wcf-client` | 127.0.0.1:**8400** | local MITM proxy (AI hosts only) |
| Desktop client dashboard | `cmd/wcf-client` | 127.0.0.1:**8401** | loopback employee dashboard + `/proxy.pac` |
| Browser extension | `extension/` | — (MV3 SW) | browser-scoped policy enforcement and telemetry |
