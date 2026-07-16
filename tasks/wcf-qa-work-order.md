# WCF 1.0.13 QA — Work Order (root-cause + fix spec, no code changed)

Date: 2026-07-16. Client source: `cmd/wcf-client/`. Gateway: `cmd/aifw-demo/`.
Prepared before touching code, per request. Each item: verdict, root cause (file:line +
regression commit), fix spec, test/verification, where-testable, risk.

## Verdict summary

| # | ID | Sev | Verdict | Owner | Testable here? |
|---|----|-----|---------|-------|----------------|
| 1 | WCF-PROXY-TLS-TRUST-REGRESSION | CRITICAL | **Real bug** (regression `c26567b`) | client | logic only; real trust = VM |
| 2 | WCF-PROXY-NOT-ROUTED-REGRESSION | HIGH | **Real bug** (regression `ce11045`) | client | wiring only; real routing = VM |
| 3 | WCF-ENFORCE-NORMALIZE-BLOCKS-CLAUDE | HIGH | **Real bug** (64 KiB + fail-open) | client + shared | **yes (unit)** |
| 4 | WCF-POLICY-BUNDLE-STRICT-DECODE | HIGH | **Real bug** (durable) | client | **yes (unit)** |
| 5 | WCF-STATUS-API-403 | HIGH | **NOT a bug** (CSRF, working as intended) | — | n/a |
| 6 | Gateway usage "provider required" 400 | LOW | Gateway nit (message clarity) | gateway | yes |

Net: **4 real client bugs, 1 gateway nit, 1 non-bug.** #5 and the earlier usage-400 were QA
methodology errors (non-browser/curl callers, and a message the client never emits).

---

## #1 — WCF-PROXY-TLS-TRUST-REGRESSION (CRITICAL, real)

**Symptom:** proxy leaves signed by disk CA `E8B9AE83…`; Windows Root still trusts old CA
`2676DD6D…` (same subject, different key) → schannel `0x80096004`.

**Root cause:** `installCATrust` (`truststore_windows.go:33`) keys CA supersede/eviction on the
profile-local file `ca-trust-identity.json` (`:58`). When that file is missing but the HKLM
ownership record + `LocalMachine\Root` still hold the OLD fingerprint, the ownership gate
(`truststore_windows.go:112-118`) sees `!containsCAIdentity(record, newIdentity)` and returns
`caTrustCleanupRequiredCode` — it **neither installs the new CA nor evicts the old**. Silent
rotation (both `wfca.crt`/`wfca.key` missing → fresh `generate()` with the same fixed subject,
`tlsca.go:279`) takes `initializeTLSCA`'s success path (`tlsca.go:69-72`) which skips
`removeTrust` entirely. Regression commit **`c26567b`** ("make Windows routing and trust
transactional", Jul 14) moved install from inline CurrentUser+fingerprint-keyed self-healing to
machine-scoped, HKLM-record-gated, and changed the mismatch response from "evict + install" to
"return cleanup-required" — while wiring the eviction trigger only to the profile file. The
pre-refactor code (`c26567b~1`) even comments that this exact deadlock "would leave the old root
trusted indefinitely."

**Fix spec:**
1. Drive eviction off the **HKLM ownership record** (authoritative), not just `ca-trust-identity.json`:
   in `installCATrust`, before the `:112` gate, if `machineRecordExists && !containsCAIdentity(record, identity)`,
   treat every recorded identity as superseded → remove via the existing helper
   (`windowsCATrustActionRemovePersisted` / `deleteCAIdentityFromMachineRoot`) instead of returning cleanup-required.
2. Reinstall the new CA in the same operation (extend `windowsCATrustActionInstall` in
   `ca_trust_helper_windows.go:114` to delete superseded machine certs before `installCAIdentityInMachineRoot`).
3. Silent-rotation startup cleanup: in `initializeTLSCA` (`tlsca.go:69-72`), even on load-success,
   compare loaded CA fingerprint vs the record; if different, evict the recorded identity before routing re-enable.
4. Belt-and-suspenders: sweep any `LocalMachine\Root` cert with the WCF subject but a different fingerprint on install.

**Test/verify:** unit-test the fingerprint-vs-record reconcile logic (GOOS=windows build).
Real Root-store behavior + UAC helper must be verified on the VM.
**Risk:** touches elevated CA install — high blast radius; needs careful VM validation (don't brick trust).

---

## #2 — WCF-PROXY-NOT-ROUTED-REGRESSION (HIGH, real)

**Symptom:** after `-enroll-only`, no system proxy / `NODE_EXTRA_CA_CERTS` / PAC — nothing routes.

**Root cause:** `-enroll-only` (`main.go:412-421`) runs `enrollClientOnce` (writes creds + `cfg.Save()`)
then `return`s — it never starts the dashboard/proxy. `setSystemProxy` (`proxyenv_windows.go:32`) has
**exactly one caller**: the dashboard consent button `POST /api/proxy-env` (`dashboard.go:840→891→1013`,
UI `dashboard.html:1504`, behind a `window.confirm`). Regression commit **`ce11045`** ("harden
presentation auth and enforcement", Jul 13) **deleted the startup auto-apply block** (added in
`7226c27`); after it, `setSystemProxy` has zero callers in `main.go`. So even a normal interactive
run doesn't route without a manual click — and `-enroll-only` never had it. (`InstallService` is
refused on Windows — `service_windows.go:130` — so there's no background service expected to apply routing.)

**Fix spec (MVP = option 2):**
- Restore a **guarded** startup auto-apply for interactive enrolled org clients: after proxy+dashboard
  start and CA trust verified (~`main.go:559`), if `cfg.IsOrg() && cfg.Enrolled() && systemProxySupported()`
  and the foreign-proxy ownership preflight passes, call `setSystemProxy(...)` and log `auto_proxy_enabled`.
  This restores `7226c27` while keeping `ce11045`'s safety guards (now inside `setSystemProxy`, `proxyenv_windows.go:69-109`).
- Optional (silent/managed): a `-apply-routing` flag on `-enroll-only` that runs the same guarded routine
  (headless: env-var layer `HTTPS_PROXY`+`NODE_EXTRA_CA_CERTS` routes CLI/Node; PAC needs the resident dashboard).

**Test/verify:** unit-test the guard predicate; real routing on the VM.
**Risk:** mutates the user's system networking — must keep the foreign-ownership/consent safety from `ce11045`.

---

## #3 — WCF-ENFORCE-NORMALIZE-BLOCKS-CLAUDE (HIGH, real)

**Symptom:** Claude Code → 403 `content_rule_block "Request content could not be normalized…"`;
small test POSTs pass. acme is fail-open yet the request hard-denies.

**Root cause:** `normalizer.go:10` `MaxInputBytes = 64 KiB`; `:26` returns `ErrInputTooLarge` above that.
Claude Code bodies (file contents, long context) exceed 64 KiB → `Normalize` errors → the client's
`evaluateManagedRules` (`policy_bundle.go:481`) returns `Blocked:true, Mode:"block"` **unconditionally**.
Two defects: (a) a body too large to inspect **hard-denies instead of honoring fail-open**; (b) the
client bundle struct (`policy_bundle.go:58`) has **no `FailOpen` field**, so it can't honor the posture
even if it wanted to.

**Fix spec:**
1. On `ErrInputTooLarge`, inspect the **first 64 KiB** (truncate + normalize) rather than erroring —
   preserves detection on the head of large requests.
2. On any residual normalize error, **honor fail-open**: fail-open ⇒ observe/allow (report, don't block);
   fail-closed ⇒ block. Requires (3).
3. Add `FailOpen *bool json:"fail_open"` to `clientPolicyBundleV2` (absent ⇒ true, matching the gateway's
   omit-when-default contract shipped in `d7addc9`). Ties to #4.

**Test/verify:** unit tests — (>64 KiB body, fail-open) ⇒ not blocked; (>64 KiB, fail-closed) ⇒ blocked;
truncated-prefix still matches a rule in the head. **Fully testable here.**
**Risk:** security-relevant (weakens block-on-uninspectable) — must be strictly gated on fail-open posture.

---

## #4 — WCF-POLICY-BUNDLE-STRICT-DECODE (HIGH, real; the durable root of the saga)

**Symptom:** any unknown field in the gateway bundle fail-closes the whole proxy (503). Serial:
`display_name` → gateway stripped → `fail_open` → gateway gated. That was all workaround; this is the fix.

**Root cause:** `enforce.go:195` `decodeClientPolicyBundle` → `decodeStrictPolicyJSON` (`DisallowUnknownFields`)
→ `enforce.go:197` `recordSyncFailure("decode policy bundle: …")` → proxy fail-closes. The client bundle
struct also lacks new gateway fields.

**Fix spec:**
1. Use a **lenient** decoder (no `DisallowUnknownFields`) for the **gateway policy bundle** —
   `decodeClientPolicyBundle` and the on-disk cache decode (`policy_cache.go:309`). **Keep strict** decode on
   local trust/state files (`ca_trust_*`, `uninstall_state`, `upgrade_state`, `quota`, `truststore_identity`) —
   those are our own formats and should stay strict.
2. Add the currently-unknown gateway fields to the struct where the client should act on them (`FailOpen`, #3).

**Test/verify:** unit test — a bundle JSON with an unknown field decodes cleanly and enforcement loads.
**Fully testable here.** This is the durable forward-compat fix; the gateway-side field-stripping becomes belt-and-suspenders.
**Risk:** low (leniency on inbound gateway data; known fields still validated).

---

## #5 — WCF-STATUS-API-403 (HIGH claimed) — **NOT A BUG**

`/api/status|requests|stats/*` are the **client-local dashboard** routes (`dashboard.go:166-174`), not the
gateway. They intentionally have **no auth/enrollment gate**; the threat model is a malicious same-browser
page hitting localhost, so they're guarded by loopback bind + cross-origin + **CSRF double-submit**
(`dashboard_security.go:74-114`): a caller needs both the `wcf_csrf` cookie and `X-WCF-CSRF` header. The
browser UI's `fetch` wrapper supplies both (`dashboard.html:499-514`) → no 403. QA hit 403 by calling with
curl/Postman (no CSRF). Git shows the CSRF path never regressed. **No fix required.**

Optional clarity tweak (not a defect): make the CSRF-failure branch return a distinct body
(`{"error":"missing X-WCF-CSRF token"}`) so a missing-CSRF 403 isn't mistaken for auth denial. A correct
non-browser caller: GET `/api/health` with a cookie jar to receive `Set-Cookie: wcf_csrf=…`, then echo it as
`X-WCF-CSRF` on each `/api/*` call.

---

## #6 — Gateway usage "provider required" 400 (LOW, gateway nit)

`fleet.go:1075` bundles the empty-`provider` check into the length check → non-AI/browser usage reports 400
with the misleading `"usage field too long"`. Behavior is correct (the AI-usage endpoint declines non-AI
traffic), but the message misleads (it sent QA down the usage-400 path). **Fix:** split the empty-provider
check into its own `400 {"error":"provider is required"}`. Fold into the **next** gateway redeploy (not now —
a restart mints a new app_id and breaks the live enrolled device).

---

## Execution order & constraints

1. **#4 then #3** — Go logic, fully unit-testable here, and they're the two that actually bit us
   (forward-compat decode + fail-open). No gateway restart needed → live device stays valid.
2. **#1 then #2** — CRITICAL/HIGH Windows regressions with clear git evidence and fix specs. Implement +
   `GOOS=windows` build + unit-test the logic; **verify on the VM** with a new client build.
3. **#6** — fold the clearer message into the next natural gateway redeploy.
4. **#5** — no code needed; optionally the CSRF-message clarity tweak.

Standing constraints: **do not restart the gateway** (keeps the QA device's 15 events live); client fixes
ship as a **new client build to the VM** for real verification (#1/#2 can only be proven there).
