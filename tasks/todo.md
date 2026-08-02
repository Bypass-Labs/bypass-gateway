# Handoff — demo policy data migrated to the 11 group-scoped firewall policies

## What changed (this branch, PR #20 → main)
The demo's policy data was migrated from the 46 fine-grained banking roles to the **11
group-scoped firewall policies** from `ai_policies_sample.yaml` (Default-Model-Tier,
Frontier-Model-Access, PII-Redaction-Enforced, …). Groups come from `ad_groups_sample.yaml`.

- `configs/demo/roles.yaml` — the 11 policies. Each is scoped to its AD group(s) via
  `when: identity.attributes.group == "SG-..."` (OR for multi-group). Baseline
  `default_model_tier` runs in block mode and denies `loan.review/loan.approve/wire.process/
  sar.file` + the `compensation/mnpi` topics (baseline guardrail).
- `configs/demo/catalog.yaml` — added the `group` identity attribute (13 AD sAMAccountNames)
  so the `when` scopes compile; added `claude-fable-5` (frontier policies).
- `configs/demo/tenant.yaml` + `employees.yaml` — `role_allowlist` and all 100 employees
  remapped to the 11 policies (by department → policy).
- `cmd/aifw-demo/server.go` — `demoRoleGroup` map + the employee identity now carries its
  `group` attribute so the group-scoped policies actually MATCH at evaluation time. Without
  this, every request blocked with `role_no_active`.
- Policies screen shows the 11 policies with "Applies to AI — <Group>"; enforcement verified
  live (data.query → allow, loan.review → block/tool_denied_explicit, compensation topic →
  block/topic_denied).

## Tests
- `go test ./...` — all 31 packages green. Fixtures in `policy_runtime_test.go`,
  `run_policy_test.go`, and `internal/policy/opa_test.go` were remapped from the banking
  roles (teller/ceo/…) to the 11 policies + the tools/models/topics/scopes they grant.

## Completed — Live Demo scenario migration
- All 90 scripted Live Demo scenarios in `cmd/aifw-demo/scenarios.go` now
  exercise the 11 group-scoped firewall policies rather than the retired
  banking-role model. Their expected verdicts and reason codes cover approved,
  monitor, deny, attack, derived-deny, compliance, and cross-department paths.
- `TestDemo_RunScenario_*`,
  `TestDemo_AllCatalogScenariosMatchTheirPresentationContract`, and
  `TestLocalizedScenariosMatchTheirFirewallPresentationContract` are active
  again. English and Russian scenarios share the same firewall contracts, and
  the route-contract test verifies every scenario against the catalog.

## Running the demo with the DB (needed for Compliance / Overview / real People tab)
```
AIFW_DEMO_DATABASE_URL='postgres://stepan@127.0.0.1:5432/aifw_demo?sslmode=disable' \
AIFW_DEMO_AUDIT_HMAC_KEY=$(openssl rand -hex 32) \
AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP=1 AIFW_DEMO_CAPTURE_CONTENT=1 \
/tmp/aifw-demo-reskin2
```
Without a DB, Compliance 404s by design (routes only register with the durable audit store),
and browser sensor event uploads return `503 audit persistence unavailable` rather than
accepting evidence that cannot be durably recorded.

## Lead developer stabilization pass — 2026-07-18

Files: `cmd/aifw-demo/webdemo/test/*.spec.ts`, `cmd/aifw-demo/webdemo/test/*.spec.js`,
`README.md`, `docs/AI_Gateway_TRD.md`, `docs/policy-lifecycle-and-onboarding.md`,
`docs/release-notes-2026-07-13-policy-lifecycle.md`,
`deployments/compose/standalone/config/README.md`,
`deployments/compose/standalone/docker-compose.yaml`, `deployments/compose/standalone/.env.example`,
`deployments/compose/with-nginx/docker-compose.yaml`, `deployments/compose/with-nginx/.env.example`,
`deployments/nginx/aifw.conf`,
`.gitleaks.toml`, `scripts/lint-detection.sh`, `scripts/scan-release-secrets.sh`,
`configs/demo/employees.yaml`, `configs/demo/staging/hr.yaml`, `configs/demo/tenant.yaml`, `cmd/aifw-demo/server.go`,
`cmd/aifw-demo/wiring.go`, `cmd/aifw-demo/routes_test.go`, `cmd/aifw-demo/scenarios.go`, `cmd/aifw-demo/webdemo/api.js`, `cmd/aifw-demo/webdemo/console.js`, `cmd/aifw-demo/webdemo/rail.js`,
`cmd/aifw-demo/webdemo/scene-loop.js`, `cmd/aifw-demo/webdemo/workspace-bootstrap.js`, `cmd/aifw-demo/main_test.go`,
`cmd/aifw-demo/scenario_contract_test.go`, `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/docs.html`, `cmd/aifw-demo/webdemo/security.html`, `cmd/aifw-demo/webdemo/ru/security.html`,
`internal/tenant/dirloader.go`, `internal/tenant/dirloader_test.go`,
`internal/policy/loader.go`, `internal/policy/load_test.go`, `extension/src/background/browser-regex.ts`,
`extension/src/content/bootstrap.ts`, `extension/src/content/interceptor.ts`, `extension/src/content/uuid.ts`,
`extension/test/content-uuid.test.mjs`, `extension/test/interceptor.test.mjs`,
`extension/test/policy-enforcement.test.mjs`,
`internal/detection/rules/builtin/starter.yaml`,
`tasks/todo.md`, and directly affected fixture tests
(adjust this list before any additional file change).

- [v] Reconcile the reskinned dashboard with its browser contracts and restore the intended Playwright coverage.
- [v] Correct verified operator/developer documentation and the Compose nginx upstream mismatch; distinguish shipped behavior from planned work.
- [v] Rework the 90 demo scenarios for the 11 group-scoped policies, remove the migration skips, and restore scenario-contract coverage.
- [v] Make the verified local CI helper failures portable across supported macOS/Linux developer environments — BSD tar secret scan and Bash 3.2 fixture lint now pass.
- [v] Run focused tests after each phase, then the full applicable Go, web, lint, and browser checks; record any environment-only limits.
- [v] Repair and prove the browser-compatible compilation of the signed managed rule pack after real downloaded-extension enrollment rejected `R-EN-PII-003`.

## Stabilization results — 2026-07-18

- `make all` passed (vet, complete Go test suite, and production builds).
- `npm run test:unit` passed: 14 files / 145 tests. The focused reskin contracts passed: 98 Playwright and 60 static assertions. The presentation suite passed: 8 tests.
- A CI-contract functional browser run passed: 164/164 Playwright tests, including real policy preview/publish/rule/override/audit-rollback cleanup, presentation, mobile, and workspace flows. It used the test-only admin credentials from the CI configuration and a fresh scripted server.
- All six repository lint scripts, `git diff --check`, `gofmt -d`, and `scripts/scan-release-secrets.sh` passed. The secret allowlist is restricted to documented local placeholder headers and synthetic fixtures.
- The no-DB scripted demo now receives a server-emitted dashboard capability flag, so it renders explicit unavailable state without making dashboard requests to absent routes. DB-backed dashboard behavior remains enabled when the durable handler is wired.

### Extension user-journey qualification — 2026-07-18

- The downloaded published `v1.0.14` Chrome package was checksum-verified and loaded in isolated Chromium profiles. It exposed a real release defect: the signed policy rejected `R-EN-PII-003` because its scoped RE2 `(?i:...)` syntax is not valid JavaScript regex syntax.
- The managed rule now uses the browser-compatible leading `(?i)` form, with a regression test that loads the canonical built-in rule pack and exercises assignment plus provider-key matches. The production normalizer and browser detector both lowercase input, so this aligns their effective case-insensitive behavior.
- On HTTP user-granted applications Chromium omits `crypto.randomUUID`. Content-script nonces now fall back to `crypto.getRandomValues`, including the blocked-send reporting path; unit coverage proves the fallback produces a v4 UUID.
- A freshly built and release-layout-packaged candidate was installed in two clean Chromium profiles. Fresh native-signup admin/member accounts provisioned and joined one organization; both extensions enrolled with distinct device IDs, activated the signed policy, allowed harmless input, blocked prompt injection, and captured two local synthetic `/v1/chat/completions` responses into the admin fleet with the expected `4` input and `3` output tokens each.
- The in-page blocked submission produced a verified `R-EN-PI-001` decision, overlay reference ID, and queued signed policy-event evidence. In the intentionally no-DB scripted demo, `/v1/sensor/events` then returned its covered fail-closed `503 audit persistence unavailable`; the extension retained and retried the event. A DB-backed runtime is required to prove durable server-side receipt of that policy-event stream.
- A second two-profile run used a newly packaged current-source candidate (`99229d9095fd406b762b7bce55d3b7580fd8372ee2cf2d71abde1163fd83fd84`) and an isolated temporary PostgreSQL database. The same full journey passed, including two recorded usage events, zero simulated sends for the in-page blocked prompt, durable admin Activity receipt, and one matching `R-EN-PI-001` record in the hash-chained audit store.
- Chrome's broad HTTP/HTTPS host permission is a native user-consent dialog that automated Chromium does not approve. The normal package's request path was exercised; the two-profile post-consent policy/capture run used a disposable manifest copy with only that already-requested permission made static. No production artifact or user browser profile was modified.
- `make all` passed with normal loopback networking after the sandbox-only listener restriction was removed; extension tests, typecheck, build, and focused rule-pack tests passed.

### Held for reviewed baseline refresh

Five `workspace.spec.ts` screenshot checks are intentionally not treated as green in this macOS run. The tracked Linux images depict retired pre-migration scenario/DB content; generated Darwin candidates depicted the current no-DB scripted content and were inspected then removed rather than adopted. They need reviewed, deterministic Linux and Darwin rebaselines from the same fixture before adoption. Functional browser coverage remains green without those five pixel baselines.

### Environment and product-scope limits

- Docker/Compose runtime and `nginx -t` were not executable in this environment. Compose YAML and nginx/source contracts were checked statically.
- Docker/Compose is unavailable locally, but a disposable local PostgreSQL database successfully exercised the DB-backed browser policy-event and audit-persistence path.
- The current reskin deliberately does not reintroduce full Activity CSV export or existing-application metadata edit/remove/history workflows. These remain product follow-ups, not completed features.

## Linux desktop client parity — 2026-07-19 (in progress)

Files: `cmd/wcf-client/proxyenv_other.go`, `cmd/wcf-client/proxyenv_linux.go`,
`cmd/wcf-client/proxyenv_linux_test.go`, `cmd/wcf-client/routing_error_supported.go`,
`cmd/wcf-client/truststore_other.go`, `cmd/wcf-client/truststore_identity_managed.go`,
`cmd/wcf-client/truststore_linux.go`, `cmd/wcf-client/truststore_linux_test.go`,
`cmd/wcf-client/truststore_linux_nss.go`, `cmd/wcf-client/truststore_linux_nss_test.go`,
`cmd/wcf-client/ca_trust_helper_linux.go`, `cmd/wcf-client/ca_trust_helper_linux_other.go`,
`cmd/wcf-client/main.go`,
`cmd/wcf-client/service_linux.go`, `cmd/wcf-client/service_linux_test.go`,
`cmd/wcf-client/enforcer_lifecycle_test.go`,
`cmd/wcf-client/dashboard.go`, `cmd/wcf-client/dashboard.html`,
`cmd/wcf-client/dashboard_routing_transaction_test.go`,
`cmd/wcf-client/native_ui_accessibility_test.go`,
`cmd/wcf-client/update.go`, `cmd/wcf-client/update_test.go`,
`cmd/wcf-client/policy_bundle.go`, `cmd/wcf-client/policy_bundle_test.go`,
`cmd/wcf-client/policy_cache_test.go`, `cmd/wcf-client/proxy.go`,
`cmd/wcf-client/request_log_ordering_test.go`,
`cmd/enrollment-smoke-gateway/main.go`, `cmd/enrollment-smoke-gateway/main_test.go`,
`deployments/linux/**`, `scripts/install.sh`, `scripts/qa/linux-client-smoke.sh`,
`scripts/qa/linux-client-traffic.py`, `scripts/qa/linux-fake-ai-upstream.py`,
`Makefile`, `.github/workflows/release.yml`, `.github/workflows/ci.yml`,
`cmd/aifw-demo/download_metadata.go`, `cmd/aifw-demo/download_metadata_test.go`,
`cmd/aifw-demo/server.go`, `cmd/aifw-demo/webdemo/get-started.html`,
`cmd/aifw-demo/webdemo/onboarding.html`, `cmd/aifw-demo/webdemo/app.html`,
`cmd/aifw-demo/webdemo/test/download-onboarding.spec.ts`,
`cmd/aifw-demo/client_policy_bundle.go`,
`cmd/aifw-demo/client_policy_bundle_exclusion_test.go`,
`cmd/aifw-demo/client_policy_bundle_test.go`, `cmd/aifw-demo/sensor.go`,
`cmd/aifw-demo/sensor_test.go`, `cmd/aifw-demo/client_usage_auth_test.go`,
`cmd/aifw-demo/policy_management_api.go`,
`cmd/aifw-demo/policy_management_api_test.go`, `cmd/aifw-demo/run_policy.go`,
`cmd/aifw-demo/run_policy_test.go`, `cmd/aifw-demo/fleet.go`,
`cmd/aifw-demo/fleet_test.go`,
`cmd/aifw-demo/admin.go`, `cmd/aifw-demo/admin_managed_rules_test.go`,
`cmd/aifw-demo/webdemo/test/presentation-controls.spec.ts`,
`internal/policy/role.go`,
`docs/desktop-enforcement-runtime.md`, `docs/linux-client.md`,
`docs/policy-lifecycle-and-onboarding.md`, and `tasks/todo.md`
(adjust this list before any additional file change).

- [ ] Implement owned Linux desktop PAC and process routing with transactional rollback, inspection, and foreign-configuration refusal.
- [ ] Implement exact system CA trust install, verification, rotation, and removal for Debian- and RHEL-family trust stores through a bounded privileged helper.
- [ ] Harden and test the systemd user service; add installable Linux packages and immutable update/download paths.
- [ ] Run Linux-native unit/integration tests plus amd64/arm64 build and package checks.
- [ ] Exercise enrollment, signed policy, HTTPS allow/monitor/block, all managed/custom rule classes, Activity evidence, restart/offline cache, and cleanup as an installed Linux user.

## Rule-engine parity qualification — 2026-07-19 (completed)

Files: `extension/src/background/detector.ts`, `extension/src/background/runtime-policy.ts`,
`extension/src/background/bundle-policy.ts`, `extension/src/background/sw.ts`,
`extension/src/shared/types.ts`, `extension/test/policy-enforcement.test.mjs`,
`extension/test/runtime-policy.test.mjs`, `extension/test/policy-fixture.mjs`,
`cmd/aifw-demo/policy_management_api.go`,
`cmd/aifw-demo/client_policy_bundle.go`, `cmd/aifw-demo/sensor.go`,
`cmd/aifw-demo/policy_management_api_test.go`, `cmd/aifw-demo/client_policy_bundle_test.go`,
`cmd/aifw-demo/policy_lifecycle_integration_test.go`,
`internal/store/migrate/sql/0037_policy_rule_bulk_publish_action.sql`,
`internal/store/migrate/versionpin.go`, `internal/store/migrate/versionpin_test.go`,
`internal/detection/normalizer/decode.go`, `internal/detection/normalizer/normalizer_test.go`,
`internal/detection/detector_test.go`, `internal/detection/rules/builtin/testdata/managed-rule-corpus.json`,
`README.md`, `docs/policy-lifecycle-and-onboarding.md`,
`docs/release-notes-2026-07-13-policy-lifecycle.md`, `docs/AI_Gateway_TRD.md`,
and `tasks/todo.md` (adjust this list before any additional file change).

- [v] Align browser and gateway normalisation, rule matching, signed-bundle controls, and priority resolution.
- [v] Add complete managed-pack, combo tester, and custom-rule parity regression coverage.
- [v] Prove the repaired behavior in a fresh DB-backed dashboard + packaged-extension user journey: two accounts joined one organization, 51 managed probes passed in each installed profile, 9 combo partial negatives passed, custom lifecycle and priority behavior synced, and real simulated AI Monitor/Block traffic appeared in Activity with policy-verified evidence.
