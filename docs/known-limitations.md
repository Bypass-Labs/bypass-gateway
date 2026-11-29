# Coverage, known limitations, and unresolved verification

Reviewed on 2026-11-15 against source `9dca39f` and desktop release `v1.0.273`.
This is the current behavior/acceptance boundary. A historical issue label or a
design document is not proof of either a current regression or its resolution.

## Gateway daemon

| Area | Current limitation |
| --- | --- |
| Inference API | `cmd/aifw` implements authenticated `POST /v1/chat/completions`; not Responses, Embeddings, legacy Completions, or a generic pass-through API |
| Streaming | SSE framing is available, but output is quarantined until upstream EOF and output checks finish; no token-by-token realtime forwarding |
| Upstreams | The daemon expects the supported chat protocol. A provider brand/domain or a desktop parser does not establish daemon API compatibility; no generic Anthropic Messages translation is promised |
| Runtime state | Rate limits, replay state, session escalation, scope-token state, and daemon role budgets are process-local and reset on restart; PostgreSQL does not change this wiring |
| Multiple replicas | No consistent shared enforcement guarantee for those counters across daemon replicas |
| Policy reload | Daemon catalog/role YAML loads at startup; no general SIGHUP hot reload. Control-plane signed-bundle publication is a separate path |
| Header identity | Resolver code exists, but the daemon has no mTLS-pinned trusted listener for it; do not trust client-supplied identity headers |
| Scope tokens | Tokens are minted/staged internally and withheld from public responses; complete delivery to external tool backends is not shipped |
| Configuration | Strict YAML, no generic environment interpolation; `state_dir` is accepted but not used to persist daemon state |
| Detection | Pattern/rule and optional model-based detection can have false positives and false negatives. Supported redaction covers secret formats, payment cards, and SSNs; it is not comprehensive PII/DLP |
| Proposed controls | System-prompt canary/overlap defenses, external audit anchoring/HSM/WORM storage, general SIEM export, and full operational metrics are not implied by the requirements document |

## Endpoints and platforms

| Component | Available / exercised | Unsupported or not established |
| --- | --- | --- |
| Windows | x64 EXE/MSI, interactive installation owner, current release QA | LocalSystem/service-account installation, sharing one enrollment across users, installation/removal by a different user. WCG-WIN-001 remains explicitly excluded |
| Linux desktop | DEB/RPM amd64/arm64; GNOME-family and KDE routing contracts | XFCE automatic routing/trust; universal distro/browser/architecture qualification. v1.0.223 native reference-lane evidence does not qualify every newer package |
| Linux process mode | `start --headless --foreground` plus `run --` for a configured child | Whole-machine routing; apps that ignore proxy/trust settings |
| macOS | Universal package; v1.0.273 native alpha install, routing, restart, reinstall, browser fixture, watchdog, and uninstall/cleanup checks on a dedicated signed-in host account | Developer ID/notarization, full OS/CPU/account matrix, production enrollment, Safari, and prior-release upgrade acceptance are not established by the alpha run |
| Chromium extension | MV3 sideloaded ZIP, granted-host application controls, supported request/response parsers | Firefox/Safari packages, other processes, ungranted host permissions, or every proprietary website transport |

Desktop coverage depends on actual routing, the signed policy, CA trust where
needed, and application behavior. A PAC-aware browser may be covered while an
application using its own network stack is not. Certificate pinning, unsupported
protocols, and a privileged local user can defeat or prevent that coverage.
The browser sensor and desktop proxy are complementary, not interchangeable.

The [provider qualification matrix](provider-capture-qualification.md) separates
public-protocol coverage, website fixtures, and pending proprietary transports.
Past live tests do not guarantee continued compatibility after a provider changes
its website. The application catalog is a policy inventory, not a capture promise.

## Privacy and evidence

The proxy audit metadata path and the fleet Activity content path differ:

- Gateway audit records use pseudonymous identity fields and tamper-evident
  chaining. This does not make every application database field anonymous.
- The combined control plane enables Activity conversation-content capture by
  default. Set `AIFW_DEMO_CAPTURE_CONTENT=0` to disable its retention of incoming
  prompt/response content. That does not delete existing stored content or stop
  endpoint-local inspection/capture; plan retention and deletion separately.
- Local completed-request history retains bounded metadata, not durable full
  conversations. Raw content can exist in memory and in other configured paths.
- HMAC salt destruction does not prove deletion of all identifiable data,
  backups, exports, or captured conversations. No blanket GDPR-erasure or
  regulatory-compliance guarantee is made.
- No general customer-held-KMS encryption of all debug prompts/responses is
  implemented. Do not assume that claim from older planning material.
- Endpoint-reported decisions are device-authenticated telemetry, not independent
  proof that the central gateway inspected or blocked the request. Audit Events
  and Activity may present different evidence and totals.
- Compliance control maps and PDF/OSCAL output help organize evidence. The
  software is not SOC 2, ISO 27001, HIPAA, PCI DSS, or GDPR certified by those files.

## Outstanding acceptance work

Source fixes and regression tests exist for several August QA findings, but
the [QA follow-up](qa-report-2026-08-06-follow-up.md) intentionally does not close
their original incidents. Remaining evidence includes:

- Why the original `gnome-qa` credentials began returning 401, and the original
  device-to-portal policy/content/usage journey after authentication is restored.
- Native incident closure for stale CA ownership/routing cleanup, second-user
  Linux trust permissions, and the original RPM upgrade/history path.
- Live role transitions, provider-support counter deltas, and original-device
  conversation/token attribution; historical content cannot be reconstructed
  from a report if it was never stored.
- The open Linux enrollment handoff and Activity-content reports
  ([#184](https://github.com/Bypass-Labs/bypass-gateway/issues/184),
  [#183](https://github.com/Bypass-Labs/bypass-gateway/issues/183)), plus outstanding
  provider/Windows routing and policy acceptance reports. Consult the current
  [issue tracker](https://github.com/Bypass-Labs/bypass-gateway/issues); old labels can lag
  merged fixes and must not be used as a release-status oracle.

These gaps are separate from the exact v1.0.273 release qualification that passed.
Do not describe the full historical QA report as closed.

## Project operations

The project has no LTS/backport or community response SLA. Fork PR code does
not execute on upstream privileged/self-hosted runners. The active hosted
origin remains `gateway.webcook.app`; changing product display names does not
activate a new hostname or migrate stored enrollment identities.
