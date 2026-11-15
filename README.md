# Bypass Gateway

**Policy enforcement and visibility for AI applications, desktops, and browsers.**

Bypass Gateway combines an authenticated LLM proxy, a policy and enrollment
control plane, a local desktop proxy, and a Chromium extension. It can apply
model, application, role, and content rules to traffic that passes through a
supported enforcement path, then report decisions and usage to administrators.

[Get started](#try-it-locally) · [Documentation](docs/README.md) ·
[Known limitations](docs/known-limitations.md) · [Roadmap](ROADMAP.md) ·
[Contributing](CONTRIBUTING.md) · [Discussions](https://github.com/webcook-ai/walter/discussions)

## Project status

Active development; evaluate against your own environment before deployment.
The latest audited desktop release is
[**v1.0.273**](https://github.com/webcook-ai/walter/releases/tag/v1.0.273)
(2026-11-15). Use [Releases](https://github.com/webcook-ai/walter/releases/latest)
for subsequent versions and their exact qualification metadata.

- Windows release QA and macOS native **unsigned-alpha** qualification passed
  for v1.0.273. Mac is not Developer ID signed or notarized.
- Linux amd64/arm64 binaries, DEBs, and RPMs are published. Package/build checks
  do not imply native acceptance of every distribution or architecture.
- Public download routes and artifact checksums were verified. Some historical
  production/QA incidents still need acceptance evidence; see
  [known limitations](docs/known-limitations.md).
- This source revision is **Apache-2.0**. Previously published installers retain
  the license text embedded when they were built; this documentation change
  does not replace those immutable release files.

## Components and connections

The component relationships below use UML-style Mermaid diagrams, rendered by
GitHub. Solid relationships identify runtime connections; the labels distinguish
policy/telemetry from actual model traffic.

```mermaid
classDiagram
    class Application {
        <<external>>
        Chat Completions client
    }
    class GatewayDaemon {
        <<server>>
        cmd/aifw
        authenticate()
        evaluatePolicy()
        inspectAndForward()
    }
    class ControlPlane {
        <<server>>
        cmd/aifw-demo
        enrollDevice()
        publishSignedPolicy()
        receiveTelemetry()
        serveAdminUI()
    }
    class DesktopClient {
        <<endpoint>>
        cmd/wcf-client
        localProxy : 127.0.0.1:8400
        dashboardAndPAC : 127.0.0.1:8401
    }
    class BrowserExtension {
        <<endpoint>>
        Chromium MV3
        grantedHostsOnly
    }
    class ModelProvider {
        <<external>>
        modelAPI
        providerWebsite
    }
    class PostgreSQL {
        <<storage>>
        policyAndFleetData
        auditAndActivity
    }
    Application --> GatewayDaemon : authenticated chat request
    GatewayDaemon --> ModelProvider : allowed request
    DesktopClient --> ModelProvider : routed and inspected request
    BrowserExtension --> ModelProvider : permitted browser interaction
    DesktopClient --> ControlPlane : enrollment, policy sync, telemetry
    BrowserExtension --> ControlPlane : enrollment, policy sync, telemetry
    ControlPlane --> PostgreSQL : configured persistence
    GatewayDaemon --> PostgreSQL : optional tenant and audit storage
```

`cmd/aifw-demo` is the historical binary name of the combined control plane and
scripted demo. It is distinct from `cmd/aifw`: the standalone daemon does **not**
provide the desktop enrollment APIs. Endpoint requests normally reach their
provider through the local enforcement path; reporting to the control plane
does not mean the request passed through the central gateway proxy.

### Endpoint policy and request flow

```mermaid
sequenceDiagram
    actor Admin
    participant CP as Control plane
    participant Endpoint as Endpoint
    participant App as Application
    participant Provider as Model provider
    Admin->>CP: Review and publish policy
    Endpoint->>CP: Authenticate and sync policy
    CP-->>Endpoint: Signed policy bundle
    Endpoint->>Endpoint: Verify bundle and apply supported controls
    App->>Endpoint: Request within configured coverage
    Endpoint->>Endpoint: Evaluate local policy and supported detection
    alt Policy denies the request
        Endpoint-->>App: Block response or browser overlay
    else Policy permits or monitors the request
        Endpoint->>Provider: Forward request / permit submission
        Provider-->>Endpoint: Response on covered path
        Endpoint-->>App: Deliver through applicable client path
    end
    Endpoint->>CP: Device-authenticated decision and usage telemetry
    CP-->>Admin: Activity and reported enforcement evidence
    Note over CP,Endpoint: Device telemetry is reported evidence.<br/>it does not prove central inspection.
```

### What is covered?

| Path | What it can inspect/enforce | What it does not establish |
| --- | --- | --- |
| **Gateway daemon** | Authenticated `POST /v1/chat/completions` explicitly sent to its listener; role/model/tool/content policy | General OpenAI API replacement, direct-to-provider traffic, or universal provider compatibility |
| **Desktop client** | Supported HTTP(S) traffic actually routed through its local proxy, with appropriate CA trust and signed policy | Traffic from apps that ignore PAC/proxy settings, unsupported transports, certificate-pinned clients, or hostile local administrators |
| **Linux process mode** | A child process launched with `wcf-client run -- …` using its proxy and CA settings | Whole-host or desktop routing; the child must honor the supplied proxy/trust configuration |
| **Chromium extension** | Granted browser hosts, supported composer/fetch transports, and signed application network controls | Other browsers/processes, ungranted hosts, or complete capture for every application in the catalog |
| **Control plane** | Enrollment, policy publication, fleet state, and received audit/usage evidence | Proof that every device request was inspected, or recovery of content that was never captured |

See the [provider matrix](docs/provider-capture-qualification.md) and platform
contracts for prerequisites. A running process, catalog entry, or downloaded
bundle is not proof of complete enforcement coverage.

## Implemented capabilities

| Area | Current behavior |
| --- | --- |
| Identity and policy | JWT/JWKS and tenant-scoped static keys; role/catalog policy; model, tool, scope, topic, and budget checks; Go and OPA policy implementations |
| Detection | Text normalization, managed/custom rules, session scoring, optional model judge, and redaction of supported secret/card/SSN formats |
| Responses | Output/tool-call checks; `stream: true` uses SSE framing but the daemon holds output until upstream completion and checks finish |
| Control plane | Organization onboarding, device enrollment, application policy, signed endpoint bundles, rule drafts/review/publication, and Activity |
| Evidence | Optional PostgreSQL audit persistence, hash-chain verification, report renderers, and endpoint usage/capture metadata |
| Clients | Windows interactive-user client, Linux desktop/process modes, macOS native alpha, and a Chromium MV3 extension |

Detection is not a guarantee against all prompt injection or data loss.
The daemon's runtime counters and replay state are process-local. Activity
content capture is enabled by default on the control plane unless explicitly
disabled. Compliance mappings are report templates, **not certifications**.
Read [known limitations and privacy boundaries](docs/known-limitations.md)
before connecting sensitive workloads.

## Try it locally

Requirements: Git, **Go 1.26.11 or newer** (see [go.mod](go.mod)), and `make`.
Use Node.js **24** for web/extension development; supported alternatives are
listed in [package.json](package.json). Python 3 is used by QA helpers.

```sh
git clone https://github.com/webcook-ai/walter.git
cd walter
make demo-build
AIFW_DEMO_IGNORE_ENV_FILE=1 AIFW_DEMO_SCRIPTED_ONLY=1 \
  ./bin/aifw-demo -addr 127.0.0.1:8081 -configs configs/demo
```

Open **http://127.0.0.1:8081/demo**. This is a synthetic, scripted local workspace;
no model-provider key is needed. Stop it with Ctrl-C. Run it from a shell without
production `AIFW_*`, `DEMO_*`, or Firebase environment variables: ignoring
`.env.demo` does not clear variables already exported by your shell.

For the standalone proxy, use the tested
[daemon quick start and configuration guide](docs/gateway-daemon.md).
For builds, tests, browser tooling, and a local database, see
[Development](docs/development.md). Compose templates require configuration and
use development settings; they are not ready-made production deployments.

## Install an endpoint client

Download an immutable release asset and its `checksums.txt` from
[GitHub Releases](https://github.com/webcook-ai/walter/releases/latest), or use
the [hosted download page](https://gateway.webcook.app/get-started). Verify its
SHA-256 before installation. The hosted service is optional for source builds;
you can run the control plane yourself.

| Platform | Artifact / guide |
| --- | --- |
| Windows x64 | `wcf-client-windows-amd64.msi` or `.exe`; [Windows guide](docs/windows-client.md) |
| Linux amd64 / arm64 | `.deb`, `.rpm`, or raw binary; [Linux guide](docs/linux-client.md) |
| macOS Intel / Apple silicon | Universal `.pkg`; [Mac alpha and production distinctions](docs/macos-client.md) |
| Chromium | `wcf-sensor-chrome.zip`; [extension setup](docs/development.md#browser-extension) |

The active hosted origin is **https://gateway.webcook.app**. Product branding is
Bypass Gateway / Bypass Labs. Existing `wcf-*` filenames, `AIFW_*`/`WCF_*`
variables, Go imports, package IDs, and trust-store names are retained to preserve
upgrades and ownership. The proposed Bypass hostname is not an active replacement;
see [branding and compatibility](docs/bypass-rebrand.md).

## Contribute, get help, and report problems

Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
and the [roadmap](ROADMAP.md). Use
[Issues](https://github.com/webcook-ai/walter/issues) for reproducible defects and
[Discussions](https://github.com/webcook-ai/walter/discussions) for questions and
ideas. Current fork PRs cannot run on trusted self-hosted CI; contributors should
run local checks and follow the maintainer review path in the contribution guide.

Report vulnerabilities privately to **opensource@bypasslabs.ai** following
[SECURITY.md](SECURITY.md). Do not attach secrets or private conversations to
public reports. Community support has no guaranteed response time.

## License

Copyright 2024–2026 **Bypass Labs and contributors**.
Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and
[third-party notices](THIRD_PARTY_NOTICES.md) for attribution and separately
licensed dependencies/fonts. The license does not grant trademark endorsement
or access to hosted services, provider accounts, or signing credentials.
