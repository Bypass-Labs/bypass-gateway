<p align="center">
  <a href="https://gateway.webcook.app">
    <img src="docs/images/bypass-icon-512.png" width="72" alt="Bypass Labs">
  </a>
</p>

<h1 align="center">Bypass Gateway</h1>

<p align="center"><strong>AI policy enforcement across applications, desktops, and browsers.</strong></p>

<p align="center">
  <a href="https://gateway.webcook.app/app?tenant=meridian&amp;demo=1&amp;view=overview"><strong>Open the live demo →</strong></a><br>
  Explore the Meridian workspace with sample data. No signup required.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.26.11%2B-00ADD8" alt="Go 1.26.11 or newer"></a>
  <a href="#project-status"><img src="https://img.shields.io/badge/status-active_development-orange" alt="Status: active development"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="https://gateway.webcook.app/login?signup=1">Managed cloud</a> ·
  <a href="https://gateway.webcook.app/app?tenant=meridian&amp;demo=1&amp;view=overview">Live demo</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="https://github.com/Bypass-Labs/bypass-gateway/releases/latest">Downloads</a> ·
  <a href="https://github.com/Bypass-Labs/bypass-gateway/discussions">Discussions</a>
</p>

Bypass Gateway helps teams govern AI use in their own applications and on
employee devices. It combines an authenticated API proxy, a policy and enrollment
control plane, desktop clients, and a Chromium extension. Run the components
you need on your own infrastructure.

**Fully open source under Apache-2.0.** Self-host the gateway, control plane,
desktop clients, and browser extension. No Bypass cloud account is required for
self-hosting. Prefer a hosted service? [Sign up for Bypass managed cloud](https://gateway.webcook.app/login?signup=1).

- **Set access rules.** Choose which applications, models, and tools a role can use.
- **Apply content controls.** Inspect covered requests and responses, block rule
  matches, and redact supported secret, payment-card, and SSN patterns.
- **Understand AI activity.** Review reported usage, policy decisions, and fleet
  state in the admin console.

[![Bypass Gateway Activity view showing synthetic users, AI applications, policy decisions, and usage in the Meridian demo workspace](docs/images/readme-demo.png)](https://gateway.webcook.app/app?tenant=meridian&demo=1&view=overview)

*The demo uses the fictional Meridian workspace and synthetic data.
Its counts illustrate the UI; they are not production usage or detection benchmarks.*

**Active development.** macOS is an unsigned alpha. Enforcement depends on the
[configured coverage](#coverage); see [platform status](#project-status) before deployment.

## Quick start

Explore policy decisions locally without a model-provider key or database.
You need Git, [Go 1.26.11 or newer](go.mod), and `make`.

```sh
git clone https://github.com/Bypass-Labs/bypass-gateway.git
cd bypass-gateway
make demo-build
AIFW_DEMO_IGNORE_ENV_FILE=1 AIFW_DEMO_SCRIPTED_ONLY=1 \
  ./bin/aifw-demo -addr 127.0.0.1:8081 -configs configs/demo
```

Open **http://127.0.0.1:8081/demo**. The scripted walkthrough shows an allowed
request, a role-based denial, and a blocked prompt-injection example. Use the
pause/next controls to inspect each decision, or switch to the **Security** lens
for its explanation. The **Dashboard** link opens the illustrative admin workspace.
Stop the server with Ctrl-C.

Run this in a shell without production `AIFW_*`, `DEMO_*`, or Firebase variables;
ignoring environment files does not clear exported variables. The demo uses scripted
responses and does not call a live model or execute database tools.

For an authenticated API example, follow the
[gateway daemon guide](docs/gateway-daemon.md) for a local mock upstream,
authenticated `curl` requests, and expected allow/block responses before
configuring your own upstream.

### Run with your own server settings

Use the root [`.env.example`](.env.example) as the single configuration template
for the control plane: server addresses, Firebase Authentication, LLM keys,
PostgreSQL, audit secrets, and optional admin login.

```sh
cp .env.example .env
chmod 600 .env
# Edit .env; the supplied defaults work without external services.
make demo-build
./bin/aifw-demo
```

The server loads `.env` automatically. For a file outside the checkout, run
`AIFW_ENV_FILE=/etc/bypass-gateway.env ./bin/aifw-demo`. You can instead supply
the same names as server environment variables; exported values override file
values, and `AIFW_DEMO_IGNORE_ENV_FILE=1` disables file loading. Existing
`.env.demo` installations remain supported as a fallback.

Follow the [server configuration guide](docs/server-configuration.md) for
Firebase setup, live-provider requirements, database persistence, precedence,
and a systemd example. The combined server still includes the fictional demo;
review its deployment boundaries before exposing it beyond loopback.

## Choose your integration

| You want to… | Start with | Setup |
| --- | --- | --- |
| Apply policy to requests from an application you build | **Gateway daemon** — authenticated `POST /v1/chat/completions` | [API proxy and configuration](docs/gateway-daemon.md) |
| Manage AI use on employee devices | **Control plane + desktop client** — enrollment, signed policy, local proxy, and telemetry | [Windows](docs/windows-client.md) · [Linux](docs/linux-client.md) · [macOS alpha](docs/macos-client.md) |
| Apply controls to supported AI websites | **Control plane + Chromium extension** — granted-host policy and supported browser transports | [Extension setup](docs/development.md#browser-extension) |

The hosted service is optional. The combined control plane is currently built
as `cmd/aifw-demo`; the standalone `cmd/aifw` daemon does not serve device
enrollment APIs. See the [operational model](docs/operational-model.md) for
component ownership and deployment boundaries.

## How it works

The API proxy inspects requests explicitly sent to it. Desktop and browser
clients enforce supported controls locally and send policy/usage telemetry to
the control plane. Their model traffic follows the endpoint's provider path.

### Components and connections

```mermaid
classDiagram
    direction LR
    class Application {
        <<external>>
        Chat Completions client
    }
    class GatewayDaemon {
        <<server>>
        cmd/aifw
    }
    class ControlPlane {
        <<server>>
        cmd/aifw-demo
    }
    class DesktopClient {
        <<endpoint>>
        cmd/wcf-client
    }
    class BrowserExtension {
        <<endpoint>>
        Chromium MV3
    }
    class ModelProvider {
        <<external>>
        API or website
    }
    class PostgreSQL {
        <<storage>>
        configured persistence
    }
    Application --> GatewayDaemon : chat request
    GatewayDaemon --> ModelProvider : allowed request
    DesktopClient --> ModelProvider : routed traffic
    BrowserExtension --> ModelProvider : permitted interaction
    DesktopClient --> ControlPlane : enrollment, policy, telemetry
    BrowserExtension --> ControlPlane : enrollment, policy, telemetry
    ControlPlane --> PostgreSQL : fleet, policy, activity
    GatewayDaemon --> PostgreSQL : optional tenant and audit storage
```

<details>
<summary><strong>Follow an endpoint request: policy publication, enforcement, and reporting</strong></summary>

```mermaid
sequenceDiagram
    actor Admin
    participant CP as Control plane
    participant Endpoint
    participant App as Application
    participant Provider as Model provider
    Admin->>CP: Publish policy
    Endpoint->>CP: Authenticate and sync
    CP-->>Endpoint: Signed policy bundle
    Endpoint->>Endpoint: Verify and apply supported controls
    App->>Endpoint: Request within configured coverage
    Endpoint->>Endpoint: Evaluate policy and detection
    alt Request denied
        Endpoint-->>App: Block response or browser overlay
    else Request permitted or monitored
        Endpoint->>Provider: Forward request / permit submission
        Provider-->>Endpoint: Response on covered path
        Endpoint-->>App: Deliver through applicable client path
    end
    Endpoint->>CP: Device-authenticated decisions and usage
    CP-->>Admin: Activity and reported evidence
    Note over CP,Endpoint: Telemetry does not prove central inspection.
```

</details>

For runtime details, see [technical architecture](docs/TECHNICAL-ARCHITECTURE.md)
and [signed policy / desktop enforcement](docs/desktop-enforcement-runtime.md).

## Coverage

| Enforcement path | Covered when configured | Boundary |
| --- | --- | --- |
| **API proxy** | Chat Completions requests sent to its authenticated listener; role/model/tool/content policy | No general Responses, Embeddings, or Anthropic Messages translation; direct-to-provider traffic is outside this path |
| **Desktop client** | Supported HTTP(S) routed through its local proxy, with required CA trust and signed policy | Apps that ignore proxy/PAC settings, certificate pinning, unsupported transports, and privileged local users limit coverage |
| **Linux process mode** | A child launched with `wcf-client run -- …` that honors the supplied proxy/trust settings | Does not establish whole-host routing |
| **Chromium extension** | Granted hosts, signed application controls, and supported composer/fetch transports | Does not cover other processes, ungranted hosts, or every proprietary website transport |

ChatGPT, Claude, and Gemini website transports have regression fixtures and prior
live qualification. Other providers have different levels of public-protocol or
website support: check the [provider matrix](docs/provider-capture-qualification.md).
A catalog entry is a policy target, not a guarantee of full capture. Control-plane
Activity is received device evidence, not proof that every request was inspected.

## Project status

The audited release baseline is [**v1.0.273**](https://github.com/Bypass-Labs/bypass-gateway/releases/tag/v1.0.273)
(2026-11-15). [Release notes](docs/releases.md) record the exact qualification;
[GitHub Releases](https://github.com/Bypass-Labs/bypass-gateway/releases/latest) lists later versions.

| Platform | Distribution | Qualification at this baseline |
| --- | --- | --- |
| Windows x64 | EXE / MSI | Release QA passed; [interactive installation owner only](docs/windows-client.md) |
| Linux amd64 / arm64 | DEB / RPM / binary | Build and package checks passed; [native coverage varies by environment](docs/linux-client.md) |
| macOS Intel / Apple silicon | Universal PKG | [Native unsigned-alpha qualification passed](docs/macos-client.md); no Developer ID signature or notarization |
| Chromium | Extension ZIP | [Sideloaded MV3 extension](docs/development.md#browser-extension); granted-host coverage |

Get installers from [Releases](https://github.com/Bypass-Labs/bypass-gateway/releases/latest)
or the [download page](https://gateway.webcook.app/get-started), and verify the
artifact against `checksums.txt`. Original-device QA follow-up and broader
platform/provider acceptance remain open in [known limitations](docs/known-limitations.md).

Existing `wcf-*` filenames, `AIFW_*`/`WCF_*` variables, and package/trust identities
are retained for compatibility. The active hosted origin is `gateway.webcook.app`;
see [branding and compatibility](docs/bypass-rebrand.md).

### Security and privacy

- **Content capture:** control-plane Activity retains conversation content by
  default. `AIFW_DEMO_CAPTURE_CONTENT=0` disables retention of incoming content;
  it does not delete old content or stop endpoint-local inspection.
- **Streaming:** the daemon supports SSE framing but holds output until upstream
  completion and output checks finish; it does not forward tokens in real time.
- **Enforcement state:** daemon counters, budgets, replay, and session state are
  process-local. Cross-replica consistency and restart persistence are not provided.
- **Detection and evidence:** rules can miss attacks or block legitimate content.
  Supported redaction is not comprehensive DLP, and compliance reports are not certifications.

Read the [full limitations and privacy boundaries](docs/known-limitations.md)
before using sensitive workloads. Report vulnerabilities privately through
[SECURITY.md](SECURITY.md).

## Documentation

| Task | Guide |
| --- | --- |
| Configure authentication, policy, and the API proxy | [Gateway daemon](docs/gateway-daemon.md) |
| Enroll devices and publish application policy | [Policy lifecycle and onboarding](docs/policy-lifecycle-and-onboarding.md) |
| Understand provider capture and endpoint routing | [Provider matrix](docs/provider-capture-qualification.md) · [Desktop enforcement](docs/desktop-enforcement-runtime.md) |
| Build, test, or extend the project | [Development](docs/development.md) · [Architecture](docs/TECHNICAL-ARCHITECTURE.md) |
| Find operator guides and release evidence | [Documentation index](docs/README.md) |

## Roadmap

Current priorities are closing installed-client acceptance gaps, qualifying more
provider transports, and preparing macOS production distribution alongside the
unsigned-alpha lane. Shared daemon state and broader observability follow.
See [ROADMAP.md](ROADMAP.md) for priorities and completion criteria; these are
planned improvements, not shipped features or delivery promises.

## Contributing and community

Documentation fixes, redacted provider fixtures, reproducible platform reports,
and code contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md)
and the [development guide](docs/development.md). Web and extension development
uses Node.js 24; the guide lists build and test commands.

- [Discussions](https://github.com/Bypass-Labs/bypass-gateway/discussions) — questions, ideas, and design proposals.
- [Issues](https://github.com/Bypass-Labs/bypass-gateway/issues) — reproducible bugs and scoped feature requests.
- [Code of Conduct](CODE_OF_CONDUCT.md) — community expectations and reporting.
- **opensource@bypasslabs.ai** — project contact and private security reports.

Fork PRs do not run on trusted self-hosted CI; follow the maintainer review path
in the contribution guide. Community support has no guaranteed response time.

## License

Copyright 2024–2026 **Bypass Labs and contributors**.
Source is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and
[third-party notices](THIRD_PARTY_NOTICES.md) for dependency/font attribution.
Previously published installers retain their embedded license text; this source
update does not replace immutable release files. The license does not grant
trademark endorsement or access to hosted services or provider accounts.
