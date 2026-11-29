# Windows endpoint client

Use the x64 MSI or EXE from an immutable
[release](https://github.com/Bypass-Labs/bypass-gateway/releases/latest), verify its
SHA-256 against that release's `checksums.txt`, and check the digital signature.
The current release pipeline signs Windows artifacts; the source license does
not grant use of the project's signing identity.

## Installation and enrollment

Install the MSI from the signed-in user's interactive session. Start **Bypass
Gateway Client** from its shortcut and use the local **Join Organization** form
with your organization gateway and App ID. New enrollments default to the active
hosted origin `https://gateway.webcook.app`; self-hosted users supply their own
control-plane origin. The standalone `cmd/aifw` proxy is not an enrollment server.

The local dashboard is `http://127.0.0.1:8401`; the inspection proxy listens on
`127.0.0.1:8400`. Verify enrollment, signed policy, routing, and trust readiness
before relying on enforcement. The local certificate authority and WinINET PAC
settings belong to the installation owner. Applications must actually use the
configured proxy and accept the relevant CA trust; not every Windows application
does so.

## Current ownership restriction

The MSI is a machine package with an interactive-user runtime. It does not create
a supported LocalSystem client service. Installation, upgrade, and removal must
use the recorded installation owner; using another administrator account does
not transfer that ownership. Sharing one enrollment across multiple Windows
users and SYSTEM/service-account deployment are unsupported. WCG-WIN-001 is
deliberately outside the current release acceptance scope.

Use the normal Windows installed-apps uninstall flow under the same owner.
Do not manually delete the executable or private profile as a substitute for
proxy/certificate cleanup. Preserve redacted diagnostics if normal removal
fails. Enrollment material, private keys, and conversation content do not belong
in public support reports.

## Qualification

The exact v1.0.273 candidate passed the Windows release QA workflow. That does
not close every historical Grok, role-attribution, PAC-exclusion, or multi-user
report. See [known limitations](known-limitations.md) and the maintainer
[Windows QA guide](windows-release-qa.md) for the evidence contract.
