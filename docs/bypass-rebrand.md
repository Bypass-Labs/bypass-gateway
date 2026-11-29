# Bypass Gateway branding and hostname rollout

The open-source project is maintained by **Bypass Labs**, with community and
security contact **opensource@bypasslabs.ai**. Source revisions containing the
root `LICENSE` are Apache-2.0. Historical certificate subjects, trust ownership
checks, upgrade IDs, and service paths retain their original technical values;
they are not current company/contact copy and must not be renamed without migration.

Bypass Gateway uses the Bypass Labs identity while keeping the active canonical
origin `https://gateway.webcook.app`. Branding can ship without a DNS change.
As of October 22, 2026, `https://gateway.bypasslabs.ai` is a future hostname with
no DNS answer; activation remains deferred to the user. Canonical metadata,
new-enrollment defaults, examples, and mandatory production qualification stay
on the working origin until a separate activation change is reviewed.

Adding the future hostname must not move customer data or create a second
control plane. Both names must reach the same deployment, and existing enrolled
clients must keep working at their configured origin.

## Source and publication status

The public site is embedded in this repository's `cmd/aifw-demo` application.
Its English landing page is `cmd/aifw-demo/webdemo/index.html`; localized pages
live under `ru/`, `es/`, and `ar/`. Public documentation uses `docs.html` in each
of those directories. Unprefixed routes use English. Signed-in users select
their dashboard default in Account settings; public pages have no language
switcher.

The packaged marks in `cmd/aifw-demo/webdemo` are `logo.svg`, `logo-shield.svg`,
`logo-shield-dark.svg`, and the two `logo-wordmark-*.svg` variants.
The `Deploy demo` workflow in `.github/workflows/deploy.yml`
deploys qualified main through `scripts/deploy-demo.sh` from the server checkout
`/home/walter/walter/ai-firewall-deploy`, restarting the `aifw-demo` user service.
Its local readiness endpoint is `http://127.0.0.1:48081/readyz`.

PR #272 contains the prepared branding and four-language UI. Publication to a
feature branch is not deployment. This change keeps the existing hostname
canonical and does not require DNS, OAuth registration, production settings, or
customer data changes. The owned nginx site accepts the future alias without
redirecting existing traffic. Compatibility allowlists preserve both exact
hostnames; accepting an explicit configured URL does not activate that domain.

## Identity sources

The reference is the official [Bypass Labs site](https://bypasslabs.ai/), observed
on October 16, 2026. The product uses its geometric mark, warm neutral surfaces,
and red brand accent. Security verdicts retain their semantic colors.

- Mark and lockup references: [dark lockup](https://bypasslabs.ai/brand/bypass-labs-lockup-dark.svg),
  [light lockup](https://bypasslabs.ai/brand/bypass-labs-lockup-light.svg), and
  [favicon](https://bypasslabs.ai/brand/bypass-favicon.svg).
- Display and body type: [Space Grotesk](https://bypasslabs.ai/fonts/space-grotesk-latin.woff2).
- Code and utility type: [JetBrains Mono](https://bypasslabs.ai/fonts/jetbrains-mono-latin.woff2).
- Core reference colors: red `#E8391F`, red on dark `#FF4A2C`, dark `#161311`,
  paper `#F5F4F0`, and gray `#827873`.

Fonts are served from packaged local assets, with their OFL license notices,
rather than fetched from the marketing site at runtime. The customer-facing
product name is **Bypass Gateway**; the company name is **Bypass Labs**. The
published contact address is `info@bypasslabs.ai`.

### Asset reproduction

The upstream inputs have these SHA-256 digests:

| Input | SHA-256 |
|---|---|
| `https://bypasslabs.ai/brand/bypass-favicon.svg` | `8c9f2a01147f1c779da7e9f0ac2c00ca84cfa36f11d30d77ae02bfafbf78287f` |
| `https://bypasslabs.ai/fonts/space-grotesk-latin.woff2` | `0640890476fc1198ab4de571fb658de443c4d85b66466ec09534a8737ab1ce9d` |
| `https://bypasslabs.ai/fonts/jetbrains-mono-latin.woff2` | `83c005d49d8a6a50474c73a5a36ac0468076e9c4a29da7bdb14995d80560a5be` |

The product wordmark preserves the official split mark and sets `Bypass Gateway`
in Space Grotesk at weight 700 and 76 px. Its text was converted to outlines with
fontTools 4.60.2, producing `viewBox="-8 -8 761.72 116"`. The variant for dark
surfaces uses the paper foreground color. The font binaries remain unchanged.

PNG icons were resized from the official
[180 px icon](https://bypasslabs.ai/brand/bypass-icon-180.png) with Pillow 11.3.0
and LANCZOS resampling at 16, 32, 48, and 128 px. The ICO contains 16, 32, 48,
and 64 px representations. This tooling was used only for asset generation; it
adds no application runtime dependency or lockfile change.

The packaged license notices come from the upstream
[Space Grotesk OFL](https://raw.githubusercontent.com/floriankarsten/space-grotesk/master/OFL.txt)
and [JetBrains Mono OFL](https://raw.githubusercontent.com/JetBrains/JetBrainsMono/master/OFL.txt).
Keep each notice with its font in web, native-client, and extension packages.

## Compatibility identities

Customer-facing names and marks can change without changing persisted or
externally registered identities. These identifiers remain intentional:

| Identity | Why it remains |
|---|---|
| `gateway.webcook.app` | Existing enrollment URLs and clients must continue to sync and authenticate. |
| `Bypass-Labs/bypass-gateway`, existing Actions runner names/groups, Go module path | Repository authority and workflow allowlists refer to actual registered resources. |
| `wcf-client`, `wcf-sensor-chrome.zip`, existing release filenames | Installers, update manifests, checksums, and download consumers use these contracts. |
| Existing `WCF_*` settings, stored browser keys, package receipts, service labels, application-support paths, trust-store names, and installer upgrade identifiers | Renaming them without migration can lose enrollment, create duplicate installations, or leave owned proxy and certificate state behind. |
| Firebase project `webcook-firewall` and existing provider client IDs | These identify existing accounts, tokens, and OAuth registrations; they are not display-name fields. |
| Existing certificate publisher and legal-holder identities | A product rebrand is not evidence of a changed signing authority or legal entity. |
| Historical reports, accepted artifact hashes, issue evidence, and old release records | Their original identities describe what was actually tested or published. |

New enrollment defaults use the active `https://gateway.webcook.app` hostname. Existing configured origins
are preserved. Legacy API requests must not be redirected to the new origin:
cross-origin redirects can lose authentication and do not prove compatibility.
Browser storage and host-scoped cookies remain separate, so users sign in again
on the new hostname. No tokens are copied between browser origins.

## Activation prerequisites

The following were observed during preparation on October 16, 2026. They are
future-hostname activation blockers, not blockers for branding on the current
origin and not completed production acceptance:

| Area | Observed state | Required next step |
|---|---|---|
| DNS | Both zones use Cloudflare. `gateway.bypasslabs.ai` has no DNS answer. Existing Wrangler OAuth access can list both zones but receives HTTP 403 for DNS records. | An authorized operator must inspect the old gateway record and create the new hostname against its established origin or tunnel target. |
| TLS and origin transport | The repository's owned nginx site listens on HTTP port 80. Cloudflare SSL and certificate settings are inaccessible with the available credential. | Read the actual edge/origin configuration and establish valid TLS for the new hostname. The nginx template alone does not prove the live transport mode. |
| Firebase | Production enables Firebase using `webcook-firewall.firebaseapp.com`. The console requires sign-in. | Add `gateway.bypasslabs.ai` to the existing project's authorized domains and verify Google sign-in. |
| Microsoft Entra | The client login uses application `2dbcdb48-a326-44d1-a996-33111422e737` with `window.location.origin + '/login'`. The console requires sign-in. | Add `https://gateway.bypasslabs.ai/login` to that application's SPA redirect URIs and verify the client login flow. |

Use existing authorized administration sessions. Keep passwords and tokens out
of source control, issue comments, terminal output, and chat. No broad token is
needed merely to add one hostname.

## Future hostname activation sequence

1. Record the existing gateway DNS record, relevant hostname-specific origin
   rules, SSL mode, and certificate coverage. Public Cloudflare edge IPs are
   not the underlying origin and must not be copied as a new origin target.
2. Verify the deployed nginx configuration accepts both server names. Keep
   canonical enrollment defaults and mandatory checks on the existing origin
   until DNS and authentication activation are complete. Keep the same backend
   and authentication, policy, database, and enrollment settings.
3. Add only the new proxied DNS record, using the established origin or tunnel
   target. Verify a valid edge certificate for `gateway.bypasslabs.ai` and the
   required origin TLS configuration. Do not weaken zone-wide TLS to compensate
   for an unconfigured origin.
4. In [Firebase Authentication settings](https://console.firebase.google.com/project/webcook-firewall/authentication/settings),
   add the new authorized domain while retaining the old one. Inspect the
   Google consent-screen and email-template display names for remaining public
   branding. Keep the Firebase project ID and working auth helper configuration.
5. In [Microsoft Entra](https://entra.microsoft.com/), add the new SPA redirect
   URI to the existing application, retaining old URIs. Inspect the application
   display name for public branding. Do not create a replacement application.
6. Qualify both origins against the exact deployed revision. In a separate
   reviewed change, switch canonical metadata and new-enrollment defaults,
   update generated localized pages/examples, and add the new hostname to both
   mandatory production smoke target lists. Keep existing-origin checks. Do not
   call activation complete until DNS, TLS, sign-in, and both-origin checks pass.

A fully branded Firebase auth-helper hostname is separate from authorizing the
new application origin. It needs hosting or a correctly configured reverse
proxy for the auth helper, provider redirect registration, and an end-to-end
sign-in check before changing `FIREBASE_AUTH_DOMAIN`. Replacing its string with
the new hostname alone breaks authentication. See the official
[Firebase custom auth-domain guidance](https://firebase.google.com/docs/auth/web/redirect-best-practices).
The [authorized-domain instructions](https://support.google.com/firebase/answer/6400741)
and [Entra redirect-URI instructions](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-redirect-uri)
describe the external registration requirements.

## Acceptance and rollback

For branding on the existing origin:

- Require `/healthz` HTTP 200 and all five `/readyz` components ready on
  `https://gateway.webcook.app`; verify Bypass names and assets on landing,
  documentation, login, and authenticated pages.
- Verify English on unprefixed URLs and explicit `/ru`, `/es`, `/ar` journeys,
  including Arabic RTL and the saved dashboard language preference.
- New clients and extension enrollment must default to the existing origin;
  saved customer origins and existing accounts must remain unchanged.
- Mandatory super-admin smoke targets the existing origin and checks login,
  session, overview, logout, and revocation without redirects or customer writes.
- Mandatory public-download qualification targets the existing origin, verifies
  exact English/Russian localized HTML and metadata, renders desktop/mobile
  views, and checks every enabled artifact's media type, filename, and SHA-256.

For the later hostname activation, additionally resolve the new hostname through
normal DNS, require valid certificates, and run the same qualification on both
origins. Verify native password login, Google sign-in, Microsoft sign-in,
session identity, and logout using dedicated QA accounts. Prove existing clients
still sync at their original URL without re-enrollment or copying credentials.
Do not drop existing-origin coverage when adding the new target.

If activation fails, remove only the new DNS record and restore any changed
hostname-specific rules from the recorded before-state. Keep legacy DNS and
auth entries intact. The existing deploy script rolls back its owned nginx
site and executable on deployment failure. A branding rollback must not remove
enrollment, trust, or customer data.

Cloudflare's [DNS record guide](https://developers.cloudflare.com/dns/manage-dns-records/how-to/create-dns-records/),
[Full (strict) requirements](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/),
and [Universal SSL coverage limits](https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/)
are the configuration references. Native package publication remains subject
to the existing signing and independent qualification gates.
