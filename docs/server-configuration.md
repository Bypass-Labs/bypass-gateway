# Server configuration

The root [`.env.example`](../.env.example) is the configuration template for
`cmd/aifw-demo`, the combined control plane and Meridian demo server. It covers
the listener, database, authentication, model providers, and optional admin
console. The standalone `cmd/aifw` API proxy has a separate
[YAML configuration guide](gateway-daemon.md); it does not load this file.

## Start locally

From the repository root, with the [development prerequisites](development.md):

```sh
cp .env.example .env
chmod 600 .env
make demo-build
./bin/aifw-demo
```

Open `http://127.0.0.1:8081/demo` for the walkthrough or
`http://127.0.0.1:8081/app?tenant=meridian&demo=1&view=overview` for the populated
fictional workspace. The unchanged template starts without Firebase, a model
account, or PostgreSQL. Stop with Ctrl-C. Restart after changing configuration.

The combined server always includes synthetic demo data and fixture credentials;
the template is a local starting point, not a hardened production configuration.
Keep its internal listeners on loopback. Read the
[operational model](operational-model.md) and
[known limitations](known-limitations.md) before connecting real users or
exposing it through a reverse proxy.

## One file, or server environment variables

Configuration follows this order:

1. Explicit CLI flags override the four listener/config-directory defaults.
2. Variables already present in the process environment override file values,
   including deliberately empty values. Blank listener/path values use their
   built-in defaults.
3. `AIFW_ENV_FILE=/absolute/path` selects exactly that file; a missing or invalid
   explicit file fails startup. Otherwise, discovery looks for `.env` beside
   the executable and then in the working directory, including up to two parent
   directories of each. If no `.env` exists, the same search tries `.env.demo`.
   **Only one file is read; files are never merged.**
4. If discovery finds no file, the server uses environment variables and its
   built-in defaults. Set `AIFW_DEMO_SCRIPTED_ONLY=1` for key-free startup.

`AIFW_DEMO_IGNORE_ENV_FILE=1` disables all file loading, including an explicit
path. This is useful for containers, CI, and secret-manager injection. It does
not remove already exported variables. For example, this starts using only
the process environment:

```sh
AIFW_DEMO_IGNORE_ENV_FILE=1 AIFW_DEMO_SCRIPTED_ONLY=1 \
  AIFW_DEMO_ADDR=127.0.0.1:8081 ./bin/aifw-demo
```

On a hosting platform, set the **same variable names** from `.env.example` in
its environment/secret settings. No `.env` file or shell sourcing is required.
For a private file outside the repository:

```sh
AIFW_ENV_FILE=/etc/bypass-gateway.env ./bin/aifw-demo
```

Files must be regular files with mode `0600` or `0400`; symlinks, public files,
oversized files, duplicate keys, and malformed lines are rejected. `.env` and
`.env.demo` are ignored by Git. Keep backups and secret-manager values private.
Paths inside the file are relative to the **process working directory**; use
absolute paths for server deployments.

Use one `KEY=value` per line. Blank lines and whole-line `#` comments are allowed.
Matching single or double quotes are optional and stripped; their contents
remain literal. There is no `$VARIABLE` expansion, command substitution, escape
processing, multiline value, `export` prefix, or inline-comment syntax. Do not
`source` the file: a shell has different rules, especially for bcrypt hashes
and values containing `$`.

## Choose the features you need

| Feature | Variables | Behavior |
| --- | --- | --- |
| Server | `AIFW_DEMO_ADDR`, `AIFW_DEMO_CONFIGS_DIR`, `AIFW_DEMO_FIREWALL_ADDR`, `AIFW_DEMO_FAKE_LLM_ADDR` | Defaults match the local run above; `-addr`, `-configs`, `-firewall-addr`, and `-fake-llm-addr` override them. |
| Scripted demo | `AIFW_DEMO_SCRIPTED_ONLY=1` | Uses deterministic responses and omits remote model/judge calls. |
| Live demo and AI setup assistance | `AIFW_DEMO_SCRIPTED_ONLY=0`, `AIFW_DEMO_ANTHROPIC_KEY`, `AIFW_JUDGE_GROQ_KEY` | Both keys are required at startup. Provider calls can incur charges. |
| OpenAI upstream selection | `AIFW_DEMO_OPENAI_KEY` | Optional fallback key for the interactive upstream selector; does not replace the two live-startup keys. |
| Durable control-plane data | `AIFW_DEMO_DATABASE_URL` plus exactly one audit-key source below | PostgreSQL stores accounts, organizations, policies, fleet history, and audit data. Startup applies migrations and seeds Meridian fixtures. |
| Firebase Authentication | `FIREBASE_API_KEY`, `FIREBASE_AUTH_DOMAIN`, `FIREBASE_PROJECT_ID`, `FIREBASE_APP_ID` | Uses your registered Firebase Web app and enabled sign-in providers. |
| Built-in admin login | `DEMO_ADMIN_EMAIL`, `DEMO_ADMIN_PASSWORD` | Optional separate login using your chosen credentials. Leave both blank to disable it. |
| Activity content retention | `AIFW_DEMO_CAPTURE_CONTENT` | `1` retains future captured prompts/responses; `0` disables future content retention without deleting historical records. |
| Reverse proxy and CORS | `AIFW_TRUSTED_PROXIES`, `AIFW_DEMO_CORS_ORIGINS` | Explicit trusted peers and additional browser origins. Same-origin use needs no CORS override. |
| Cross-tenant super-admin | `AIFW_SUPER_ADMIN_*` | Optional privileged console; follow its [dedicated guide](super-admin-dashboard.md). |

The template also explains optional downloads, live-demo limits, and private
upstream testing. Live-demo limits are not a global spending limit on every
gateway or endpoint request. Leave unverified native self-signup and private
upstream opt-ins disabled unless deliberately testing those paths.

## PostgreSQL and stable secrets

Provision PostgreSQL 16 and a dedicated database before setting
`AIFW_DEMO_DATABASE_URL`. Use an appropriately scoped account able to apply the
embedded migrations, protect the connection, and percent-encode special
characters in URL credentials. Never point integration tests at this database.

Generate a stable audit pseudonym key with `openssl rand -hex 32`. Set either
`AIFW_DEMO_AUDIT_HMAC_KEY` to that 64-character hex value **or**
`AIFW_DEMO_AUDIT_HMAC_KEY_FILE` to a private file containing it. Leave the other
empty. Retain the same key across restarts and back it up separately. Do not
silently replace it during deployment; doing so changes identity pseudonyms.
Without the database, several features use volatile or local-file fallbacks;
that is suitable for exploration, not durable organization hosting.

## Firebase Authentication

1. In your Firebase project, register a **Web app** and copy its config values
   into the matching `FIREBASE_*` fields. Keep the project ID, app ID, API key,
   and auth domain from the same project. Storage, messaging, and measurement
   fields are optional for this authentication flow.
2. Enable the sign-in methods you intend to offer, such as Email/Password and
   Google, in Firebase Authentication. Use the project's email-verification
   flow before onboarding; native unverified signup is disabled by default.
3. Add your browser hostname under Authentication → Settings → Authorized
   domains. For local testing, authorize the hostname you actually open.
   Newer Firebase projects do not authorize `localhost` automatically.
4. Restart the server and open `/login`. `/api/auth/config` should return your
   Web app configuration; complete sign-in and verified-email onboarding with
   an account in your own project.

Firebase Web configuration is public and is deliberately returned to the
browser. **LLM keys, database passwords, audit keys, and admin secrets must never
be placed in Firebase config fields.** This server verifies Firebase ID-token
signatures, issuer, and audience against `FIREBASE_PROJECT_ID`; it does not need
a service-account private key or `GOOGLE_APPLICATION_CREDENTIALS` for this flow.
See Firebase's [Web authentication setup](https://firebase.google.com/docs/auth/web/start),
[configuration guidance](https://firebase.google.com/docs/web/learn-more#config-object),
and [authorized-domain guidance](https://firebase.google.com/docs/auth/faq-and-troubleshooting).

## Run under a service manager

[bypass-gateway.service.example](../deployments/systemd/bypass-gateway.service.example)
is a portable Linux starting point. Create a dedicated `bypass` service account,
install the built binary and `configs/demo` beneath `/opt/bypass-gateway`, and
place your populated template at `/etc/bypass-gateway.env`, owned by that account
with mode `0600`. Adjust the example paths before installing it as a system
service. The application reads this file itself; service-provided environment
variables override its values.

Use a durable database, protect the service's writable state, and terminate TLS
at a properly configured reverse proxy while keeping the application listener
local. Trust only the proxy's actual peer IP/CIDR for forwarded headers. Existing
maintainer deployment scripts and `aifw-demo.service` continue using `.env.demo`;
they do not require a production-file migration for this change.

## Verify startup

```sh
curl --fail http://127.0.0.1:8081/readyz
curl --fail http://127.0.0.1:8081/api/auth/config
```

Readiness proves the process initialized, not that external provider credentials
or a Firebase sign-in work. Test your chosen sign-in and one permitted live
request separately. A missing live-provider key, unreadable/private-file error,
or database-without-audit-key error should be resolved in the selected file or
server environment; do not work around it by sharing real credentials in issues.
