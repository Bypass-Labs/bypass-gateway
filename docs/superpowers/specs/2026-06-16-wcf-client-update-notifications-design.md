# WCF Client — Update Notifications

- **Date:** 2026-06-16
- **Status:** Approved (design); revised after deep correctness/degradation/optimization
  audit (directTransport, Windows-service path, tag-gated manifest, macOS installer);
  pending implementation plan
- **Scope:** `cmd/wcf-client` (Windows + macOS + Linux binary), `cmd/aifw-demo` download infra, `.github/workflows/release.yml`

## 1. Summary

The WCF Client currently knows its own build version (the `-X main.version` ldflag,
shown on the dashboard at `localhost:8401`) but has no way to tell the user a newer
release exists. This feature adds a **notify-only** update check: the client
periodically fetches a small version manifest, compares it to its build version, and
when a newer release is available the dashboard shows a dismissible banner with an
**Update** button (opens the official signed installer in the browser) and a
**Not now** button. The client never downloads or modifies itself.

## 2. Goals / non-goals

**Goals**
- Detect when a newer client release is available and surface it in the dashboard.
- One-click access to the correct OS installer (Windows `.msi`, macOS universal).
- Let the user dismiss a version so they are not nagged repeatedly.
- Let IT-managed (org) fleets suppress the check centrally.
- No new runtime dependencies; no self-modification of the running binary.

**Non-goals (YAGNI — explicitly out of scope)**
- In-app download/apply of the update (assisted or silent self-update).
- OS-native notifications (Windows toast / macOS Notification Center).
- Forced / minimum-supported-version enforcement.
- Delta updates, rollback, staged rollout.
- macOS notarization (a **related prerequisite** for a clean install experience —
  tracked separately, see §10).

## 3. User-facing behavior

1. While the client runs, it checks for a newer version at startup (~10s in) and
   every 24h thereafter.
2. If a newer version exists and has not been dismissed, the dashboard shows a banner:

   ```
   Update available — v1.2.0 → v1.3.0
   bug fixes, macOS keychain
   [ Update ]   [ Not now ]
   ```
3. **Update** opens the OS-appropriate signed installer URL in the browser. The user
   runs the installer; the OS validates its signature (Windows SmartScreen / macOS
   Gatekeeper). The reinstall preserves existing config (`~/.wcf/client-config.json`
   and, on Windows, `HKLM\SOFTWARE\WCF`), so org clients keep their tenant/app config.
4. **Not now** dismisses the current latest version; the banner does not reappear
   until an even newer version is published.
5. Dev builds (version `dev` or any value that does not parse as `vMAJOR.MINOR.PATCH`)
   never prompt. Org/selfserve/guest all prompt unless the opt-out is set.

## 4. Architecture

```
release.yml (CI) ──writes──> R2  /latest/version.json   {version, notes, published}
                                  /latest/wcf-client-windows-amd64.msi
                                  /latest/wcf-client-macos-universal

wcf-client process
  ├─ update.go        FetchLatest()  -> parse version.json
  │                   CompareVersions(current, latest)
  │                   DownloadURL(base, GOOS)  (client-constructed, not from manifest)
  │                   UpdateCheckDisabled(cfg)
  ├─ main.go          goroutine: check at +10s, then every 24h -> stores *UpdateInfo
  │                   in proxy.update (atomic.Pointer[UpdateInfo]); skipped if disabled/dev
  └─ dashboard.go     GET  /api/status         -> + update_available/latest_version/
     │                                              update_notes/update_url
     │                POST /api/update-dismiss  -> persists cfg.DismissedVersion
     └─ dashboard.html banner driven by the existing 5s status poll
```

## 5. Component detail

### 5.1 Version manifest (R2 + CI)
- Path: `{WCF_DOWNLOAD_BASE_URL}/version.json` (default base
  `https://pub-c67920f619f145ac98ef05889207899d.r2.dev/latest`, matching the existing
  default in `cmd/aifw-demo/server.go`).
- Schema (minimal):
  ```json
  { "version": "1.3.0", "notes": "short human-readable summary", "published": "2026-06-16" }
  ```
  `notes` is plain text (rendered escaped). `published` is informational only.
- Produced by `.github/workflows/release.yml` **only on tagged releases** — generated
  into the `release/` dir **before** the existing checksum + R2 upload loop (see §10),
  from the release tag and (optionally) the tag message / changelog.
  **Infra change — must be documented in the plan and commit.**

### 5.2 Client check — `cmd/wcf-client/update.go` (new)
```go
type UpdateInfo struct {
    Current     string `json:"current"`        // this build's version
    Latest      string `json:"latest"`         // manifest version
    Notes       string `json:"notes"`
    Available   bool   `json:"available"`       // Latest is newer than Current
    DownloadURL string `json:"download_url"`     // client-constructed for this GOOS
}

// FetchLatest GETs {base}/version.json with a 5s timeout and returns the parsed
// manifest version + notes. base = WCF_DOWNLOAD_BASE_URL or defaultDownloadBase.
func fetchLatestManifest() (version, notes string, err error)

// compareVersions reports whether latest is strictly newer than current.
// Both may carry a leading "v"; only MAJOR.MINOR.PATCH is compared, any suffix
// (e.g. "-2-gabc123", "-dirty") is ignored. If current does not parse, returns
// false (dev builds never prompt).
func compareVersions(current, latest string) (newer bool)

// downloadURL returns the installer URL for the running OS, constructed from base
// (NOT taken from the manifest): windows -> /wcf-client-windows-amd64.msi,
// darwin -> /wcf-client-macos-universal, else "" (Linux/other: the banner shows
// the "update available" text without an Update button — see OQ-1).
func downloadURL(base string) string

// updateCheckDisabled reports whether the user/IT opted out:
//   env WCF_DISABLE_UPDATE_CHECK is set (any non-empty value), OR
//   Windows registry HKLM\SOFTWARE\WCF UpdateCheck == 0 (via applyRegistryConfig), OR
//   cfg flag (see §5.5).
func updateCheckDisabled(cfg *Config) bool

// CheckForUpdate runs the full check and returns *UpdateInfo (Available=false on any
// error or when disabled/dev). Never returns an error to callers — failures are logged.
func CheckForUpdate(cfg *Config) *UpdateInfo
```
- `defaultDownloadBase` constant mirrors `cmd/aifw-demo/server.go`'s default.
- **The fetch MUST bypass the ambient proxy.** The client points `HTTPS_PROXY` at
  itself (and persists it to the registry/launchctl env, which a relaunched process
  inherits), so a default `http.Client`/`http.DefaultTransport` would route the
  `version.json` GET back through the client's own `localhost:8400` listener — the
  self-loop `directTransport` exists to prevent (`proxy.go:294`, used by `enforce.go`).
  `fetchLatestManifest` MUST use a transport with `Proxy: nil` — reuse the existing
  `directTransport`, or a small dedicated `http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5s}`.
- 5s timeout; cap the response body read (e.g. 64KB) to avoid abuse.

### 5.3 Background checker — `main.go` **and the Windows service path**
- After successful startup, if `!updateCheckDisabled(cfg)` and the build is not `dev`:
  launch a goroutine that calls `CheckForUpdate` ~10s after start, then on a 24h
  `time.Ticker`, storing the result in `proxy.update` (`atomic.Pointer[UpdateInfo]`).
- The goroutine exits on the same shutdown signal as the rest of `main`.
- **CRITICAL — the Windows service path must run it too.** `main.go:51`
  `if RunAsService() { return }` returns before `main`'s startup body, and the actual
  service run loop lives in `wcfService.Execute` (`service_windows.go`), which builds
  its *own* `NewProxy`/`NewDashboard`. If the goroutine is only in `main()`, the
  feature is dead for Windows **service** installs — the primary IT-managed org
  deployment (`InstallService` registers `mgr.StartAutomatic`), the very audience the
  opt-out (§5.5) is for. Factor the proxy+dashboard+checker startup into a shared
  helper called by both `main()` and `Execute`, or launch the same checker goroutine
  inside `Execute` wired to the service stop path. (macOS/Linux run in the foreground
  via `main()`, so they are unaffected.)

### 5.4 Dashboard API — `dashboard.go`
- Extend `statusResponse` with:
  ```go
  UpdateAvailable bool   `json:"update_available"`
  LatestVersion   string `json:"latest_version,omitempty"`
  UpdateNotes     string `json:"update_notes,omitempty"`
  UpdateURL       string `json:"update_url,omitempty"`
  ```
  Populated from `proxy.update.Load()`, gated by `Available && Latest != cfg.DismissedVersion`.
- New `POST /api/update-dismiss` with body `{ "version": "1.3.0" }`: sets
  `cfg.DismissedVersion` and `cfg.Save()`. Method-checked, JSON, mirrors existing handlers.
- **Concurrency note:** `handleStatus` reads `cfg.DismissedVersion` on the 5s poll while
  this handler writes it — this joins the **known unlocked Config data race** (deferred
  from the round-2 audit). Low-stakes (a rare string write), but the implementation
  should either route both through the eventual config lock or, minimally, store the
  dismissed version in an `atomic.Value`/guarded field rather than a bare struct field.

### 5.5 Config — `config.go`
- Add `DismissedVersion string \`json:"dismissed_version"\``.
- Opt-out resolution order (any true ⇒ disabled): `os.Getenv("WCF_DISABLE_UPDATE_CHECK") != ""`;
  Windows registry `UpdateCheck=0` applied into a cfg field by the existing
  `applyRegistryConfig` (Windows) — add `UpdateCheckDisabled bool` cfg field set from
  the registry; no-op on macOS/Linux.

### 5.6 Dashboard UI — `dashboard.html`
- A dismissible banner at the top of `viewDashboard`, hidden by default
  (`id="updateBanner"`).
- The existing `fetchStatus()` (5s poll) shows it when `s.update_available` is true,
  filling `latest_version`, escaped `update_notes`, and wiring **Update** to
  `window.open(s.update_url)` (only if non-empty) and **Not now** to
  `POST /api/update-dismiss {version: s.latest_version}` then hide.
- `update_notes` rendered via `textContent`/`esc()` — never `innerHTML` of raw notes.

## 6. Data flow & state
- Source of truth for "is an update available": the background checker's
  `*UpdateInfo`, recomputed each cycle.
- Dismissal persisted in `client-config.json` (`dismissed_version`); a newer release
  (latest != dismissed) re-shows the banner automatically.
- No server-side state; the gateway is not involved (manifest is on R2).

## 7. Security considerations
- The manifest is fetched over **HTTPS** from our R2 bucket and only drives **display**
  plus opening a **client-constructed** URL — the client never opens a URL taken from
  the manifest, so a tampered manifest cannot redirect the user to an attacker binary.
- The client does **not** download or execute anything; trust in the installer is the
  OS code-signature check (Windows Azure-signed; macOS **not notarized yet** — Gatekeeper
  will warn, see §10).
- `update_notes` is escaped in the DOM (no XSS from a tampered manifest).
- The opt-out is checked **before** any network call (privacy / enterprise control).
- Worst case of a spoofed manifest: a misleading "update available" banner whose button
  opens our own (correct) download URL — low impact, no code path to execution.

## 8. Error handling
- Any failure (network, parse, timeout) ⇒ `Available=false`, logged at debug/info, no
  banner, no user-visible error. The check simply retries next cycle.
- A malformed/empty `version` in the manifest ⇒ treated as not-newer (no prompt).

## 9. Testing
- **Unit (`update_test.go`):**
  - `compareVersions`: newer, older, equal; leading `v` on either side; suffixes
    (`-2-gabc`, `-dirty`, prerelease); `dev`/garbage current ⇒ false.
  - `downloadURL`: windows/darwin mapping; other GOOS fallback.
  - Dismiss gating: `Available && Latest != DismissedVersion`.
  - Manifest JSON parse (valid, missing fields, garbage).
- **Manual:** point `WCF_DOWNLOAD_BASE_URL` at a local fixture serving a `version.json`
  with a higher version; confirm the banner appears, **Update** opens the URL, **Not now**
  persists and suppresses, and a bumped version re-shows it.
- No regression to existing `go test -race ./cmd/wcf-client` and win/mac/linux builds.

## 10. Infra / ops changes (call out in plan & commits)
- `release.yml`: generate `release/version.json` **right after the Flatten step and
  before the existing `Checksums` + R2 upload loop**, so the existing
  `for file in release/*` loop uploads it (to both `latest/` and `TAG/`) and includes
  it in `checksums.txt`. Do NOT add a separate post-upload `aws s3 cp`.
- **The manifest write MUST be tag-gated.** `release.yml` triggers on `push: branches:[main]`
  too, and non-tag builds compute a synthetic `VER=1.0.<commit-count>` (e.g. `1.0.347`)
  which `compareVersions` parses as a real release — every `main` push would otherwise
  overwrite `/latest/version.json` and prompt real users to "update" to a dev build.
  Generate/publish `version.json` only when `startsWith(github.ref, 'refs/tags/')`
  (mirroring the GitHub Release step). The client treats a missing manifest as
  "no update", so gating is safe.
- New env var `WCF_DISABLE_UPDATE_CHECK` and Windows registry value
  `HKLM\SOFTWARE\WCF\UpdateCheck` (0 = disabled) — document.
- **macOS install reality (must fix for the Mac path to work, not just "future"):**
  the macOS release artifact `wcf-client-macos-universal` is an **unsigned,
  un-notarized raw `lipo` binary** (the codesign/notarytool steps in `release.yml` are
  commented out) — there is **no `.pkg`/`.dmg` installer**. Opening it in a browser
  downloads a quarantined, non-installer executable that Gatekeeper blocks, so the
  **Update** button does not deliver a usable update on macOS today. Either (a) add a
  signed+notarized `.pkg`/`.dmg` to the release and point the macOS download at it, or
  (b) point the macOS **Update** button at an install/instructions page instead of the
  raw binary. This is a prerequisite for the macOS half of the feature, tracked
  alongside (see OQ-3).

## 11. Open questions & risks
- **OQ-1:** For non-Windows/non-macOS (Linux) clients, should **Update** link to a
  generic downloads page, the linux artifact, or hide the button? Default: hide the
  button (still show the "update available" text). Low priority.
- **OQ-2:** Should `notes` support a short URL to a full changelog? Default: plain text
  only for v1.
- **OQ-3 (blocking for macOS):** macOS has no signed installer — does the macOS
  **Update** button link to a real signed `.pkg`/`.dmg` (requires adding it to the
  release) or to an install/instructions page? Must be resolved before the macOS half
  ships (see §10). Windows can ship first.
- **RISK-1 (verify during implementation):** Windows MSI is a `MajorUpgrade` with
  `RemoveExistingProducts` (`deployments/msi/wcf-client.wxs`). Confirm that an org
  client reinstalling the **public** `.msi` retains its tenant/app config — config in
  `%APPDATA%\WCF\client-config.json` should persist (MSI doesn't manage user AppData),
  but verify any registry-sourced config under `HKLM\SOFTWARE\WCF` is not removed by
  the upgrade. If config can be lost, default org to suppress or document the caveat.

## 12. File-by-file change list
- `cmd/wcf-client/update.go` — new: manifest fetch, compare, URL, opt-out, `CheckForUpdate`.
- `cmd/wcf-client/update_test.go` — new: unit tests.
- `cmd/wcf-client/main.go` — background checker goroutine; skip on dev/disabled.
- `cmd/wcf-client/service_windows.go` — run the same checker inside `wcfService.Execute`
  (or via the shared startup helper) so Windows **service** installs get it too.
- `cmd/wcf-client/proxy.go` — add `update atomic.Pointer[UpdateInfo]` + `Update()/SetUpdate()` accessors (same pattern as the `enforcer` field).
- `cmd/wcf-client/dashboard.go` — `statusResponse` fields; `handleUpdateDismiss`; route.
- `cmd/wcf-client/config.go` — `DismissedVersion`, `UpdateCheckDisabled` fields.
- `cmd/wcf-client/service_windows.go` — read `UpdateCheck` registry value in `applyRegistryConfig`.
- `cmd/wcf-client/dashboard.html` — update banner + wiring in `fetchStatus`.
- `.github/workflows/release.yml` — publish `version.json` to R2.
