# WCF Client Update Notifications — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The WCF Client detects a newer release (from a static R2 `version.json`), and the dashboard shows a dismissible "Update available" banner whose **Update** button opens the official signed installer — no self-modification.

**Architecture:** A small `update.go` does the manifest fetch (via the proxy-bypassing `directTransport`), semver compare, OS download-URL, and opt-out. A background goroutine — started from BOTH `main()` and the Windows-service `Execute` path — stores an `*UpdateInfo` in an `atomic.Pointer` on the proxy. The dashboard's existing 5s `/api/status` poll surfaces it as a banner; `/api/update-dismiss` persists the dismissed version. CI publishes the manifest only on tagged releases.

**Tech Stack:** Go (stdlib `net/http`, `encoding/json`, `sync/atomic`), the existing embedded dashboard HTML/JS, GitHub Actions + Cloudflare R2.

**Spec:** `docs/superpowers/specs/2026-06-16-wcf-client-update-notifications-design.md`

**Working directory for all commands:** `/home/walter/walter/ai-firewall`

---

## File map

- **Create** `cmd/wcf-client/update.go` — `UpdateInfo`, semver compare, download-URL, manifest fetch (directTransport), opt-out, `CheckForUpdate`, `startUpdateChecker`.
- **Create** `cmd/wcf-client/update_test.go` — unit tests for the pure logic + fetch.
- **Modify** `cmd/wcf-client/config.go` — `DismissedVersion`, `UpdateCheckDisabled` fields + guarded accessors.
- **Modify** `cmd/wcf-client/proxy.go` — `update atomic.Pointer[UpdateInfo]` + `Update()/SetUpdate()`.
- **Modify** `cmd/wcf-client/main.go` — call `startUpdateChecker` before the shutdown select.
- **Modify** `cmd/wcf-client/service_windows.go` — call `startUpdateChecker` in `Execute`; read `UpdateCheck` registry value in `applyRegistryConfig`.
- **Modify** `cmd/wcf-client/dashboard.go` — `statusResponse` fields, populate, `handleUpdateDismiss`, route.
- **Modify** `cmd/wcf-client/dashboard.html` — update banner + `fetchStatus` wiring.
- **Modify** `.github/workflows/release.yml` — write `version.json` (tag-gated, before checksums/upload).

---

## Task 1: Pure version logic (`update.go` core + tests)

**Files:**
- Create: `cmd/wcf-client/update.go`
- Test: `cmd/wcf-client/update_test.go`

- [ ] **Step 1: Write the failing tests**

Create `cmd/wcf-client/update_test.go`:
```go
package main

import "testing"

func TestParseSemver(t *testing.T) {
	cases := []struct {
		in               string
		maj, min, pat    int
		ok               bool
	}{
		{"v1.2.3", 1, 2, 3, true},
		{"1.2.3", 1, 2, 3, true},
		{"v1.0.5-131-gabc123", 1, 0, 5, true},
		{"1.2.3+build", 1, 2, 3, true},
		{"dev", 0, 0, 0, false},
		{"375adea", 0, 0, 0, false},
		{"1.2", 0, 0, 0, false},
		{"", 0, 0, 0, false},
	}
	for _, c := range cases {
		maj, min, pat, ok := parseSemver(c.in)
		if ok != c.ok || (ok && (maj != c.maj || min != c.min || pat != c.pat)) {
			t.Errorf("parseSemver(%q) = %d.%d.%d ok=%v, want %d.%d.%d ok=%v",
				c.in, maj, min, pat, ok, c.maj, c.min, c.pat, c.ok)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		current, latest string
		newer           bool
	}{
		{"v1.2.3", "1.2.4", true},
		{"1.2.3", "1.3.0", true},
		{"1.2.3", "2.0.0", true},
		{"1.2.3", "1.2.3", false},
		{"1.3.0", "1.2.9", false},   // latest older
		{"v1.0.5-131-gabc", "1.0.5", false}, // dev build ahead of tag, same base
		{"v1.0.5-131-gabc", "1.0.6", true},
		{"dev", "1.2.3", false},     // dev never prompts
		{"1.2.3", "garbage", false}, // unparseable latest
	}
	for _, c := range cases {
		if got := compareVersions(c.current, c.latest); got != c.newer {
			t.Errorf("compareVersions(%q,%q)=%v want %v", c.current, c.latest, got, c.newer)
		}
	}
}

func TestDownloadURLFor(t *testing.T) {
	base := "https://r2.example/latest"
	if got := downloadURLFor(base, "windows"); got != base+"/wcf-client-windows-amd64.msi" {
		t.Errorf("windows: %q", got)
	}
	if got := downloadURLFor(base, "darwin"); got != base+"/wcf-client-macos-universal" {
		t.Errorf("darwin: %q", got)
	}
	if got := downloadURLFor(base+"/", "windows"); got != base+"/wcf-client-windows-amd64.msi" {
		t.Errorf("trailing slash not trimmed: %q", got)
	}
	if got := downloadURLFor(base, "linux"); got != "" {
		t.Errorf("linux should be empty, got %q", got)
	}
}

func TestParseManifest(t *testing.T) {
	v, n, err := parseManifest([]byte(`{"version":"1.3.0","notes":"hi"}`))
	if err != nil || v != "1.3.0" || n != "hi" {
		t.Fatalf("valid: v=%q n=%q err=%v", v, n, err)
	}
	if _, _, err := parseManifest([]byte(`not json`)); err == nil {
		t.Fatal("garbage should error")
	}
	v2, _, err := parseManifest([]byte(`{}`))
	if err != nil || v2 != "" {
		t.Fatalf("missing fields: v=%q err=%v", v2, err)
	}
}
```

- [ ] **Step 2: Run tests to verify they fail (undefined symbols)**

Run: `go test ./cmd/wcf-client/ -run 'TestParseSemver|TestCompareVersions|TestDownloadURLFor|TestParseManifest' 2>&1 | head`
Expected: FAIL — `undefined: parseSemver`, `compareVersions`, `downloadURLFor`, `parseManifest`.

- [ ] **Step 3: Write the implementation**

Create `cmd/wcf-client/update.go`:
```go
// update.go — checks for a newer client release and exposes it to the dashboard.
// Notify-only: the client never downloads or modifies itself.
package main

import (
	"encoding/json"
	"runtime"
	"strconv"
	"strings"
)

// UpdateInfo is the result of an update check, surfaced via /api/status.
type UpdateInfo struct {
	Current     string `json:"current"`
	Latest      string `json:"latest"`
	Notes       string `json:"notes"`
	Available   bool   `json:"available"`
	DownloadURL string `json:"download_url"`
}

// parseSemver extracts MAJOR.MINOR.PATCH from "v1.2.3", "1.2.3", or
// "v1.2.3-131-gabc". Returns ok=false for anything that is not a numeric triple
// (e.g. "dev", a bare commit sha) — those never trigger an update prompt.
func parseSemver(v string) (major, minor, patch int, ok bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	var nums [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0, 0, 0, false
		}
		nums[i] = n
	}
	return nums[0], nums[1], nums[2], true
}

// compareVersions reports whether latest is strictly newer than current. Only the
// MAJOR.MINOR.PATCH triple is compared; suffixes are ignored. An unparseable
// current (dev build) returns false.
func compareVersions(current, latest string) bool {
	cMaj, cMin, cPat, ok1 := parseSemver(current)
	lMaj, lMin, lPat, ok2 := parseSemver(latest)
	if !ok1 || !ok2 {
		return false
	}
	if lMaj != cMaj {
		return lMaj > cMaj
	}
	if lMin != cMin {
		return lMin > cMin
	}
	return lPat > cPat
}

// downloadURLFor returns the installer URL for goos, constructed from base (NOT
// taken from the manifest). Empty for unsupported OSes (the banner shows without
// an Update button).
func downloadURLFor(base, goos string) string {
	base = strings.TrimRight(base, "/")
	switch goos {
	case "windows":
		return base + "/wcf-client-windows-amd64.msi"
	case "darwin":
		return base + "/wcf-client-macos-universal"
	default:
		return ""
	}
}

func downloadURL(base string) string { return downloadURLFor(base, runtime.GOOS) }

// parseManifest parses the version.json body. Missing fields yield empty strings
// (treated as "no update"); invalid JSON yields an error.
func parseManifest(data []byte) (version, notes string, err error) {
	var m struct {
		Version string `json:"version"`
		Notes   string `json:"notes"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return "", "", err
	}
	return m.Version, m.Notes, nil
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./cmd/wcf-client/ -run 'TestParseSemver|TestCompareVersions|TestDownloadURLFor|TestParseManifest' -v 2>&1 | tail -15`
Expected: PASS (all four).

- [ ] **Step 5: Commit**

```bash
git add cmd/wcf-client/update.go cmd/wcf-client/update_test.go
git commit -m "feat(wcf-client): version compare, download-url, manifest parse for update check"
```

---

## Task 2: Config fields + guarded dismiss accessors (`config.go`)

**Files:**
- Modify: `cmd/wcf-client/config.go`

- [ ] **Step 1: Add the fields**

In `cmd/wcf-client/config.go`, inside the `Config` struct (after `Email`), add:
```go
	DismissedVersion string `json:"dismissed_version"`
	// UpdateCheckDisabled is derived at runtime from env/registry, not persisted.
	UpdateCheckDisabled bool `json:"-"`
```

- [ ] **Step 2: Add guarded accessors (address the known Config data race for this field)**

At the end of `cmd/wcf-client/config.go`, add:
```go
// DismissedVer returns the last update version the user dismissed. Guarded by mu
// so the 5s status poll and the dismiss handler don't race on this field.
func (c *Config) DismissedVer() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.DismissedVersion
}

// SetDismissedVer records the dismissed version. Caller persists via Save().
func (c *Config) SetDismissedVer(v string) {
	c.mu.Lock()
	c.DismissedVersion = v
	c.mu.Unlock()
}
```
Note: `Save()` locks `mu` to marshal; `SetDismissedVer` locks, sets, and unlocks BEFORE the caller calls `Save()` — no nested lock, no deadlock.

- [ ] **Step 3: Verify it compiles**

Run: `go build ./cmd/wcf-client/ 2>&1 | head; echo done`
Expected: clean build (no output before `done`). At this point `update.go` contains only the Task 1 pure logic, so adding these config fields/accessors compiles cleanly.

- [ ] **Step 4: Commit**

```bash
git add cmd/wcf-client/config.go
git commit -m "feat(wcf-client): config DismissedVersion + UpdateCheckDisabled with guarded accessors"
```

---

## Task 3: Proxy update holder (`proxy.go`)

**Files:**
- Modify: `cmd/wcf-client/proxy.go`

- [ ] **Step 1: Add the field + accessors (mirror the existing `enforcer` pattern)**

In `cmd/wcf-client/proxy.go`, in the `Proxy` struct, after the `enforcer atomic.Pointer[PolicyEnforcer]` line, add:
```go
	update atomic.Pointer[UpdateInfo] // latest update-check result; nil until first check
```
Then, right after the existing `Enforcer()`/`SetEnforcer()` methods, add:
```go
// Update returns the latest update-check result, or nil. Safe for concurrent use.
func (p *Proxy) Update() *UpdateInfo { return p.update.Load() }

// SetUpdate publishes the latest update-check result for concurrent readers.
func (p *Proxy) SetUpdate(u *UpdateInfo) { p.update.Store(u) }
```
(`sync/atomic` is already imported in `proxy.go`.)

- [ ] **Step 2: Verify it compiles**

Run: `go build ./cmd/wcf-client/ 2>&1 | head; echo done`
Expected: clean build (no output before `done`). `UpdateInfo` (Task 1) and the config (Task 2) exist; the fetch/checker that uses `SetUpdate` is added in Task 4.

- [ ] **Step 3: Run the package tests**

Run: `go test ./cmd/wcf-client/ 2>&1 | tail -3`
Expected: `ok` (Task 1 tests pass).

- [ ] **Step 4: Commit**

```bash
git add cmd/wcf-client/proxy.go
git commit -m "feat(wcf-client): Proxy.update atomic holder + Update/SetUpdate accessors"
```

---

## Task 4: Manifest fetch, opt-out, CheckForUpdate, checker (`update.go`)

> Uses `Config.UpdateCheckDisabled` (Task 2) and `Proxy.SetUpdate` (Task 3), added above.

**Files:**
- Modify: `cmd/wcf-client/update.go`
- Test: `cmd/wcf-client/update_test.go`

- [ ] **Step 1: Write the failing tests**

Append to `cmd/wcf-client/update_test.go`:
```go
import (
	"net/http"
	"net/http/httptest"
)

func TestFetchLatestManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version.json" {
			_, _ = w.Write([]byte(`{"version":"9.9.9","notes":"new"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	v, n, err := fetchLatestManifest(srv.URL)
	if err != nil || v != "9.9.9" || n != "new" {
		t.Fatalf("v=%q n=%q err=%v", v, n, err)
	}

	if _, _, err := fetchLatestManifest(srv.URL + "/missing-base"); err == nil {
		t.Fatal("non-200 should error")
	}
}

func TestUpdateCheckDisabled(t *testing.T) {
	cfg := &Config{}
	if updateCheckDisabled(cfg) {
		t.Fatal("default should be enabled")
	}
	cfg.UpdateCheckDisabled = true
	if !updateCheckDisabled(cfg) {
		t.Fatal("cfg flag should disable")
	}
	cfg.UpdateCheckDisabled = false
	t.Setenv("WCF_DISABLE_UPDATE_CHECK", "1")
	if !updateCheckDisabled(cfg) {
		t.Fatal("env should disable")
	}
}
```
Note: the existing top-of-file `import` block in `update_test.go` (from Task 1) must be merged with these imports — put `"net/http"`, `"net/http/httptest"`, and `"testing"` in one block.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test ./cmd/wcf-client/ -run 'TestFetchLatestManifest|TestUpdateCheckDisabled' 2>&1 | head`
Expected: FAIL — `undefined: fetchLatestManifest`, `updateCheckDisabled`.

- [ ] **Step 3: Write the implementation**

Append to `cmd/wcf-client/update.go` (and add `"fmt"`, `"io"`, `"log/slog"`, `"net/http"`, `"os"`, `"time"` to its import block):
```go
// defaultDownloadBase mirrors cmd/aifw-demo/server.go's WCF_DOWNLOAD_BASE_URL default.
const defaultDownloadBase = "https://pub-c67920f619f145ac98ef05889207899d.r2.dev/latest"

func downloadBase() string {
	if b := os.Getenv("WCF_DOWNLOAD_BASE_URL"); b != "" {
		return strings.TrimRight(b, "/")
	}
	return defaultDownloadBase
}

// fetchLatestManifest GETs {base}/version.json. It uses directTransport (Proxy: nil)
// so the request is NOT routed through the client's own system proxy (HTTPS_PROXY
// points at us) — the same reason enforce.go uses directTransport.
func fetchLatestManifest(base string) (version, notes string, err error) {
	client := &http.Client{Transport: directTransport, Timeout: 5 * time.Second}
	resp, err := client.Get(strings.TrimRight(base, "/") + "/version.json")
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("manifest status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", "", err
	}
	return parseManifest(data)
}

// updateCheckDisabled reports whether the user/IT opted out of update checks.
func updateCheckDisabled(cfg *Config) bool {
	if os.Getenv("WCF_DISABLE_UPDATE_CHECK") != "" {
		return true
	}
	return cfg.UpdateCheckDisabled
}

// CheckForUpdate performs one check. It never errors to the caller — failures and
// the disabled/dev cases return an UpdateInfo with Available=false.
func CheckForUpdate(cfg *Config) *UpdateInfo {
	info := &UpdateInfo{Current: version}
	if updateCheckDisabled(cfg) || version == "dev" {
		return info
	}
	base := downloadBase()
	latest, notes, err := fetchLatestManifest(base)
	if err != nil {
		slog.Debug("update_check_failed", "err", err)
		return info
	}
	info.Latest = latest
	info.Notes = notes
	info.Available = compareVersions(version, latest)
	if info.Available {
		info.DownloadURL = downloadURL(base)
	}
	return info
}

// startUpdateChecker launches the background checker: first run ~10s after start,
// then every 24h, storing the result on the proxy. No-op for dev builds or when
// opted out. The goroutine exits when stop is closed.
func startUpdateChecker(cfg *Config, p *Proxy, stop <-chan struct{}) {
	if version == "dev" || updateCheckDisabled(cfg) {
		slog.Info("update_check_disabled")
		return
	}
	go func() {
		t := time.NewTimer(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				p.SetUpdate(CheckForUpdate(cfg))
				t.Reset(24 * time.Hour)
			}
		}
	}()
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./cmd/wcf-client/ -run 'TestFetchLatestManifest|TestUpdateCheckDisabled' -v 2>&1 | tail`
Expected: PASS. (Tasks 2–3 already added `Config.UpdateCheckDisabled` and `Proxy.SetUpdate`, so the package compiles and all of Tasks 1–4's tests are green.)

- [ ] **Step 5: Commit**

```bash
git add cmd/wcf-client/update.go cmd/wcf-client/update_test.go
git commit -m "feat(wcf-client): manifest fetch via directTransport, opt-out, CheckForUpdate, checker"
```

---

## Task 5: Wire the checker into startup (`main.go` + `service_windows.go`)

**Files:**
- Modify: `cmd/wcf-client/main.go`
- Modify: `cmd/wcf-client/service_windows.go`

- [ ] **Step 1: Start the checker in `main()`**

In `cmd/wcf-client/main.go`, find the final `select` that waits for shutdown (the block with `case <-ctx.Done():`). Immediately BEFORE that `select`, add:
```go
	// Background update check (no-op for dev builds / when opted out).
	startUpdateChecker(cfg, proxy, ctx.Done())
```

- [ ] **Step 2: Start the checker in the Windows service path**

In `cmd/wcf-client/service_windows.go`, in `wcfService.Execute`, after `dash := NewDashboard(cfg, proxy)` and before the `for { select { ... } }` request loop, add:
```go
	// Update checker, tied to service stop.
	updStop := make(chan struct{})
	defer close(updStop)
	startUpdateChecker(cfg, proxy, updStop)
```

- [ ] **Step 3: Read the opt-out registry value (Windows)**

In `cmd/wcf-client/service_windows.go`, in `applyRegistryConfig`, after the `AppID` read block, add:
```go
	if v, _, err := k.GetIntegerValue("UpdateCheck"); err == nil && v == 0 {
		cfg.UpdateCheckDisabled = true
	}
```

- [ ] **Step 4: Verify all platforms build**

Run:
```bash
for os in windows darwin linux; do GOOS=$os GOARCH=amd64 go build -trimpath -o /dev/null ./cmd/wcf-client 2>&1 | head -3 && echo "$os OK"; done
```
Expected: `windows OK`, `darwin OK`, `linux OK`.

- [ ] **Step 5: Commit**

```bash
git add cmd/wcf-client/main.go cmd/wcf-client/service_windows.go
git commit -m "feat(wcf-client): run update checker from main and the Windows service path; registry opt-out"
```

---

## Task 6: Dashboard API (`dashboard.go`)

**Files:**
- Modify: `cmd/wcf-client/dashboard.go`

- [ ] **Step 1: Add fields to `statusResponse`**

In `cmd/wcf-client/dashboard.go`, in the `statusResponse` struct (after `ActivePolicies`), add:
```go
	UpdateAvailable bool   `json:"update_available"`
	LatestVersion   string `json:"latest_version,omitempty"`
	UpdateNotes     string `json:"update_notes,omitempty"`
	UpdateURL       string `json:"update_url,omitempty"`
```

- [ ] **Step 2: Populate them in `handleStatus`**

In `handleStatus`, after `resp` is built and before it is encoded, add:
```go
	if u := d.proxy.Update(); u != nil && u.Available && u.Latest != d.cfg.DismissedVer() {
		resp.UpdateAvailable = true
		resp.LatestVersion = u.Latest
		resp.UpdateNotes = u.Notes
		resp.UpdateURL = u.DownloadURL
	}
```

- [ ] **Step 3: Add the dismiss handler**

Add this method to `cmd/wcf-client/dashboard.go` (near the other handlers):
```go
// handleUpdateDismiss records the update version the user dismissed so the banner
// stops showing until a newer version is published.
func (d *Dashboard) handleUpdateDismiss(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var body struct {
		Version string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	d.cfg.SetDismissedVer(body.Version)
	if err := d.cfg.Save(); err != nil {
		writeErr(w, 500, "failed to save config: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}
```

- [ ] **Step 4: Register the route**

In `NewDashboard`, next to the other `mux.HandleFunc` lines, add:
```go
	mux.HandleFunc("/api/update-dismiss", d.handleUpdateDismiss)
```

- [ ] **Step 5: Verify build + tests + race**

Run: `go build ./cmd/wcf-client/ && go test -race ./cmd/wcf-client/ 2>&1 | tail -2`
Expected: build clean, tests `ok`.

- [ ] **Step 6: Commit**

```bash
git add cmd/wcf-client/dashboard.go
git commit -m "feat(wcf-client): expose update status on /api/status; add /api/update-dismiss"
```

---

## Task 7: Dashboard banner (`dashboard.html`)

**Files:**
- Modify: `cmd/wcf-client/dashboard.html`

- [ ] **Step 1: Add the banner markup**

In `cmd/wcf-client/dashboard.html`, near the top of the `viewDashboard` container (just inside it, before the header), add:
```html
  <div id="updateBanner" class="card section hidden" style="border-left:3px solid var(--accent);display:flex;align-items:center;gap:12px;justify-content:space-between;">
    <span id="updateText" style="font-size:13px;"></span>
    <span style="display:flex;gap:8px;flex-shrink:0;">
      <button class="btn btn-primary btn-sm" id="updateBtn" onclick="doUpdate()">Update</button>
      <button class="btn btn-sm" onclick="dismissUpdate()">Not now</button>
    </span>
  </div>
```
(Use the existing `card`/`section`/`btn` classes already in this file; if `--accent` is not defined, use an existing accent variable from the `:root` block.)

- [ ] **Step 2: Wire it into the existing `fetchStatus`**

In the `fetchStatus` function, after `currentState = s;` (where the polled status is stored), add:
```js
    updateUpdateBanner(s);
```
Then add these functions in the `<script>` block:
```js
function updateUpdateBanner(s) {
  var b = document.getElementById('updateBanner');
  if (!s.update_available) { b.classList.add('hidden'); return; }
  document.getElementById('updateText').textContent =
    'Update available — ' + s.version + ' → ' + s.latest_version +
    (s.update_notes ? ' · ' + s.update_notes : '');
  b.dataset.url = s.update_url || '';
  b.dataset.version = s.latest_version || '';
  document.getElementById('updateBtn').style.display = s.update_url ? '' : 'none';
  b.classList.remove('hidden');
}
function doUpdate() {
  var url = document.getElementById('updateBanner').dataset.url;
  if (url) window.open(url, '_blank');
}
async function dismissUpdate() {
  var b = document.getElementById('updateBanner');
  await postJSON('/api/update-dismiss', { version: b.dataset.version });
  b.classList.add('hidden');
}
```
Note: `update_notes` is set via `textContent` (never `innerHTML`) — no XSS from a tampered manifest. `postJSON` and `currentState` already exist in this file.

- [ ] **Step 3: Verify the binary embeds + builds (the HTML is //go:embed'd)**

Run: `go build ./cmd/wcf-client/ && echo BUILD_OK`
Expected: `BUILD_OK`.

- [ ] **Step 4: Manual smoke test (Linux, local fixture)**

```bash
# fixture manifest advertising a high version
mkdir -p /tmp/upd/latest && printf '{"version":"99.9.9","notes":"test notes"}' > /tmp/upd/latest/version.json
( cd /tmp/upd && python3 -m http.server 7799 >/tmp/upd.log 2>&1 & )
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-X main.version=v1.0.0" -o /tmp/wcfu ./cmd/wcf-client
HOME=/tmp/wcfu-home WCF_DOWNLOAD_BASE_URL=http://localhost:7799/latest /tmp/wcfu --mode guest --dashboard localhost:8401 --listen localhost:8400 &
sleep 12   # checker fires at ~10s
curl -s http://localhost:8401/api/status | python3 -c 'import sys,json;d=json.load(sys.stdin);print("update_available=",d["update_available"],"latest=",d.get("latest_version"))'
```
Expected: `update_available= True latest= 99.9.9`. (Then kill the client + python server.)

- [ ] **Step 5: Commit**

```bash
git add cmd/wcf-client/dashboard.html
git commit -m "feat(wcf-client): dashboard update-available banner"
```

---

## Task 8: Publish the manifest in CI (`release.yml`)

**Files:**
- Modify: `.github/workflows/release.yml`

- [ ] **Step 1: Add a tag-gated manifest step before Checksums**

In `.github/workflows/release.yml`, in the `release` job, immediately AFTER the Flatten step (the `cp artifacts/... release/...` block) and BEFORE the `Checksums` step, add:
```yaml
      - name: Write version manifest (tagged releases only)
        if: startsWith(github.ref, 'refs/tags/')
        working-directory: release
        run: |
          python3 - "${{ steps.ver.outputs.VER }}" > version.json <<'PY'
          import datetime, json, sys
          print(json.dumps({
              "version": sys.argv[1],
              "notes": "See the release notes for details.",
              "published": datetime.date.today().isoformat(),
          }))
          PY
```
This places `version.json` in `release/` so the existing `Checksums` step (`sha256sum *`) covers it and the existing `Upload to Cloudflare R2` loop (`for file in release/*`) uploads it to `latest/` and `${TAG}/`. Because the step is gated on `refs/tags/`, non-tag `main` pushes never create `version.json`, so the upload loop never overwrites `/latest/version.json` with a synthetic `1.0.<N>` build — `/latest/version.json` only ever reflects a tagged release.

- [ ] **Step 2: Validate the YAML and the JSON generator locally**

Run:
```bash
python3 -c "import yaml,sys; yaml.safe_load(open('.github/workflows/release.yml')); print('YAML OK')"
python3 - "v1.3.0" <<'PY'
import datetime, json, sys
print(json.dumps({"version": sys.argv[1], "notes":"See the release notes for details.","published": datetime.date.today().isoformat()}))
PY
```
Expected: `YAML OK` then a valid one-line JSON object with `"version": "v1.3.0"`.

- [ ] **Step 3: Commit**

```bash
git add .github/workflows/release.yml
git commit -m "ci(release): publish tag-gated version.json manifest to R2 for client update checks"
```

---

## Task 9: Final verification

**Files:** none (verification only)

- [ ] **Step 1: Full build matrix**

Run:
```bash
for os in windows darwin linux; do GOOS=$os GOARCH=amd64 go build -trimpath -o /dev/null ./cmd/wcf-client 2>&1 | head -3 && echo "$os OK"; done
GOOS=darwin go vet ./cmd/wcf-client/ && echo "darwin vet OK"
go vet ./cmd/wcf-client/ && echo "linux vet OK"
```
Expected: all `OK`.

- [ ] **Step 2: Tests with race detector**

Run: `go test -race ./cmd/wcf-client/ 2>&1 | tail -2`
Expected: `ok`.

- [ ] **Step 3: Confirm opt-out path works**

Run:
```bash
HOME=/tmp/wcfu-home2 WCF_DISABLE_UPDATE_CHECK=1 WCF_DOWNLOAD_BASE_URL=http://localhost:1/latest \
  go run -ldflags "-X main.version=v1.0.0" ./cmd/wcf-client --version
```
Expected: prints `wcf-client v1.0.0` and exits (the `--version` flag path); the point is the build links with the ldflag. (Full opt-out behavior is covered by `TestUpdateCheckDisabled`.)

- [ ] **Step 4: Final commit (if any verification fixes were needed)**

```bash
git add -A && git commit -m "test(wcf-client): verify update-notifications build/test matrix green" || echo "nothing to commit"
```

---

## Notes for the implementer

- **OQ-3 (macOS) is NOT resolved here.** `downloadURLFor` returns the existing
  `wcf-client-macos-universal` raw binary for darwin. Until a signed `.pkg`/`.dmg`
  exists (or the macOS button is pointed at an install page), the macOS **Update**
  download is Gatekeeper-blocked. The Windows path is fully functional. When OQ-3 is
  decided, change only `downloadURLFor`'s `darwin` case (and add the artifact in CI).
- **RISK-1:** before promoting org clients to receive the prompt by default, verify a
  public-MSI `MajorUpgrade` preserves `%APPDATA%\WCF\client-config.json` (and any
  `HKLM\SOFTWARE\WCF` config) so an org client doesn't lose tenant/app config.
- The feature is **inert until a tagged release publishes `/latest/version.json`** and
  the running client is built from a real semver tag (not `dev`/a bare sha).
