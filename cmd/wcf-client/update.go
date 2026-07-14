// update.go — checks for a newer client release and exposes it to the dashboard.
// Notify-only: the client never downloads or modifies itself.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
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

// downloadURLFor returns an immutable installer URL derived from the validated
// semver in the release manifest. Empty means the banner must not offer a link.
func downloadURLFor(base, goos, releaseVersion string) string {
	major, minor, patch, ok := parseSemver(releaseVersion)
	if !ok || major < 0 || minor < 0 || patch < 0 {
		return ""
	}
	canonical := fmt.Sprintf("%d.%d.%d", major, minor, patch)
	trimmedVersion := strings.TrimSpace(releaseVersion)
	if trimmedVersion != canonical && trimmedVersion != "v"+canonical {
		return ""
	}
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || u.Host == "" || !strings.HasSuffix(u.Path, "/latest") {
		return ""
	}
	u.Path = strings.TrimSuffix(u.Path, "/latest") + "/v" + canonical
	u.RawPath = ""
	immutableBase := strings.TrimRight(u.String(), "/")
	switch goos {
	case "windows":
		return immutableBase + "/wcf-client-windows-amd64.msi"
	case "darwin":
		return immutableBase + "/wcf-client-macos-universal"
	default:
		return ""
	}
}

func downloadURL(base, releaseVersion string) string {
	return downloadURLFor(base, runtime.GOOS, releaseVersion)
}

// defaultDownloadBase mirrors cmd/aifw-demo/server.go's WCF_DOWNLOAD_BASE_URL default.
const defaultDownloadBase = "https://pub-c67920f619f145ac98ef05889207899d.r2.dev/latest"

func downloadBase() (string, error) {
	if b := os.Getenv("WCF_DOWNLOAD_BASE_URL"); b != "" {
		return normalizeRemoteDownloadBase(b)
	}
	return normalizeRemoteDownloadBase(defaultDownloadBase)
}

// fetchLatestManifest GETs {base}/version.json. It uses directTransport (Proxy: nil)
// so the request is NOT routed through the client's own system proxy (HTTPS_PROXY
// points at us) — the same reason enforce.go uses directTransport.
func fetchLatestManifest(base string) (version, notes string, err error) {
	base, err = normalizeRemoteDownloadBase(base)
	if err != nil {
		return "", "", err
	}
	client := remoteGatewayHTTPClient(5 * time.Second)
	client.Transport = directTransport
	resp, err := client.Get(base + "/version.json")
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
	return cfg.UpdateChecksDisabled()
}

// CheckForUpdate performs one check. It never errors to the caller — failures and
// the disabled/dev cases return an UpdateInfo with Available=false.
func CheckForUpdate(cfg *Config) *UpdateInfo {
	info := &UpdateInfo{Current: version}
	if updateCheckDisabled(cfg) || version == "dev" {
		return info
	}
	base, err := downloadBase()
	if err != nil {
		slog.Warn("update_check_invalid_download_base", "err", err)
		return info
	}
	latest, notes, err := fetchLatestManifest(base)
	if err != nil {
		slog.Debug("update_check_failed", "err", err)
		return info
	}
	info.Latest = latest
	info.Notes = notes
	info.Available = compareVersions(version, latest)
	if info.Available {
		info.DownloadURL = downloadURL(base, latest)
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
