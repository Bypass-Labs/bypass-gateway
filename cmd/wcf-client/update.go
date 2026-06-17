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
