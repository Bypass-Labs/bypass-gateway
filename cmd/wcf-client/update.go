// update.go — checks for a newer client release and exposes it to the dashboard.
// Notify-only: the client never downloads or modifies itself.
package main

import (
	"encoding/hex"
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

// updateReleaseManifest is the small, security-relevant subset of version.json
// consumed by the notify-only updater. Artifact membership is authoritative: a
// version alone is never enough to construct and advertise an installer URL.
type updateReleaseManifest struct {
	SchemaVersion int                        `json:"schema_version"`
	Version       string                     `json:"version"`
	Tag           string                     `json:"tag"`
	Notes         string                     `json:"notes"`
	Artifacts     map[string]json.RawMessage `json:"artifacts"`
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

// downloadURLFor preserves the original OS-only helper used by tests and callers.
// Linux resolves to the generic static artifact for the current architecture;
// downloadURLForManifest adds manifest-bound package selection for the client.
func downloadURLFor(base, goos, releaseVersion string) string {
	return downloadURLForPlatform(base, goos, runtime.GOARCH, "", releaseVersion)
}

// downloadURLForPlatform returns an immutable installer URL derived only from a
// validated release version and a closed platform/architecture/package set.
// packageFormat is "pkg" for the macOS installer, "deb"/"rpm" for Linux, or
// empty for a legacy/raw platform artifact.
func downloadURLForPlatform(base, goos, goarch, packageFormat, releaseVersion string) string {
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
		switch packageFormat {
		case "":
			return immutableBase + "/wcf-client-macos-universal"
		case "pkg":
			return immutableBase + "/wcf-client-macos-universal.pkg"
		default:
			return ""
		}
	case "linux":
		if goarch != "amd64" && goarch != "arm64" {
			return ""
		}
		artifact := "wcf-client-linux-" + goarch
		switch packageFormat {
		case "":
			return immutableBase + "/" + artifact
		case "deb", "rpm":
			return immutableBase + "/" + artifact + "." + packageFormat
		default:
			return ""
		}
	default:
		return ""
	}
}

func downloadURLForPublishedPlatform(base, goos, goarch, linuxPackage string, manifest updateReleaseManifest) string {
	filename := ""
	switch goos {
	case "windows":
		filename = "wcf-client-windows-amd64.msi"
	case "darwin":
		if manifest.SchemaVersion >= 4 {
			// Schema v4 made the signed/notarized package and its explicit
			// release qualification mandatory. Never downgrade a v4 update to
			// the legacy unsigned raw binary merely because it is listed too.
			filename = "wcf-client-macos-universal.pkg"
			raw, published := manifest.Artifacts[filename]
			if !published || !qualifiedMacOSPackageArtifact(raw) {
				return ""
			}
		} else {
			// Published pre-v4 evaluation releases only had the raw universal
			// binary. Preserve that bounded legacy discovery path.
			filename = "wcf-client-macos-universal"
		}
	case "linux":
		if goarch != "amd64" && goarch != "arm64" {
			return ""
		}
		raw := "wcf-client-linux-" + goarch
		if linuxPackage == "deb" || linuxPackage == "rpm" {
			packaged := raw + "." + linuxPackage
			if _, published := manifest.Artifacts[packaged]; published {
				filename = packaged
			}
		}
		if filename == "" {
			if _, published := manifest.Artifacts[raw]; !published {
				return ""
			}
			filename = raw
		}
	default:
		return ""
	}
	if _, published := manifest.Artifacts[filename]; !published {
		return ""
	}

	packageFormat := ""
	if strings.HasSuffix(filename, ".pkg") {
		packageFormat = "pkg"
	} else if strings.HasSuffix(filename, ".deb") {
		packageFormat = "deb"
	} else if strings.HasSuffix(filename, ".rpm") {
		packageFormat = "rpm"
	}
	return downloadURLForPlatform(base, goos, goarch, packageFormat, manifest.Version)
}

type updateArtifactAssurance struct {
	Signing          string `json:"signing"`
	NativeValidation string `json:"native_validation"`
	SHA256           string `json:"sha256"`
	Qualification    struct {
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
	} `json:"qualification"`
}

func qualifiedMacOSPackageArtifact(raw json.RawMessage) bool {
	var assurance updateArtifactAssurance
	if len(raw) == 0 || json.Unmarshal(raw, &assurance) != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(assurance.Signing), "apple_notarized") &&
		strings.EqualFold(strings.TrimSpace(assurance.NativeValidation), "production_e2e_upgrade_passed") &&
		validSHA256Hex(assurance.SHA256) &&
		strings.TrimSpace(assurance.Qualification.Filename) == "wcf-client-macos-universal.pkg.qualification.json" &&
		validSHA256Hex(assurance.Qualification.SHA256)
}

func validSHA256Hex(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func downloadURLForManifest(base string, manifest updateReleaseManifest) string {
	linuxPackage := ""
	if runtime.GOOS == "linux" {
		linuxPackage = currentLinuxPackageFormat()
	}
	return downloadURLForPublishedPlatform(base, runtime.GOOS, runtime.GOARCH, linuxPackage, manifest)
}

const maxLinuxOSReleaseBytes = 64 << 10

var linuxOSReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

// currentLinuxPackageFormat selects the native package family without invoking
// a shell or package manager. Unknown distributions safely receive the generic
// static binary rather than an unrelated installer.
func currentLinuxPackageFormat() string {
	for _, path := range linuxOSReleasePaths {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		payload, readErr := io.ReadAll(io.LimitReader(f, maxLinuxOSReleaseBytes+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || len(payload) > maxLinuxOSReleaseBytes {
			continue
		}
		if format := linuxPackageFormatFromOSRelease(payload); format != "" {
			return format
		}
	}
	return ""
}

func linuxPackageFormatFromOSRelease(payload []byte) string {
	values := make(map[string]string)
	for _, line := range strings.Split(string(payload), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key != "ID" && key != "ID_LIKE" {
			continue
		}
		values[key] = parseOSReleaseValue(raw)
	}

	tokens := append([]string{values["ID"]}, strings.Fields(values["ID_LIKE"])...)
	debFamily := map[string]bool{
		"debian": true, "ubuntu": true, "linuxmint": true, "pop": true,
		"elementary": true, "raspbian": true, "kali": true,
	}
	rpmFamily := map[string]bool{
		"fedora": true, "rhel": true, "centos": true, "rocky": true,
		"almalinux": true, "ol": true, "amzn": true, "suse": true,
		"opensuse": true, "opensuse-leap": true, "opensuse-tumbleweed": true, "sles": true,
	}
	for _, token := range tokens {
		if debFamily[strings.ToLower(strings.TrimSpace(token))] {
			return "deb"
		}
	}
	for _, token := range tokens {
		if rpmFamily[strings.ToLower(strings.TrimSpace(token))] {
			return "rpm"
		}
	}
	return ""
}

func parseOSReleaseValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1]
	}
	if len(raw) >= 2 && raw[0] == '"' {
		if value, err := strconv.Unquote(raw); err == nil {
			return value
		}
	}
	if fields := strings.Fields(raw); len(fields) > 0 {
		return fields[0]
	}
	return ""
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
func fetchLatestManifest(base string) (updateReleaseManifest, error) {
	base, err := normalizeRemoteDownloadBase(base)
	if err != nil {
		return updateReleaseManifest{}, err
	}
	client := remoteGatewayHTTPClient(5 * time.Second)
	client.Transport = directTransport
	resp, err := client.Get(base + "/version.json")
	if err != nil {
		return updateReleaseManifest{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return updateReleaseManifest{}, fmt.Errorf("manifest status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return updateReleaseManifest{}, err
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
	manifest, err := fetchLatestManifest(base)
	if err != nil {
		slog.Debug("update_check_failed", "err", err)
		return info
	}
	info.Latest = manifest.Version
	info.Notes = manifest.Notes
	if compareVersions(version, manifest.Version) {
		info.DownloadURL = downloadURLForManifest(base, manifest)
		info.Available = info.DownloadURL != ""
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
	slog.Info("update_check_enabled")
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

// parseManifest parses the version.json body and preserves the artifact set used
// to decide whether a real platform download can be offered.
func parseManifest(data []byte) (updateReleaseManifest, error) {
	var manifest updateReleaseManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return updateReleaseManifest{}, err
	}
	if manifest.SchemaVersion < 0 || manifest.SchemaVersion > 4 {
		return updateReleaseManifest{}, fmt.Errorf("unsupported manifest schema %d", manifest.SchemaVersion)
	}
	manifest.Version = strings.TrimSpace(manifest.Version)
	manifest.Tag = strings.TrimSpace(manifest.Tag)
	manifest.Notes = strings.TrimSpace(manifest.Notes)
	major, minor, patch, ok := parseSemver(manifest.Version)
	if !ok {
		return updateReleaseManifest{}, fmt.Errorf("invalid manifest version")
	}
	canonicalVersion := fmt.Sprintf("%d.%d.%d", major, minor, patch)
	if manifest.Version != canonicalVersion && manifest.Version != "v"+canonicalVersion {
		return updateReleaseManifest{}, fmt.Errorf("invalid manifest version")
	}
	manifest.Version = canonicalVersion
	if manifest.Tag == "" {
		manifest.Tag = "v" + canonicalVersion
	}
	if manifest.Tag != "v"+canonicalVersion {
		return updateReleaseManifest{}, fmt.Errorf("manifest tag does not match version")
	}
	if manifest.Artifacts == nil {
		manifest.Artifacts = make(map[string]json.RawMessage)
	}
	return manifest, nil
}
