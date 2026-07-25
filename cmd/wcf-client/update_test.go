package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
)

func updateManifestWithArtifacts(version string, filenames ...string) updateReleaseManifest {
	artifacts := make(map[string]json.RawMessage, len(filenames))
	for _, filename := range filenames {
		artifacts[filename] = json.RawMessage(`{}`)
	}
	return updateReleaseManifest{SchemaVersion: 2, Version: version, Artifacts: artifacts}
}

func qualifiedMacOSUpdateManifest(version string) updateReleaseManifest {
	return updateReleaseManifest{
		SchemaVersion: 4,
		Version:       version,
		Artifacts: map[string]json.RawMessage{
			"wcf-client-macos-universal.pkg": json.RawMessage(`{
				"signing":"apple_notarized",
				"native_validation":"production_e2e_upgrade_passed",
				"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"qualification":{
					"filename":"wcf-client-macos-universal.pkg.qualification.json",
					"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				}
			}`),
		},
	}
}

func TestParseSemver(t *testing.T) {
	cases := []struct {
		in            string
		maj, min, pat int
		ok            bool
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
		{"1.3.0", "1.2.9", false},
		{"v1.0.5-131-gabc", "1.0.5", false},
		{"v1.0.5-131-gabc", "1.0.6", true},
		{"dev", "1.2.3", false},
		{"1.2.3", "garbage", false},
	}
	for _, c := range cases {
		if got := compareVersions(c.current, c.latest); got != c.newer {
			t.Errorf("compareVersions(%q,%q)=%v want %v", c.current, c.latest, got, c.newer)
		}
	}
}

func TestDownloadURLFor(t *testing.T) {
	base := "https://r2.example/latest"
	if got := downloadURLFor(base, "windows", "1.2.3"); got != "https://r2.example/v1.2.3/wcf-client-windows-amd64.msi" {
		t.Errorf("windows: %q", got)
	}
	if got := downloadURLFor(base, "darwin", "v1.2.3"); got != "https://r2.example/v1.2.3/wcf-client-macos-universal" {
		t.Errorf("darwin: %q", got)
	}
	if got := downloadURLFor(base+"/", "windows", "1.2.3"); got != "https://r2.example/v1.2.3/wcf-client-windows-amd64.msi" {
		t.Errorf("trailing slash not trimmed: %q", got)
	}
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		want := "https://r2.example/v1.2.3/wcf-client-linux-" + runtime.GOARCH
		if got := downloadURLFor(base, "linux", "1.2.3"); got != want {
			t.Errorf("linux static artifact = %q, want %q", got, want)
		}
	}
	for _, invalid := range []struct{ base, version string }{
		{base: "https://r2.example/releases", version: "1.2.3"},
		{base: base, version: "1.2.3-beta"},
		{base: base, version: "-1.2.3"},
		{base: base, version: "../1.2.3"},
	} {
		if got := downloadURLFor(invalid.base, "windows", invalid.version); got != "" {
			t.Errorf("downloadURLFor(%q, %q) = %q, want empty", invalid.base, invalid.version, got)
		}
	}
}

func TestDownloadURLForLinuxPlatformUsesArchitectureAndPackageFamily(t *testing.T) {
	base := "https://r2.example/latest"
	for _, test := range []struct {
		name, arch, packageFormat, want string
	}{
		{name: "Debian amd64", arch: "amd64", packageFormat: "deb", want: "https://r2.example/v1.2.3/wcf-client-linux-amd64.deb"},
		{name: "RPM arm64", arch: "arm64", packageFormat: "rpm", want: "https://r2.example/v1.2.3/wcf-client-linux-arm64.rpm"},
		{name: "generic arm64", arch: "arm64", want: "https://r2.example/v1.2.3/wcf-client-linux-arm64"},
		{name: "unsupported architecture", arch: "riscv64"},
		{name: "untrusted package suffix", arch: "amd64", packageFormat: "../../deb"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := downloadURLForPlatform(base, "linux", test.arch, test.packageFormat, "1.2.3")
			if got != test.want {
				t.Fatalf("downloadURLForPlatform = %q, want %q", got, test.want)
			}
		})
	}
}

func TestDownloadURLForMacOSPackage(t *testing.T) {
	base := "https://r2.example/latest"
	want := "https://r2.example/v1.2.3/wcf-client-macos-universal.pkg"
	if got := downloadURLForPlatform(base, "darwin", "arm64", "pkg", "1.2.3"); got != want {
		t.Fatalf("macOS package URL = %q, want %q", got, want)
	}
	if got := downloadURLForPlatform(base, "darwin", "arm64", "deb", "1.2.3"); got != "" {
		t.Fatalf("macOS URL accepted a foreign package format: %q", got)
	}
}

func TestPublishedUpdateURLRequiresQualifiedMacOSPackageAndRetainsPreV4Fallback(t *testing.T) {
	base := "https://r2.example/latest"
	packageManifest := qualifiedMacOSUpdateManifest("1.2.3")
	wantPackage := "https://r2.example/v1.2.3/wcf-client-macos-universal.pkg"
	if got := downloadURLForPublishedPlatform(base, "darwin", "arm64", "", packageManifest); got != wantPackage {
		t.Fatalf("published macOS package URL = %q, want %q", got, wantPackage)
	}
	for name, manifest := range map[string]updateReleaseManifest{
		"missing assurance": {
			SchemaVersion: 4, Version: "1.2.3",
			Artifacts: map[string]json.RawMessage{"wcf-client-macos-universal.pkg": json.RawMessage(`{}`)},
		},
		"generic pass claim": {
			SchemaVersion: 4, Version: "1.2.3",
			Artifacts: map[string]json.RawMessage{
				"wcf-client-macos-universal.pkg": json.RawMessage(`{"signing":"apple_notarized","native_validation":"passed"}`),
			},
		},
		"v4 raw downgrade": {
			SchemaVersion: 4, Version: "1.2.3",
			Artifacts: map[string]json.RawMessage{"wcf-client-macos-universal": json.RawMessage(`{}`)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := downloadURLForPublishedPlatform(base, "darwin", "arm64", "", manifest); got != "" {
				t.Fatalf("unqualified schema-v4 macOS URL = %q", got)
			}
		})
	}
	legacyManifest := updateManifestWithArtifacts("1.2.3", "wcf-client-macos-universal")
	wantLegacy := "https://r2.example/v1.2.3/wcf-client-macos-universal"
	if got := downloadURLForPublishedPlatform(base, "darwin", "arm64", "", legacyManifest); got != wantLegacy {
		t.Fatalf("legacy macOS URL = %q, want %q", got, wantLegacy)
	}
}

func TestPublishedUpdateURLPrefersNativeLinuxPackageAndFallsBackToRaw(t *testing.T) {
	base := "https://r2.example/latest"
	for _, test := range []struct {
		name, arch, packageFormat string
		artifacts                 []string
		want                      string
	}{
		{
			name: "published Debian package preferred", arch: "amd64", packageFormat: "deb",
			artifacts: []string{"wcf-client-linux-amd64", "wcf-client-linux-amd64.deb"},
			want:      "https://r2.example/v1.2.3/wcf-client-linux-amd64.deb",
		},
		{
			name: "unpublished Debian package falls back to published raw", arch: "amd64", packageFormat: "deb",
			artifacts: []string{"wcf-client-linux-amd64"},
			want:      "https://r2.example/v1.2.3/wcf-client-linux-amd64",
		},
		{
			name: "published RPM package preferred", arch: "arm64", packageFormat: "rpm",
			artifacts: []string{"wcf-client-linux-arm64", "wcf-client-linux-arm64.rpm"},
			want:      "https://r2.example/v1.2.3/wcf-client-linux-arm64.rpm",
		},
		{
			name: "native package works without raw sibling", arch: "amd64", packageFormat: "deb",
			artifacts: []string{"wcf-client-linux-amd64.deb"},
			want:      "https://r2.example/v1.2.3/wcf-client-linux-amd64.deb",
		},
		{
			name: "neither package nor raw is published", arch: "amd64", packageFormat: "deb",
			artifacts: []string{"wcf-client-linux-arm64"},
		},
		{
			name: "unsupported architecture", arch: "riscv64", packageFormat: "rpm",
			artifacts: []string{"wcf-client-linux-riscv64.rpm"},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			manifest := updateManifestWithArtifacts("1.2.3", test.artifacts...)
			got := downloadURLForPublishedPlatform(base, "linux", test.arch, test.packageFormat, manifest)
			if got != test.want {
				t.Fatalf("published update URL = %q, want %q", got, test.want)
			}
		})
	}
}

func TestPublishedUpdateURLRequiresPlatformArtifactMembership(t *testing.T) {
	base := "https://r2.example/latest"
	manifest := updateManifestWithArtifacts("1.2.3", "wcf-client-macos-universal")
	if got := downloadURLForPublishedPlatform(base, "windows", "amd64", "", manifest); got != "" {
		t.Fatalf("unpublished Windows URL = %q", got)
	}
	if got := downloadURLForPublishedPlatform(base, "darwin", "arm64", "", manifest); got != "https://r2.example/v1.2.3/wcf-client-macos-universal" {
		t.Fatalf("published macOS URL = %q", got)
	}
}

func TestLinuxPackageFormatFromOSRelease(t *testing.T) {
	for _, test := range []struct {
		name, payload, want string
	}{
		{name: "Ubuntu", payload: "ID=ubuntu\nID_LIKE=debian\n", want: "deb"},
		{name: "Pop quoted", payload: "ID='pop'\nID_LIKE=\"ubuntu debian\"\n", want: "deb"},
		{name: "Rocky via family", payload: "ID=custom\nID_LIKE=\"rhel fedora\"\n", want: "rpm"},
		{name: "openSUSE", payload: "ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n", want: "rpm"},
		{name: "unknown", payload: "ID=arch\nID_LIKE=archlinux\n"},
		{name: "malformed quoted", payload: "ID='ubuntu\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := linuxPackageFormatFromOSRelease([]byte(test.payload)); got != test.want {
				t.Fatalf("linuxPackageFormatFromOSRelease = %q, want %q", got, test.want)
			}
		})
	}
}

func TestParseManifest(t *testing.T) {
	manifest, err := parseManifest([]byte(`{"schema_version":2,"version":"1.3.0","tag":"v1.3.0","notes":" hi ","artifacts":{"wcf-client-linux-amd64":{}}}`))
	if err != nil || manifest.Version != "1.3.0" || manifest.Tag != "v1.3.0" || manifest.Notes != "hi" {
		t.Fatalf("valid manifest: %+v err=%v", manifest, err)
	}
	if _, ok := manifest.Artifacts["wcf-client-linux-amd64"]; !ok {
		t.Fatal("manifest artifact membership was discarded")
	}
	if _, err := parseManifest([]byte(`not json`)); err == nil {
		t.Fatal("garbage should error")
	}
	if _, err := parseManifest([]byte(`{}`)); err == nil {
		t.Fatal("missing version should fail")
	}
	if _, err := parseManifest([]byte(`{"schema_version":5,"version":"1.2.3"}`)); err == nil {
		t.Fatal("future manifest schema should fail")
	}
	if manifest, err := parseManifest([]byte(`{"schema_version":4,"version":"1.2.3","artifacts":{"wcf-client-macos-universal.pkg":{}}}`)); err != nil || manifest.SchemaVersion != 4 {
		t.Fatalf("schema-v4 package manifest was rejected: %+v err=%v", manifest, err)
	}
	if _, err := parseManifest([]byte(`{"schema_version":2,"version":"1.2.3","tag":"v1.2.4"}`)); err == nil {
		t.Fatal("mismatched immutable tag should fail")
	}
	if _, err := parseManifest([]byte(`{"schema_version":2,"version":"1.2.3-beta","tag":"v1.2.3"}`)); err == nil {
		t.Fatal("non-canonical release version should fail")
	}
}

func TestFetchLatestManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version.json" {
			_, _ = w.Write([]byte(`{"version":"9.9.9","notes":"new"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	manifest, err := fetchLatestManifest(srv.URL)
	if err != nil || manifest.Version != "9.9.9" || manifest.Notes != "new" {
		t.Fatalf("manifest=%+v err=%v", manifest, err)
	}

	if _, err := fetchLatestManifest(srv.URL + "/missing-base"); err == nil {
		t.Fatal("non-200 should error")
	}
}

func TestFetchLatestManifestRefusesRedirect(t *testing.T) {
	var targetCalls atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		_, _ = w.Write([]byte(`{"version":"9.9.9"}`))
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL+"/version.json")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	if _, err := fetchLatestManifest(source.URL); err == nil {
		t.Fatal("redirecting manifest should fail")
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("redirect target calls = %d, want 0", targetCalls.Load())
	}
}

func TestCheckForUpdateDoesNotAdvertiseAnUnpublishedArtifact(t *testing.T) {
	previousVersion := version
	version = "1.0.0"
	t.Cleanup(func() { version = previousVersion })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/latest/version.json" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"schema_version":2,"version":"2.0.0","notes":"new","artifacts":{}}`))
	}))
	defer srv.Close()
	t.Setenv("WCF_DOWNLOAD_BASE_URL", srv.URL+"/latest")

	info := CheckForUpdate(&Config{})
	if info.Latest != "2.0.0" || info.Available || info.DownloadURL != "" {
		t.Fatalf("unpublished update was advertised: %+v", info)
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
