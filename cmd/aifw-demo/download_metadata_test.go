package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func releaseMetadataFixture(t *testing.T, manifest, checksums string) *httptest.Server {
	t.Helper()
	if checksums != "" && !strings.Contains(checksums, "version.json") {
		checksums = checksumFor([]byte(manifest)) + "  version.json\n" + checksums
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/version.json"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(manifest))
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(checksums))
		default:
			http.NotFound(w, r)
		}
	}))
}

func checksumFor(body []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(body))
}

func artifactChecksums(filenames []string) string {
	const hexDigits = "abcdef0123456789"
	var checksums strings.Builder
	for index, filename := range filenames {
		checksums.WriteString(strings.Repeat(string(hexDigits[index%len(hexDigits)]), 64))
		checksums.WriteString("  ")
		checksums.WriteString(filename)
		checksums.WriteByte('\n')
	}
	return checksums.String()
}

func findDownloadArtifact(t *testing.T, metadata downloadReleaseMetadata, filename string) downloadArtifactMetadata {
	t.Helper()
	for _, artifact := range metadata.Artifacts {
		if artifact.Filename == filename {
			return artifact
		}
	}
	t.Fatalf("release metadata is missing %s", filename)
	return downloadArtifactMetadata{}
}

func TestDownloadMetadataUsesPublishedManifestAndChecksums(t *testing.T) {
	windowsHash := strings.Repeat("a", 64)
	fixture := releaseMetadataFixture(t, `{
		"schema_version":3,
		"version":"2.4.1",
		"published":"2026-07-14",
		"channel":"evaluation",
		"artifacts":{
			"wcf-client-windows-amd64.msi":{"signing":"authenticode_verified","native_validation":"enrollment_smoke_passed"},
			"wcf-client-macos-universal":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-client-linux-amd64":{"signing":"unsigned","native_validation":"build_smoke_passed"},
			"wcf-client-linux-arm64":{"signing":"unsigned","native_validation":"build_smoke_passed"},
			"wcf-client-linux-amd64.deb":{"signing":"unsigned","native_validation":"install_smoke_passed"},
			"wcf-client-linux-arm64.deb":{"signing":"unsigned","native_validation":"package_smoke_passed"},
			"wcf-client-linux-amd64.rpm":{"signing":"unsigned","native_validation":"package_smoke_passed"},
			"wcf-client-linux-arm64.rpm":{"signing":"unsigned","native_validation":"package_smoke_passed"},
			"wcf-sensor-chrome.zip":{"signing":"unpublished","native_validation":"not_applicable"}
		}
	}`, artifactChecksums(releaseDownloadArtifactOrder))
	defer fixture.Close()

	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")
	srv := &demoServer{downloadHTTPClient: fixture.Client()}
	res := httptest.NewRecorder()
	srv.handleDownloadMetadata(res, httptest.NewRequest(http.MethodGet, "/api/downloads/metadata", nil))
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", res.Code, res.Body.String())
	}
	if got := res.Header().Get("Cache-Control"); got != "public, max-age=300" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var metadata downloadReleaseMetadata
	if err := json.Unmarshal(res.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.SchemaVersion != 3 || metadata.Version != "2.4.1" || metadata.ReleaseDate != "2026-07-14" || metadata.Channel != "evaluation" {
		t.Fatalf("unexpected release metadata: %+v", metadata)
	}
	if metadata.ChecksumsURL != "/downloads/checksums.txt?version=2.4.1" || len(metadata.Artifacts) != len(releaseDownloadArtifactOrder) {
		t.Fatalf("unexpected artifact metadata: %+v", metadata)
	}
	windows := metadata.Artifacts[0]
	if windows.Filename != "wcf-client-windows-amd64.msi" || windows.SHA256 != windowsHash ||
		windows.DownloadURL != "/downloads/wcf-client.msi?version=2.4.1" ||
		windows.SigningState != "authenticode_verified" || windows.NativeValidationState != "enrollment_smoke_passed" {
		t.Fatalf("unexpected Windows metadata: %+v", windows)
	}
	linuxDEB := findDownloadArtifact(t, metadata, "wcf-client-linux-amd64.deb")
	if linuxDEB.DownloadURL != "/downloads/wcf-client-linux-amd64.deb?version=2.4.1" ||
		linuxDEB.SigningState != "unsigned" || linuxDEB.NativeValidationState != "install_smoke_passed" {
		t.Fatalf("unexpected Linux deb metadata: %+v", linuxDEB)
	}
	linuxRPM := findDownloadArtifact(t, metadata, "wcf-client-linux-arm64.rpm")
	if linuxRPM.DownloadURL != "/downloads/wcf-client-linux-arm64.rpm?version=2.4.1" ||
		linuxRPM.SigningState != "unsigned" || linuxRPM.NativeValidationState != "package_smoke_passed" {
		t.Fatalf("unexpected Linux rpm metadata: %+v", linuxRPM)
	}
}

func TestSchemaTwoMetadataPreservesCurrentPublishedArtifactSet(t *testing.T) {
	legacyArtifacts := []string{
		"wcf-client-windows-amd64.msi",
		"wcf-client-macos-universal",
		"wcf-client-linux-amd64",
		"wcf-client-linux-arm64",
		"wcf-sensor-chrome.zip",
	}
	manifest := `{
		"schema_version":2,
		"version":"1.0.14",
		"tag":"v1.0.14",
		"published":"2026-07-17",
		"channel":"evaluation",
		"artifacts":{
			"wcf-client-windows-amd64.exe":{"signing":"authenticode_verified","native_validation":"upgrade_smoke_passed"},
			"wcf-client-windows-amd64.msi":{"signing":"authenticode_verified","native_validation":"upgrade_smoke_passed"},
			"wcf-client-macos-universal":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-client-linux-amd64":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-client-linux-arm64":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-sensor-chrome.zip":{"signing":"unpublished","native_validation":"not_run"}
		}
	}`
	fixture := releaseMetadataFixture(t, manifest, artifactChecksums(legacyArtifacts)+strings.Repeat("f", 64)+"  wcf-client-windows-amd64.exe\n")
	defer fixture.Close()

	metadata, err := fetchDownloadReleaseMetadata(t.Context(), fixture.Client(), fixture.URL)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.SchemaVersion != 2 || metadata.Version != "1.0.14" {
		t.Fatalf("legacy schema/version = %d/%q", metadata.SchemaVersion, metadata.Version)
	}
	if len(metadata.Artifacts) != len(legacyArtifacts) {
		t.Fatalf("legacy artifacts = %d, want %d: %+v", len(metadata.Artifacts), len(legacyArtifacts), metadata.Artifacts)
	}
	for _, filename := range legacyArtifacts {
		_ = findDownloadArtifact(t, metadata, filename)
	}
	for _, filename := range []string{
		"wcf-client-linux-amd64.deb",
		"wcf-client-linux-arm64.deb",
		"wcf-client-linux-amd64.rpm",
		"wcf-client-linux-arm64.rpm",
	} {
		if downloadReleaseContainsArtifact(metadata, filename) {
			t.Fatalf("legacy release invented unpublished package %s", filename)
		}
	}
}

func TestLegacyDownloadManifestDoesNotInventAssurance(t *testing.T) {
	fixture := releaseMetadataFixture(t,
		`{"version":"1.0.7","published":"2026-07-13"}`,
		artifactChecksums(requiredDownloadArtifacts)+strings.Repeat("d", 64)+"  wcf-client-linux-amd64\n",
	)
	defer fixture.Close()

	metadata, err := fetchDownloadReleaseMetadata(context.Background(), fixture.Client(), fixture.URL)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Channel != "evaluation" {
		t.Fatalf("legacy channel = %q, want evaluation", metadata.Channel)
	}
	if len(metadata.Artifacts) != len(requiredDownloadArtifacts) {
		t.Fatalf("legacy artifact count = %d, want only %d baseline artifacts", len(metadata.Artifacts), len(requiredDownloadArtifacts))
	}
	for _, artifact := range metadata.Artifacts {
		if artifact.SigningState != "not_attested" || artifact.NativeValidationState != "not_recorded" {
			t.Fatalf("legacy manifest invented assurance for %s: %+v", artifact.Filename, artifact)
		}
	}
}

func TestConfiguredLiveDownloadMetadataLayout(t *testing.T) {
	rawBase := strings.TrimSpace(os.Getenv("AIFW_TEST_RELEASE_BASE_URL"))
	if rawBase == "" {
		t.Skip("set AIFW_TEST_RELEASE_BASE_URL for an explicit release-storage integration check")
	}
	t.Setenv("WCF_DOWNLOAD_BASE_URL", rawBase)
	base, err := wcfDownloadBase()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := fetchDownloadReleaseMetadata(t.Context(), newReleaseMetadataHTTPClient(), base)
	if err != nil {
		t.Fatal(err)
	}
	for _, filename := range requiredDownloadArtifacts {
		_ = findDownloadArtifact(t, metadata, filename)
	}
	t.Logf("release %s published %s with %d downloadable artifacts; assurance=%s/%s", metadata.Version, metadata.ReleaseDate, len(metadata.Artifacts),
		metadata.Artifacts[0].SigningState, metadata.Artifacts[0].NativeValidationState)
}

func TestDownloadMetadataRejectsIncompleteOrAmbiguousRelease(t *testing.T) {
	validChecksums := artifactChecksums(requiredDownloadArtifacts)
	for _, tc := range []struct {
		name      string
		manifest  string
		checksums string
	}{
		{
			name:      "missing required checksum",
			manifest:  `{"version":"1.2.3","published":"2026-07-14"}`,
			checksums: strings.Repeat("a", 64) + "  wcf-client-windows-amd64.msi\n",
		},
		{
			name:      "duplicate checksum",
			manifest:  `{"version":"1.2.3","published":"2026-07-14"}`,
			checksums: validChecksums + strings.Repeat("d", 64) + "  wcf-sensor-chrome.zip\n",
		},
		{
			name: "unrecognized assurance",
			manifest: `{"version":"1.2.3","published":"2026-07-14","artifacts":{` +
				`"wcf-client-windows-amd64.msi":{"signing":"probably-signed"}}}`,
			checksums: validChecksums,
		},
		{
			name:      "invalid release version",
			manifest:  `{"version":"latest","published":"2026-07-14"}`,
			checksums: validChecksums,
		},
		{
			name:      "manifest checksum mismatch",
			manifest:  `{"version":"1.2.3","published":"2026-07-14"}`,
			checksums: strings.Repeat("0", 64) + "  version.json\n" + validChecksums,
		},
		{
			name: "production channel requires complete assurance",
			manifest: `{"version":"1.2.3","published":"2026-07-14","channel":"production","artifacts":{` +
				`"wcf-client-windows-amd64.msi":{"signing":"unsigned","native_validation":"not_run"}}}`,
			checksums: validChecksums,
		},
		{
			name:      "schema three requires every Linux artifact",
			manifest:  `{"schema_version":3,"version":"1.2.3","published":"2026-07-14","artifacts":{}}`,
			checksums: validChecksums,
		},
		{
			name: "legacy optional Linux artifact requires assurance",
			manifest: `{"schema_version":2,"version":"1.2.3","published":"2026-07-14","artifacts":{` +
				`"wcf-client-windows-amd64.msi":{"signing":"unsigned","native_validation":"not_run"}}}`,
			checksums: validChecksums + strings.Repeat("d", 64) + "  wcf-client-linux-amd64.deb\n",
		},
		{
			name: "invalid Linux native validation claim",
			manifest: `{"schema_version":2,"version":"1.2.3","published":"2026-07-14","artifacts":{` +
				`"wcf-client-linux-amd64":{"signing":"unsigned","native_validation":"probably_passed"}}}`,
			checksums: validChecksums + strings.Repeat("d", 64) + "  wcf-client-linux-amd64\n",
		},
		{
			name: "Linux package smoke is not production assurance",
			manifest: `{"schema_version":2,"version":"1.2.3","published":"2026-07-14","channel":"production","artifacts":{` +
				`"wcf-client-windows-amd64.msi":{"signing":"authenticode_verified","native_validation":"passed"},` +
				`"wcf-client-macos-universal":{"signing":"apple_notarized","native_validation":"passed"},` +
				`"wcf-client-linux-amd64.deb":{"signing":"unsigned","native_validation":"install_smoke_passed"},` +
				`"wcf-sensor-chrome.zip":{"signing":"browser_store_published","native_validation":"passed"}}}`,
			checksums: validChecksums + strings.Repeat("d", 64) + "  wcf-client-linux-amd64.deb\n",
		},
		{
			name:      "unsupported future schema",
			manifest:  `{"schema_version":4,"version":"1.2.3","published":"2026-07-14"}`,
			checksums: validChecksums,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := releaseMetadataFixture(t, tc.manifest, tc.checksums)
			defer fixture.Close()
			if _, err := fetchDownloadReleaseMetadata(context.Background(), fixture.Client(), fixture.URL); err == nil {
				t.Fatal("invalid release metadata was accepted")
			}
		})
	}
}

func TestDownloadMetadataFailureIsSafeAndRetryable(t *testing.T) {
	fixture := releaseMetadataFixture(t, `{"version":"1.2.3","published":"2026-07-14"}`, "")
	defer fixture.Close()
	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")

	res := httptest.NewRecorder()
	(&demoServer{downloadHTTPClient: fixture.Client()}).handleDownloadMetadata(
		res,
		httptest.NewRequest(http.MethodGet, "/api/downloads/metadata", nil),
	)
	if res.Code != http.StatusServiceUnavailable || res.Header().Get("Retry-After") != "60" {
		t.Fatalf("failure status=%d retry-after=%q body=%s", res.Code, res.Header().Get("Retry-After"), res.Body.String())
	}
	if strings.Contains(res.Body.String(), fixture.URL) {
		t.Fatal("upstream release URL leaked in the public error")
	}

	res = httptest.NewRecorder()
	(&demoServer{}).handleDownloadMetadata(res, httptest.NewRequest(http.MethodPost, "/api/downloads/metadata", nil))
	if res.Code != http.StatusMethodNotAllowed || res.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("method status=%d allow=%q", res.Code, res.Header().Get("Allow"))
	}
}

func TestReleaseDownloadsResolveOnlyToValidatedImmutableArtifacts(t *testing.T) {
	manifest := `{
		"version":"2.4.1",
		"tag":"v2.4.1",
		"published":"2026-07-14",
		"channel":"evaluation",
		"artifacts":{
			"wcf-client-windows-amd64.msi":{"signing":"authenticode_verified","native_validation":"upgrade_smoke_passed"},
			"wcf-client-macos-universal":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-sensor-chrome.zip":{"signing":"unpublished","native_validation":"not_run"}
		}
	}`
	checksums := checksumFor([]byte(manifest)) + "  version.json\n" +
		strings.Repeat("a", 64) + "  wcf-client-windows-amd64.msi\n" +
		strings.Repeat("b", 64) + "  wcf-client-macos-universal\n" +
		strings.Repeat("c", 64) + "  wcf-sensor-chrome.zip\n"
	var requestedPaths []string
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPaths = append(requestedPaths, r.URL.Path)
		switch r.URL.Path {
		case "/latest/version.json", "/v2.4.1/version.json":
			_, _ = w.Write([]byte(manifest))
		case "/latest/checksums.txt", "/v2.4.1/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer fixture.Close()
	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")
	srv := &demoServer{downloadHTTPClient: fixture.Client()}

	res := httptest.NewRecorder()
	srv.handleMSIDownload(res, httptest.NewRequest(http.MethodHead, "/downloads/wcf-client.msi", nil))
	if res.Code != http.StatusFound {
		t.Fatalf("unversioned status=%d body=%s", res.Code, res.Body.String())
	}
	want := fixture.URL + "/v2.4.1/wcf-client-windows-amd64.msi"
	if got := res.Header().Get("Location"); got != want {
		t.Fatalf("unversioned Location=%q, want %q", got, want)
	}
	if !slices.Contains(requestedPaths, "/latest/version.json") || !slices.Contains(requestedPaths, "/v2.4.1/version.json") {
		t.Fatalf("one unversioned download did not validate both metadata prefixes: %v", requestedPaths)
	}

	requestedPaths = nil
	res = httptest.NewRecorder()
	srv.handleMSIDownload(res, httptest.NewRequest(http.MethodHead, "/downloads/wcf-client.msi?version=2.4.1", nil))
	if res.Code != http.StatusFound || res.Header().Get("Location") != want {
		t.Fatalf("versioned status=%d Location=%q body=%s", res.Code, res.Header().Get("Location"), res.Body.String())
	}
	if slices.Contains(requestedPaths, "/latest/version.json") || !slices.Contains(requestedPaths, "/v2.4.1/version.json") {
		t.Fatalf("versioned download did not remain bound to its immutable metadata: %v", requestedPaths)
	}
}

func TestLinuxReleaseDownloadsResolveToExactPublishedArtifacts(t *testing.T) {
	manifest := `{
		"schema_version":3,
		"version":"2.4.1",
		"tag":"v2.4.1",
		"published":"2026-07-14",
		"channel":"evaluation",
		"artifacts":{
			"wcf-client-windows-amd64.msi":{"signing":"authenticode_verified","native_validation":"upgrade_smoke_passed"},
			"wcf-client-macos-universal":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-client-linux-amd64":{"signing":"unsigned","native_validation":"build_smoke_passed"},
			"wcf-client-linux-arm64":{"signing":"unsigned","native_validation":"build_smoke_passed"},
			"wcf-client-linux-amd64.deb":{"signing":"unsigned","native_validation":"install_smoke_passed"},
			"wcf-client-linux-arm64.deb":{"signing":"unsigned","native_validation":"package_smoke_passed"},
			"wcf-client-linux-amd64.rpm":{"signing":"unsigned","native_validation":"package_smoke_passed"},
			"wcf-client-linux-arm64.rpm":{"signing":"unsigned","native_validation":"package_smoke_passed"},
			"wcf-sensor-chrome.zip":{"signing":"unpublished","native_validation":"not_run"}
		}
	}`
	fixture := releaseMetadataFixture(t, manifest, artifactChecksums(releaseDownloadArtifactOrder))
	defer fixture.Close()
	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")
	srv := newMinimalServer(t)
	srv.downloadHTTPClient = fixture.Client()

	for _, test := range []struct {
		name     string
		route    string
		filename string
	}{
		{name: "raw amd64", route: "/downloads/wcf-client-linux-amd64", filename: "wcf-client-linux-amd64"},
		{name: "raw arm64", route: "/downloads/wcf-client-linux-arm64", filename: "wcf-client-linux-arm64"},
		{name: "deb amd64", route: "/downloads/wcf-client-linux-amd64.deb", filename: "wcf-client-linux-amd64.deb"},
		{name: "deb arm64", route: "/downloads/wcf-client-linux-arm64.deb", filename: "wcf-client-linux-arm64.deb"},
		{name: "rpm amd64", route: "/downloads/wcf-client-linux-amd64.rpm", filename: "wcf-client-linux-amd64.rpm"},
		{name: "rpm arm64", route: "/downloads/wcf-client-linux-arm64.rpm", filename: "wcf-client-linux-arm64.rpm"},
	} {
		t.Run(test.name, func(t *testing.T) {
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodHead, test.route+"?version=2.4.1", nil))
			want := fixture.URL + "/v2.4.1/" + test.filename
			if res.Code != http.StatusFound || res.Header().Get("Location") != want {
				t.Fatalf("status=%d Location=%q, want %q body=%s", res.Code, res.Header().Get("Location"), want, res.Body.String())
			}
		})
	}
}

func TestLinuxReleaseDownloadFailsClosedWhenLegacyManifestDoesNotPublishIt(t *testing.T) {
	manifest := `{"schema_version":2,"version":"2.4.1","tag":"v2.4.1","published":"2026-07-14"}`
	fixture := releaseMetadataFixture(t, manifest, artifactChecksums(requiredDownloadArtifacts))
	defer fixture.Close()
	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")

	res := httptest.NewRecorder()
	(&demoServer{downloadHTTPClient: fixture.Client()}).handleLinuxAMD64DEBDownload(
		res,
		httptest.NewRequest(http.MethodGet, "/downloads/wcf-client-linux-amd64.deb?version=2.4.1", nil),
	)
	if res.Code != http.StatusServiceUnavailable || res.Header().Get("Location") != "" {
		t.Fatalf("unpublished Linux package status=%d Location=%q body=%s", res.Code, res.Header().Get("Location"), res.Body.String())
	}
}

func TestLinuxSmokeAssuranceDoesNotBecomeProductionAssurance(t *testing.T) {
	if got, err := normalizedSigningState("linux_signature_verified"); err != nil || got != "linux_signature_verified" {
		t.Fatalf("normalizedSigningState(linux_signature_verified)=%q, %v", got, err)
	}
	for _, state := range []string{"build_smoke_passed", "package_smoke_passed", "install_smoke_passed"} {
		if got, err := normalizedNativeValidationState(state); err != nil || got != state {
			t.Fatalf("normalizedNativeValidationState(%q)=%q, %v", state, got, err)
		}
		if validProductionArtifactAssurance("wcf-client-linux-amd64.deb", "unsigned", state) {
			t.Fatalf("unsigned Linux %s was accepted as production assurance", state)
		}
	}
	if !validProductionArtifactAssurance("wcf-client-linux-amd64.deb", "linux_signature_verified", "passed") {
		t.Fatal("fully signed and validated Linux artifact was rejected as production assurance")
	}
}

func TestUnversionedReleaseDownloadRejectsMissingOrMismatchedImmutableMetadata(t *testing.T) {
	latestManifest := `{"version":"2.4.1","tag":"v2.4.1","published":"2026-07-14"}`
	mismatchedManifest := `{"version":"2.4.1","tag":"v2.4.1","published":"2026-07-15"}`
	checksumsFor := func(manifest string) string {
		return checksumFor([]byte(manifest)) + "  version.json\n" +
			strings.Repeat("a", 64) + "  wcf-client-windows-amd64.msi\n" +
			strings.Repeat("b", 64) + "  wcf-client-macos-universal\n" +
			strings.Repeat("c", 64) + "  wcf-sensor-chrome.zip\n"
	}

	for _, test := range []struct {
		name              string
		immutableManifest string
	}{
		{name: "missing immutable metadata"},
		{name: "mismatched immutable metadata", immutableManifest: mismatchedManifest},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/latest/version.json":
					_, _ = w.Write([]byte(latestManifest))
				case "/latest/checksums.txt":
					_, _ = w.Write([]byte(checksumsFor(latestManifest)))
				case "/v2.4.1/version.json":
					if test.immutableManifest == "" {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write([]byte(test.immutableManifest))
				case "/v2.4.1/checksums.txt":
					if test.immutableManifest == "" {
						http.NotFound(w, r)
						return
					}
					_, _ = w.Write([]byte(checksumsFor(test.immutableManifest)))
				default:
					http.NotFound(w, r)
				}
			}))
			defer fixture.Close()
			t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")

			res := httptest.NewRecorder()
			(&demoServer{downloadHTTPClient: fixture.Client()}).handleMSIDownload(
				res,
				httptest.NewRequest(http.MethodGet, "/downloads/wcf-client.msi", nil),
			)
			if res.Code != http.StatusServiceUnavailable || res.Header().Get("Location") != "" {
				t.Fatalf("status=%d Location=%q body=%s", res.Code, res.Header().Get("Location"), res.Body.String())
			}
		})
	}
}

func TestReleaseDownloadResolutionFailsClosed(t *testing.T) {
	fixture := httptest.NewServer(http.NotFoundHandler())
	defer fixture.Close()
	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL+"/latest")
	srv := &demoServer{downloadHTTPClient: fixture.Client()}

	res := httptest.NewRecorder()
	srv.handleMSIDownload(res, httptest.NewRequest(http.MethodGet, "/downloads/wcf-client.msi", nil))
	if res.Code != http.StatusServiceUnavailable || res.Header().Get("Location") != "" || res.Header().Get("Retry-After") != "60" {
		t.Fatalf("unverified download status=%d location=%q retry=%q body=%s", res.Code, res.Header().Get("Location"), res.Header().Get("Retry-After"), res.Body.String())
	}

	res = httptest.NewRecorder()
	srv.handleMSIDownload(res, httptest.NewRequest(http.MethodGet, "/downloads/wcf-client.msi?version=2.4.1&version=2.4.2", nil))
	if res.Code != http.StatusBadRequest || res.Header().Get("Location") != "" {
		t.Fatalf("ambiguous version status=%d location=%q body=%s", res.Code, res.Header().Get("Location"), res.Body.String())
	}

	res = httptest.NewRecorder()
	srv.handleMSIDownload(res, httptest.NewRequest(http.MethodPost, "/downloads/wcf-client.msi", nil))
	if res.Code != http.StatusMethodNotAllowed || res.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("method status=%d allow=%q", res.Code, res.Header().Get("Allow"))
	}
}

func TestDownloadManifestTagMustMatchVersion(t *testing.T) {
	manifest := `{"version":"2.4.1","tag":"v2.4.2","published":"2026-07-14"}`
	checksums := strings.Repeat("a", 64) + "  wcf-client-windows-amd64.msi\n" +
		strings.Repeat("b", 64) + "  wcf-client-macos-universal\n" +
		strings.Repeat("c", 64) + "  wcf-sensor-chrome.zip\n"
	fixture := releaseMetadataFixture(t, manifest, checksums)
	defer fixture.Close()
	if _, err := fetchDownloadReleaseMetadata(t.Context(), fixture.Client(), fixture.URL); err == nil {
		t.Fatal("manifest with a mismatched immutable tag was accepted")
	}
}

func TestLinuxReleaseArtifactsAndSmokeClaimsStayBound(t *testing.T) {
	releaseWorkflow, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	ciWorkflow, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	for name, source := range map[string][]byte{"release": releaseWorkflow, "CI": ciWorkflow} {
		var document yaml.Node
		if err := yaml.Unmarshal(source, &document); err != nil {
			t.Fatalf("%s workflow is invalid YAML: %v", name, err)
		}
	}

	releaseText := string(releaseWorkflow)
	for _, required := range []string{
		"Install Linux package build tools",
		"Build Linux deb and rpm packages",
		"Native Linux deb install and package smoke",
		"./deployments/linux/build-packages.sh",
		"sudo apt-get install --no-install-recommends -y ./wcf-client-linux-amd64.deb",
		"systemd-analyze verify /usr/lib/systemd/user/wcf-client.service",
		"rpm2cpio",
		"sha256sum -- * > checksums.txt",
		`"schema_version": 3`,
	} {
		if !strings.Contains(releaseText, required) {
			t.Fatalf("release workflow is missing %q", required)
		}
	}
	manifestStart := strings.Index(releaseText, `"schema_version": 3`)
	if manifestStart < 0 {
		t.Fatal("release workflow is missing the schema-v3 manifest")
	}
	manifestText := releaseText[manifestStart:]
	for filename, validation := range map[string]string{
		"wcf-client-linux-amd64":     "build_smoke_passed",
		"wcf-client-linux-arm64":     "build_smoke_passed",
		"wcf-client-linux-amd64.deb": "install_smoke_passed",
		"wcf-client-linux-arm64.deb": "package_smoke_passed",
		"wcf-client-linux-amd64.rpm": "package_smoke_passed",
		"wcf-client-linux-arm64.rpm": "package_smoke_passed",
	} {
		marker := fmt.Sprintf("%q: {", filename)
		artifactStart := strings.Index(manifestText, marker)
		if artifactStart < 0 {
			t.Fatalf("release manifest is missing %s", filename)
		}
		artifactText := manifestText[artifactStart:]
		artifactEnd := strings.Index(artifactText, "},")
		if artifactEnd < 0 {
			t.Fatalf("release manifest entry for %s is incomplete", filename)
		}
		artifactText = artifactText[:artifactEnd]
		if !strings.Contains(artifactText, fmt.Sprintf(`"native_validation": %q`, validation)) {
			t.Fatalf("release manifest entry for %s does not claim %s: %s", filename, validation, artifactText)
		}
		if strings.Contains(artifactText, `"native_validation": "passed"`) {
			t.Fatalf("release manifest falsely claims full native E2E for %s", filename)
		}
		for _, binding := range []string{
			"\n            " + filename + "\n",
			"cp artifacts/linux-artifacts/" + filename + " release/" + filename,
		} {
			if !strings.Contains(releaseText, binding) {
				t.Fatalf("release workflow does not carry %s through artifact publication", filename)
			}
		}
	}

	ciText := string(ciWorkflow)
	for _, required := range []string{
		"Install Linux package build tools",
		"Linux native build and package smoke",
		"make wcf-client-linux-packages",
		"dpkg-deb --extract",
		"dpkg-deb --control",
		"rpm2cpio",
		"wcf-client 0.0.0",
	} {
		if !strings.Contains(ciText, required) {
			t.Fatalf("CI workflow is missing %q", required)
		}
	}
}

func TestGetStartedDisclosesArtifactVerificationAndPrerequisites(t *testing.T) {
	page := string(getStartedHTML)
	for _, required := range []string{
		`data-release-artifact="wcf-client-windows-amd64.msi"`,
		`data-release-artifact="wcf-client-macos-universal"`,
		`data-release-artifact="wcf-sensor-chrome.zip"`,
		`/api/downloads/metadata`,
		`data-release-checksum`,
		`data-release-signing`,
		`data-release-validation`,
		`data-download-checksums`,
		`data-i18n="dl.win.permissions"`,
		`data-i18n="dl.mac.permissions"`,
		`data-i18n="dl.linux.permissions"`,
		`data-i18n="dl.linux.raw.warning"`,
		`data-i18n="dl.ext.permissions"`,
		`data-tab="linux"`,
		`id="panel-linux"`,
		`sudo apt install ./wcf-client-linux-amd64.deb`,
		`Managed and approved custom rules publish in signed v2 bundles for local enforcement`,
		`Управляемые и одобренные пользовательские правила публикуются в подписанных пакетах v2 для локального применения`,
	} {
		if !strings.Contains(page, required) {
			t.Fatalf("get-started page is missing %q", required)
		}
	}
	if strings.Contains(page, "service registration is a separate elevated step") {
		t.Fatal("get-started page still advertises unsupported Windows service registration")
	}
	if strings.Contains(page, `#releaseMetadataStatus, .release-meta, .release-assurance, .dl-disclosure { display: none`) {
		t.Fatal("get-started page hides release provenance and permission disclosures")
	}
}

func TestWindowsReleaseSmokeAndManifestClaimStayBound(t *testing.T) {
	msiSource, err := os.ReadFile("../../deployments/msi/wcf-client.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Product struct {
			MajorUpgrade struct {
				Schedule string `xml:"Schedule,attr"`
			} `xml:"MajorUpgrade"`
			Properties []struct {
				ID             string `xml:"Id,attr"`
				Value          string `xml:"Value,attr"`
				Secure         string `xml:"Secure,attr"`
				RegistrySearch *struct {
					ID   string `xml:"Id,attr"`
					Name string `xml:"Name,attr"`
				} `xml:"RegistrySearch"`
			} `xml:"Property"`
			CustomActions []struct {
				ID          string `xml:"Id,attr"`
				FileKey     string `xml:"FileKey,attr"`
				BinaryKey   string `xml:"BinaryKey,attr"`
				ExeCommand  string `xml:"ExeCommand,attr"`
				Execute     string `xml:"Execute,attr"`
				Impersonate string `xml:"Impersonate,attr"`
				TSAware     string `xml:"TerminalServerAware,attr"`
				Return      string `xml:"Return,attr"`
				DllEntry    string `xml:"DllEntry,attr"`
			} `xml:"CustomAction"`
			InstallExecuteSequence struct {
				CustomActions []struct {
					Action    string `xml:"Action,attr"`
					Before    string `xml:"Before,attr"`
					After     string `xml:"After,attr"`
					Condition string `xml:",chardata"`
				} `xml:"Custom"`
			} `xml:"InstallExecuteSequence"`
		} `xml:"Product"`
	}
	if err := xml.Unmarshal(msiSource, &document); err != nil {
		t.Fatalf("MSI WiX source is invalid XML: %v", err)
	}
	if document.Product.MajorUpgrade.Schedule != "afterInstallExecuteAgain" {
		t.Fatalf("MajorUpgrade schedule=%q, want afterInstallExecuteAgain so old-product removal immediately follows an execute action", document.Product.MajorUpgrade.Schedule)
	}
	properties := make(map[string]struct {
		Value  string
		Secure string
	})
	ownerSIDSearchFound := false
	for _, property := range document.Product.Properties {
		if property.RegistrySearch != nil && property.ID != strings.ToUpper(property.ID) {
			t.Fatalf("AppSearch property %q must be uppercase so WiX accepts it as public", property.ID)
		}
		if property.RegistrySearch != nil && property.RegistrySearch.Name == "OwnerSID" {
			ownerSIDSearchFound = true
			if property.ID != "WCFOWNERSID" || property.Secure != "yes" {
				t.Fatalf("OwnerSID AppSearch property=%q Secure=%q, want WCFOWNERSID with Secure=yes", property.ID, property.Secure)
			}
		}
		properties[property.ID] = struct {
			Value  string
			Secure string
		}{Value: property.Value, Secure: property.Secure}
	}
	if skipLaunch := properties["WCF_SKIP_LAUNCH"]; skipLaunch.Value != "0" || skipLaunch.Secure != "yes" {
		t.Fatalf("WCF_SKIP_LAUNCH=%+v, want default 0 and Secure=yes", skipLaunch)
	}
	if !ownerSIDSearchFound {
		t.Fatal("MSI is missing the OwnerSID AppSearch property")
	}

	actionDefinitions := make(map[string]struct {
		FileKey     string
		BinaryKey   string
		ExeCommand  string
		Execute     string
		Impersonate string
		TSAware     string
		Return      string
		DllEntry    string
	})
	for _, action := range document.Product.CustomActions {
		actionDefinitions[action.ID] = struct {
			FileKey     string
			BinaryKey   string
			ExeCommand  string
			Execute     string
			Impersonate string
			TSAware     string
			Return      string
			DllEntry    string
		}{
			FileKey:     action.FileKey,
			BinaryKey:   action.BinaryKey,
			ExeCommand:  action.ExeCommand,
			Execute:     action.Execute,
			Impersonate: action.Impersonate,
			TSAware:     action.TSAware,
			Return:      action.Return,
			DllEntry:    action.DllEntry,
		}
	}
	cleanupDefinition := actionDefinitions["CleanupClientSecurity"]
	if cleanupDefinition.BinaryKey != "WCFClientEmbedded" || cleanupDefinition.ExeCommand != "--uninstall-cleanup --transactional-uninstall" ||
		cleanupDefinition.Execute != "deferred" || cleanupDefinition.Impersonate != "yes" ||
		cleanupDefinition.TSAware != "yes" || cleanupDefinition.Return != "check" {
		t.Fatalf("unexpected CleanupClientSecurity definition: %+v", cleanupDefinition)
	}
	launchDefinition := actionDefinitions["LaunchApp"]
	if launchDefinition.DllEntry != "WixShellExec" || launchDefinition.Impersonate != "yes" {
		t.Fatalf("unexpected LaunchApp definition: %+v", launchDefinition)
	}
	for actionID, command := range map[string]string{
		"PrepareClientUpgrade": "--prepare-upgrade",
		"RestoreClientUpgrade": "--restore-upgrade",
	} {
		definition, ok := actionDefinitions[actionID]
		if !ok {
			t.Fatalf("MSI is missing %s definition", actionID)
		}
		if definition.BinaryKey != "WCFClientEmbedded" || definition.ExeCommand != command ||
			definition.Execute != "immediate" || definition.Impersonate != "yes" || definition.Return != "check" {
			t.Fatalf("unexpected %s definition: %+v", actionID, definition)
		}
	}
	for actionID, expected := range map[string]struct {
		command string
		execute string
		result  string
	}{
		"PrepareClientUninstall":  {command: "--prepare-uninstall", execute: "deferred", result: "check"},
		"RollbackClientUninstall": {command: "--rollback-uninstall", execute: "rollback", result: "ignore"},
		"CommitClientUninstall":   {command: "--commit-uninstall", execute: "commit", result: "ignore"},
		"FinalizeClientUninstall": {command: "--finalize-uninstall", execute: "commit", result: "ignore"},
	} {
		definition, ok := actionDefinitions[actionID]
		if !ok {
			t.Fatalf("MSI is missing %s definition", actionID)
		}
		if definition.BinaryKey != "WCFClientEmbedded" || definition.ExeCommand != expected.command ||
			definition.Execute != expected.execute || definition.Impersonate != "yes" ||
			definition.TSAware != "yes" || definition.Return != expected.result {
			t.Fatalf("unexpected %s definition: %+v", actionID, definition)
		}
	}
	for actionID, expected := range map[string]struct {
		command string
		execute string
		result  string
	}{
		"RollbackMachineTrust":           {command: "--msi-machine-trust-rollback", execute: "rollback", result: "ignore"},
		"RecoverInterruptedMachineTrust": {command: "--msi-machine-trust-recover", execute: "deferred", result: "check"},
		"BeginMachineTrustCleanup":       {command: "--msi-machine-trust-begin", execute: "deferred", result: "check"},
		"CommitMachineTrustCleanup":      {command: "--msi-machine-trust-commit", execute: "commit", result: "ignore"},
	} {
		definition, ok := actionDefinitions[actionID]
		if !ok {
			t.Fatalf("MSI is missing %s definition", actionID)
		}
		if definition.BinaryKey != "WCFClientEmbedded" || definition.ExeCommand != expected.command ||
			definition.Execute != expected.execute || definition.Impersonate != "no" || definition.Return != expected.result {
			t.Fatalf("unexpected privileged %s definition: %+v", actionID, definition)
		}
	}
	for actionID, command := range map[string]string{
		"ValidateInstallUserContext": `--validate-msi-user-context --expected-msi-user-sid="[UserSID]"`,
		"ValidateLegacyUpgradeOwner": `--validate-msi-user-context --expected-msi-user-sid="[UserSID]" --require-legacy-profile`,
		"ValidateCleanupUserContext": `--validate-msi-user-context --expected-msi-user-sid="[UserSID]" --validate-uninstall-state`,
	} {
		definition, ok := actionDefinitions[actionID]
		if !ok {
			t.Fatalf("MSI is missing %s definition", actionID)
		}
		if definition.BinaryKey != "WCFClientEmbedded" || definition.ExeCommand != command ||
			definition.Execute != "immediate" || definition.Impersonate != "yes" || definition.Return != "check" {
			t.Fatalf("unexpected %s definition: %+v", actionID, definition)
		}
	}

	sequenceActions := make(map[string]struct {
		Before    string
		After     string
		Condition string
	})
	for _, action := range document.Product.InstallExecuteSequence.CustomActions {
		sequenceActions[action.Action] = struct {
			Before    string
			After     string
			Condition string
		}{
			Before:    action.Before,
			After:     action.After,
			Condition: strings.Join(strings.Fields(action.Condition), " "),
		}
	}
	cleanup, ok := sequenceActions["CleanupClientSecurity"]
	if !ok {
		t.Fatal("MSI execute sequence is missing CleanupClientSecurity")
	}
	if cleanup.Before != "CommitClientUninstall" {
		t.Fatalf("CleanupClientSecurity Before=%q, want CommitClientUninstall", cleanup.Before)
	}
	if cleanup.Condition != `(REMOVE~="ALL") AND (NOT UPGRADINGPRODUCTCODE)` {
		t.Fatalf("CleanupClientSecurity condition=%q; major upgrades must preserve enrollment and routing state", cleanup.Condition)
	}
	trueUninstallCondition := `(REMOVE~="ALL") AND (NOT UPGRADINGPRODUCTCODE)`
	for actionID, expected := range map[string]struct {
		before string
		after  string
	}{
		"ValidateCleanupUserContext":     {before: "WixCloseApplications"},
		"RollbackClientUninstall":        {before: "RollbackMachineTrust"},
		"RollbackMachineTrust":           {before: "RecoverInterruptedMachineTrust"},
		"RecoverInterruptedMachineTrust": {before: "PrepareClientUninstall"},
		"PrepareClientUninstall":         {before: "BeginMachineTrustCleanup"},
		"BeginMachineTrustCleanup":       {before: "CleanupClientSecurity"},
		"CleanupClientSecurity":          {before: "CommitClientUninstall"},
		"CommitClientUninstall":          {before: "CommitMachineTrustCleanup"},
		"CommitMachineTrustCleanup":      {before: "FinalizeClientUninstall"},
		"FinalizeClientUninstall":        {before: "RemoveRegistryValues"},
	} {
		sequence, ok := sequenceActions[actionID]
		if !ok {
			t.Fatalf("MSI execute sequence is missing %s", actionID)
		}
		if sequence.Before != expected.before || sequence.After != expected.after || sequence.Condition != trueUninstallCondition {
			t.Fatalf("unexpected %s sequence: %+v", actionID, sequence)
		}
	}
	prepare, ok := sequenceActions["PrepareClientUpgrade"]
	if !ok {
		t.Fatal("MSI execute sequence is missing PrepareClientUpgrade")
	}
	if prepare.Before != "InstallExecuteAgain" || prepare.Condition != "WIX_UPGRADE_DETECTED" {
		t.Fatalf("unexpected PrepareClientUpgrade sequence: %+v", prepare)
	}
	restore, ok := sequenceActions["RestoreClientUpgrade"]
	if !ok {
		t.Fatal("MSI execute sequence is missing RestoreClientUpgrade")
	}
	if restore.After != "RemoveExistingProducts" || restore.Condition != "WIX_UPGRADE_DETECTED" {
		t.Fatalf("unexpected RestoreClientUpgrade sequence: %+v", restore)
	}
	launch, ok := sequenceActions["LaunchApp"]
	if !ok {
		t.Fatal("MSI execute sequence is missing LaunchApp")
	}
	if launch.After != "InstallFinalize" {
		t.Fatalf("LaunchApp After=%q, want InstallFinalize", launch.After)
	}
	if launch.Condition != `(NOT REMOVE~="ALL") AND (WCF_SKIP_LAUNCH <> "1")` {
		t.Fatalf("LaunchApp condition=%q; installs/upgrades should launch while removals and opted-out smoke runs should not", launch.Condition)
	}
	workflow, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflowDocument yaml.Node
	if err := yaml.Unmarshal(workflow, &workflowDocument); err != nil {
		t.Fatalf("release workflow is invalid YAML: %v", err)
	}
	workflowText := string(workflow)
	for _, required := range []string{
		"Native Windows MSI enrollment smoke",
		"Native Windows certificate-store checks",
		"TestNativeWindowsCertificateStoreInstallIsExactAndIdempotent",
		"TestNativeWindowsMachineTrustHelperRoundTrip",
		"WCF_TEST_LOCAL_MACHINE_ROOT: '1'",
		"go test -count=1 -timeout 120s ./cmd/wcf-client",
		"Windows 32-bit trust-helper compile check",
		`$env:GOARCH = '386'`,
		`$env:CGO_ENABLED = '0'`,
		`go test -c -o "$env:RUNNER_TEMP\wcf-client-windows-386.test.exe" ./cmd/wcf-client`,
		"TestCAStartupLockSerializesAndReleases",
		"TestClientInstanceLockIsExclusiveAndReleased",
		"WCF_SKIP_LAUNCH=1",
		"WaitForExit(120000)",
		"smoke-expired-app",
		"smoke-mismatch-app",
		`"native_validation": "upgrade_smoke_passed"`,
		"Download v1.0.9 upgrade fixture",
		"Native Windows v1.0.9 MSI upgrade preserves enrollment",
		"9474A7B8A6D1114B011528C86AFF10F8DD7C60748225D0553C295CBA8DE1883F",
		"WCF-upgrade-backup",
		"legacy_upgrade_cleanup_bypassed",
		"Windows system proxy did not resolve Claude through WCF",
		"release-smoke-block",
		"DISABLEROLLBACK=1",
		"CurrentMSIInstalled",
		"WCF-uninstall-backup",
		"CommitClientUninstall',",
		"CommitMachineTrustCleanup',",
		"FinalizeClientUninstall'",
		`Executing op: CustomActionSchedule\(Action=`,
		"MSI uninstall log did not record InstallFinalize execution",
		"MSI commit actions did not execute in durable user/machine/finalizer order",
		"Active-routing uninstall left protected machine CA ownership residue behind",
		"[Environment+SpecialFolder]::CommonPrograms",
		"WebCook Firewall Dashboard.lnk",
		"WCF Dashboard.lnk",
		"WScript.Shell",
		"shortcut.WorkingDirectory",
		"HKCU:\\Software\\WCF start_menu_installed=1",
		`$key.PSObject.Properties[$Name]`,
		"Assert-CurrentStartMenuInstalled 'Fresh MSI install'",
		"Assert-CurrentStartMenuInstalled 'Rejected rollback-disabled uninstall'",
		"Assert-CurrentStartMenuRemoved 'Active-routing true uninstall'",
		"Assert-LegacyStartMenuInstalled 'v1.0.9 fixture install'",
		"Assert-CurrentStartMenuInstalled 'v1.0.9 major upgrade'",
		"Assert-CurrentStartMenuRemoved 'Upgraded-client true uninstall'",
		`CurrentVersion\ProfileList\$currentUserSID`,
		"$policyProfileRoot = $nativeAppDataRoot",
		"$activeProfileRoot = $policyProfileRoot",
		"$routingAttempted = $true",
		"$startupProtectionReady = $false",
		"-not $status.routing_busy",
		"-not $status.tls_trust_cleanup_required",
		"Write-NativeRoutingDiagnostics 'startup protection activation'",
		"Write-NativeRoutingDiagnostics 'machine trust placement'",
		"Write-NativeRoutingDiagnostics 'machine trust removal'",
		"status_error=",
		"ca_thumbprint=",
		"local_machine_root_present=",
		"legacy_current_user_root_present=",
		"cleanup_marker_present=",
		`HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates\$policyCAThumbprint`,
		"ca-trust-cleanup-required.json",
		"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
		"hkcu_internet_settings pac=",
		"hkcu_environment $name=$valueState",
		"Get-Process -Name 'certutil'",
		"client stdout",
		"client stderr",
		"client log",
		"if (($routingAttempted -or $routingEnabled)",
		"Upload native Windows smoke failure diagnostics",
		"windows-native-smoke-failure-${{ github.run_id }}-${{ github.run_attempt }}",
		"wcf-native-routing-diagnostics.txt",
	} {
		if !strings.Contains(workflowText, required) {
			t.Fatalf("release workflow is missing %q", required)
		}
	}
	if count := strings.Count(workflowText, "[Environment+SpecialFolder]::CommonPrograms"); count < 2 {
		t.Fatalf("release workflow resolves the per-machine ProgramMenuFolder %d times, want both fresh-install and upgrade smoke coverage", count)
	}
	if count := strings.Count(workflowText, "function Get-WCFUserMarker([string] $Name)"); count != 2 {
		t.Fatalf("release workflow defines WCF marker lookup %d times, want both native smoke jobs", count)
	}
	if count := strings.Count(workflowText, `$key.PSObject.Properties[$Name]`); count != 2 {
		t.Fatalf("release workflow performs property-safe WCF marker lookup %d times, want both helper copies", count)
	}
	if count := strings.Count(workflowText, `if (-not (Test-Path $keyPath)) { return $null }`); count != 2 {
		t.Fatalf("release workflow handles an absent WCF marker key %d times, want both helper copies", count)
	}
	if count := strings.Count(workflowText, `Get-ItemProperty $keyPath -ErrorAction Stop`); count != 2 {
		t.Fatalf("release workflow reads the WCF marker key safely %d times, want both helper copies", count)
	}
	if strings.Contains(workflowText, `Get-ItemPropertyValue 'HKCU:\Software\WCF' -Name $Name`) {
		t.Fatal("release workflow still uses Get-ItemPropertyValue for an expected-missing WCF marker")
	}
	if strings.Contains(workflowText, "[string] $Host") {
		t.Fatal("release workflow shadows PowerShell's read-only $Host automatic variable")
	}
	if count := strings.Count(workflowText, "[string] $RequestHost"); count != 2 {
		t.Fatalf("release workflow declares the PAC request host safely %d times, want evaluator and assertion helpers", count)
	}
	if count := strings.Count(workflowText, "[object] $PACContent"); count != 2 ||
		!strings.Contains(workflowText, "$PACContent -is [byte[]]") ||
		!strings.Contains(workflowText, "[Text.Encoding]::UTF8.GetString($PACContent)") {
		t.Fatal("release workflow does not decode byte-backed PAC responses before Windows Script Host evaluation")
	}
	if strings.Contains(workflowText, "[string] $PACText") {
		t.Fatal("release workflow still coerces byte-backed PAC content to the literal System.Byte[] string")
	}

	startupActivation := strings.Index(workflowText, `$startupProtectionReady = $false`)
	if startupActivation < 0 {
		t.Fatal("release workflow is missing the automatic startup protection wait")
	}
	beforeActivation := workflowText[:startupActivation]
	canonicalProfile := strings.LastIndex(beforeActivation, "$policyProfileRoot = $nativeAppDataRoot")
	activeProfile := strings.LastIndex(beforeActivation, "$activeProfileRoot = $policyProfileRoot")
	routingAttempted := strings.LastIndex(beforeActivation, "$routingAttempted = $true")
	if canonicalProfile < 0 || activeProfile < canonicalProfile || routingAttempted < activeProfile {
		t.Fatal("native smoke must bind the canonical owner profile and mark routing attempted before waiting for startup protection")
	}
	afterActivation := workflowText[startupActivation:]
	diagnostics := strings.Index(afterActivation, "Write-NativeRoutingDiagnostics 'startup protection activation'")
	partialCleanup := strings.Index(afterActivation, "if (($routingAttempted -or $routingEnabled)")
	if diagnostics < 0 || partialCleanup < diagnostics {
		t.Fatal("startup routing failures must emit diagnostics before partial-attempt cleanup")
	}
	cleanupBlock := afterActivation[partialCleanup:]
	if !strings.Contains(cleanupBlock, `-Body '{"enable":false}'`) ||
		!strings.Contains(cleanupBlock, `-Body '{"action":"remove"}'`) {
		t.Fatal("partial-attempt cleanup must remove both system routing and CA trust")
	}

	activeUninstall := strings.Index(workflowText, "# Recreate an active protected state")
	if activeUninstall < 0 {
		t.Fatal("release workflow is missing the active-routing uninstall setup")
	}
	activeUninstallBlock := workflowText[activeUninstall:]
	rollbackDisabled := strings.Index(activeUninstallBlock, "$rollbackDisabledLog")
	if rollbackDisabled < 0 {
		t.Fatal("active-routing uninstall setup is missing its rollback-disabled boundary")
	}
	activeUninstallSetup := activeUninstallBlock[:rollbackDisabled]
	activeAttempted := strings.Index(activeUninstallSetup, "$routingAttempted = $true")
	activeProtectionWait := strings.Index(activeUninstallSetup, "$activeProtectionReady = $false")
	if activeAttempted < 0 || activeProtectionWait < activeAttempted {
		t.Fatal("active-routing uninstall must mark automatic routing attempted before waiting for startup protection")
	}
	for _, required := range []string{
		"-not $status.routing_busy",
		"$status.system_proxy_set",
		"$status.routing_state -eq 'ready'",
		"-not $status.routing_partial",
		"$status.tls_trusted",
		"-not $status.tls_trust_cleanup_required",
		"$status.enforcement_ready",
		"Write-NativeRoutingDiagnostics 'active-uninstall startup protection'",
	} {
		if !strings.Contains(activeUninstallSetup, required) {
			t.Fatalf("active-routing uninstall startup wait is missing %q", required)
		}
	}
	if strings.Contains(activeUninstallSetup, `-Body '{"enable":true}'`) {
		t.Fatal("active-routing uninstall must not race automatic startup with a duplicate routing mutation")
	}

	proxyResolution := strings.Index(afterActivation, "Windows system proxy did not resolve Claude through WCF")
	tlsBlock := strings.Index(afterActivation, "Inspected HTTPS policy result was status=")
	recentRequest := strings.Index(afterActivation, "Inspected Claude block was not recorded in Recent Requests")
	if proxyResolution < 0 || tlsBlock < proxyResolution || recentRequest < tlsBlock {
		t.Fatal("native diagnostics hardening must retain ordered OS routing, inspected TLS, and Recent Requests assertions")
	}

	diagnosticUpload := strings.Index(workflowText, "- name: Upload native Windows smoke failure diagnostics")
	upgradeSmoke := strings.Index(workflowText, "- name: Native Windows v1.0.9 MSI upgrade preserves enrollment")
	if diagnosticUpload < startupActivation || upgradeSmoke < diagnosticUpload {
		t.Fatal("native failure diagnostics must upload immediately before the upgrade smoke")
	}
	uploadStep := workflowText[diagnosticUpload:upgradeSmoke]
	if !strings.Contains(uploadStep, "if: failure()") ||
		!strings.Contains(uploadStep, "continue-on-error: true") ||
		!strings.Contains(uploadStep, "if-no-files-found: warn") {
		t.Fatal("native diagnostics upload must run only on failure and must not mask the original smoke failure")
	}
}
