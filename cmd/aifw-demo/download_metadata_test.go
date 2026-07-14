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
	"strings"
	"testing"
)

func releaseMetadataFixture(t *testing.T, manifest, checksums string) *httptest.Server {
	t.Helper()
	if checksums != "" && !strings.Contains(checksums, "version.json") {
		checksums = checksumFor([]byte(manifest)) + "  version.json\n" + checksums
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(manifest))
		case "/checksums.txt":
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

func TestDownloadMetadataUsesPublishedManifestAndChecksums(t *testing.T) {
	windowsHash := strings.Repeat("a", 64)
	macHash := strings.Repeat("b", 64)
	extensionHash := strings.Repeat("c", 64)
	fixture := releaseMetadataFixture(t, `{
		"version":"2.4.1",
		"published":"2026-07-14",
		"channel":"evaluation",
		"artifacts":{
			"wcf-client-windows-amd64.msi":{"signing":"authenticode_verified","native_validation":"enrollment_smoke_passed"},
			"wcf-client-macos-universal":{"signing":"unsigned","native_validation":"not_run"},
			"wcf-sensor-chrome.zip":{"signing":"unpublished","native_validation":"not_applicable"}
		}
	}`, windowsHash+"  wcf-client-windows-amd64.msi\n"+
		macHash+"  wcf-client-macos-universal\n"+
		extensionHash+"  wcf-sensor-chrome.zip\n")
	defer fixture.Close()

	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL)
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
	if metadata.Version != "2.4.1" || metadata.ReleaseDate != "2026-07-14" || metadata.Channel != "evaluation" {
		t.Fatalf("unexpected release metadata: %+v", metadata)
	}
	if metadata.ChecksumsURL != "/downloads/checksums.txt" || len(metadata.Artifacts) != 3 {
		t.Fatalf("unexpected artifact metadata: %+v", metadata)
	}
	windows := metadata.Artifacts[0]
	if windows.Filename != "wcf-client-windows-amd64.msi" || windows.SHA256 != windowsHash ||
		windows.SigningState != "authenticode_verified" || windows.NativeValidationState != "enrollment_smoke_passed" {
		t.Fatalf("unexpected Windows metadata: %+v", windows)
	}
}

func TestLegacyDownloadManifestDoesNotInventAssurance(t *testing.T) {
	checksums := ""
	for index, filename := range requiredDownloadArtifacts {
		checksums += strings.Repeat(string(rune('a'+index)), 64) + "  " + filename + "\n"
	}
	fixture := releaseMetadataFixture(t,
		`{"version":"1.0.7","published":"2026-07-13"}`,
		checksums,
	)
	defer fixture.Close()

	metadata, err := fetchDownloadReleaseMetadata(context.Background(), fixture.Client(), fixture.URL)
	if err != nil {
		t.Fatal(err)
	}
	if metadata.Channel != "evaluation" {
		t.Fatalf("legacy channel = %q, want evaluation", metadata.Channel)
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
	if len(metadata.Artifacts) != len(requiredDownloadArtifacts) {
		t.Fatalf("artifact count = %d, want %d", len(metadata.Artifacts), len(requiredDownloadArtifacts))
	}
	t.Logf("release %s published %s; assurance=%s/%s", metadata.Version, metadata.ReleaseDate,
		metadata.Artifacts[0].SigningState, metadata.Artifacts[0].NativeValidationState)
}

func TestDownloadMetadataRejectsIncompleteOrAmbiguousRelease(t *testing.T) {
	validChecksums := strings.Repeat("a", 64) + "  wcf-client-windows-amd64.msi\n" +
		strings.Repeat("b", 64) + "  wcf-client-macos-universal\n" +
		strings.Repeat("c", 64) + "  wcf-sensor-chrome.zip\n"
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
	t.Setenv("WCF_DOWNLOAD_BASE_URL", fixture.URL)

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
		`data-i18n="dl.win.permissions"`,
		`data-i18n="dl.mac.permissions"`,
		`data-i18n="dl.ext.permissions"`,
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
}

func TestWindowsReleaseSmokeAndManifestClaimStayBound(t *testing.T) {
	msiSource, err := os.ReadFile("../../deployments/msi/wcf-client.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var document struct{}
	if err := xml.Unmarshal(msiSource, &document); err != nil {
		t.Fatalf("MSI WiX source is invalid XML: %v", err)
	}
	for _, required := range []string{
		`<Property Id="WCF_SKIP_LAUNCH" Value="0" Secure="yes" />`,
		`WCF_SKIP_LAUNCH &lt;&gt; "1"`,
	} {
		if !strings.Contains(string(msiSource), required) {
			t.Fatalf("MSI source is missing %q", required)
		}
	}

	workflow, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"Native Windows MSI enrollment smoke",
		"WCF_SKIP_LAUNCH=1",
		"WaitForExit(120000)",
		"smoke-expired-app",
		"smoke-mismatch-app",
		`"native_validation": "enrollment_smoke_passed"`,
	} {
		if !strings.Contains(string(workflow), required) {
			t.Fatalf("release workflow is missing %q", required)
		}
	}
}
