package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	maxReleaseManifestBytes    = 32 << 10
	maxReleaseChecksumsBytes   = 64 << 10
	maxReleaseArtifactBytes    = 1 << 30
	legacyMacOSArtifact        = "wcf-client-macos-universal"
	macOSPackageArtifact       = "wcf-client-macos-universal.pkg"
	macOSQualificationArtifact = "wcf-client-macos-universal.pkg.qualification.json"
	macOSDownloadAlias         = "@macos-installer"
)

var (
	releaseVersionPattern         = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	releaseChecksumPattern        = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errReleaseArtifactUnpublished = errors.New("requested release artifact is not published")
)

type releaseManifestArtifact struct {
	Signing          string `json:"signing"`
	NativeValidation string `json:"native_validation"`
	SHA256           string `json:"sha256"`
	Qualification    struct {
		Filename string `json:"filename"`
		SHA256   string `json:"sha256"`
	} `json:"qualification"`
}

type releaseManifest struct {
	SchemaVersion int                                `json:"schema_version"`
	Version       string                             `json:"version"`
	Tag           string                             `json:"tag"`
	Published     string                             `json:"published"`
	Channel       string                             `json:"channel"`
	Artifacts     map[string]releaseManifestArtifact `json:"artifacts"`
}

type downloadArtifactMetadata struct {
	Filename              string `json:"filename"`
	SHA256                string `json:"sha256"`
	DownloadURL           string `json:"download_url"`
	SigningState          string `json:"signing_state"`
	NativeValidationState string `json:"native_validation_state"`
}

type downloadReleaseMetadata struct {
	SchemaVersion int                        `json:"schema_version"`
	Version       string                     `json:"version"`
	ReleaseDate   string                     `json:"release_date"`
	Channel       string                     `json:"channel"`
	ChecksumsURL  string                     `json:"checksums_url"`
	Artifacts     []downloadArtifactMetadata `json:"artifacts"`
	releaseTag    string
	checksumsSum  string
}

type resolvedReleaseDownload struct {
	url      string
	filename string
	checksum string
}

var requiredDownloadArtifacts = []string{
	"wcf-client-windows-amd64.msi",
	legacyMacOSArtifact,
	"wcf-sensor-chrome.zip",
}

var releaseDownloadArtifactOrder = []string{
	"wcf-client-windows-amd64.msi",
	legacyMacOSArtifact,
	macOSPackageArtifact,
	"wcf-client-linux-amd64",
	"wcf-client-linux-arm64",
	"wcf-client-linux-amd64.deb",
	"wcf-client-linux-arm64.deb",
	"wcf-client-linux-amd64.rpm",
	"wcf-client-linux-arm64.rpm",
	"wcf-sensor-chrome.zip",
}

var downloadArtifactRoutes = map[string]string{
	"wcf-client-windows-amd64.msi": "/downloads/wcf-client.msi",
	legacyMacOSArtifact:            "/downloads/wcf-client-macos",
	macOSPackageArtifact:           "/downloads/wcf-client-macos",
	"wcf-client-linux-amd64":       "/downloads/wcf-client-linux-amd64",
	"wcf-client-linux-arm64":       "/downloads/wcf-client-linux-arm64",
	"wcf-client-linux-amd64.deb":   "/downloads/wcf-client-linux-amd64.deb",
	"wcf-client-linux-arm64.deb":   "/downloads/wcf-client-linux-arm64.deb",
	"wcf-client-linux-amd64.rpm":   "/downloads/wcf-client-linux-amd64.rpm",
	"wcf-client-linux-arm64.rpm":   "/downloads/wcf-client-linux-arm64.rpm",
	"wcf-sensor-chrome.zip":        "/downloads/wcf-sensor-chrome.zip",
}

func newReleaseMetadataHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 4 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Release metadata and artifacts are published together. Following a
			// redirect would make that same-origin binding ambiguous.
			return http.ErrUseLastResponse
		},
	}
}

func (s *demoServer) handleDownloadMetadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	base, err := wcfDownloadBase()
	if err != nil {
		writeDownloadMetadataUnavailable(w)
		return
	}
	client := s.downloadHTTPClient
	if client == nil {
		client = newReleaseMetadataHTTPClient()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	metadata, err := fetchDownloadReleaseMetadata(ctx, client, base)
	if err != nil {
		writeDownloadMetadataUnavailable(w)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, metadata)
}

func writeDownloadMetadataUnavailable(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "60")
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"code":  "release_metadata_unavailable",
		"error": "published release metadata is temporarily unavailable",
	})
}

func fetchDownloadReleaseMetadata(ctx context.Context, client *http.Client, base string) (downloadReleaseMetadata, error) {
	if client == nil {
		return downloadReleaseMetadata{}, errors.New("release metadata client is required")
	}
	manifestBody, err := fetchReleaseFile(ctx, client, base+"/version.json", maxReleaseManifestBytes)
	if err != nil {
		return downloadReleaseMetadata{}, fmt.Errorf("fetch release manifest: %w", err)
	}
	checksumsBody, err := fetchReleaseFile(ctx, client, base+"/checksums.txt", maxReleaseChecksumsBytes)
	if err != nil {
		return downloadReleaseMetadata{}, fmt.Errorf("fetch release checksums: %w", err)
	}

	var manifest releaseManifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil {
		return downloadReleaseMetadata{}, fmt.Errorf("parse release manifest: %w", err)
	}
	if manifest.SchemaVersion < 0 || manifest.SchemaVersion > 4 {
		return downloadReleaseMetadata{}, errors.New("release manifest has an unsupported schema version")
	}
	manifest.Version = strings.TrimSpace(manifest.Version)
	if !releaseVersionPattern.MatchString(manifest.Version) {
		return downloadReleaseMetadata{}, errors.New("release manifest has an invalid version")
	}
	manifest.Tag = strings.TrimSpace(manifest.Tag)
	expectedTag := "v" + manifest.Version
	if manifest.Tag == "" {
		// Schema-v1 manifests predate the explicit tag field. A semver-derived
		// tag is the only legacy fallback because it cannot select a mutable key.
		manifest.Tag = expectedTag
	}
	if manifest.Tag != expectedTag {
		return downloadReleaseMetadata{}, errors.New("release manifest tag does not match its version")
	}
	manifest.Published = strings.TrimSpace(manifest.Published)
	if _, err := time.Parse(time.DateOnly, manifest.Published); err != nil {
		return downloadReleaseMetadata{}, errors.New("release manifest has an invalid publication date")
	}
	channel := strings.ToLower(strings.TrimSpace(manifest.Channel))
	if channel == "" {
		// Manifests published before the assurance schema were evaluation
		// releases. Do not upgrade that legacy state to a production claim.
		channel = "evaluation"
	}
	if channel != "evaluation" && channel != "production" {
		return downloadReleaseMetadata{}, errors.New("release manifest has an invalid channel")
	}

	checksums, err := parseReleaseChecksums(checksumsBody)
	if err != nil {
		return downloadReleaseMetadata{}, err
	}
	manifestChecksum := fmt.Sprintf("%x", sha256.Sum256(manifestBody))
	if checksums["version.json"] != manifestChecksum {
		return downloadReleaseMetadata{}, errors.New("release manifest does not match the published checksum set")
	}
	artifactFilenames := releaseDownloadArtifactsForSchema(manifest.SchemaVersion)
	artifacts := make([]downloadArtifactMetadata, 0, len(artifactFilenames))
	for _, filename := range artifactFilenames {
		checksum, hasChecksum := checksums[filename]
		assurance, hasAssurance := manifest.Artifacts[filename]
		required := requiredReleaseDownloadArtifact(manifest.SchemaVersion, filename)
		if !required && manifest.SchemaVersion < 2 && !hasAssurance {
			// Legacy releases checksummed raw Linux binaries before artifact
			// assurance existed. Keep baseline downloads usable, but do not
			// surface an unattested optional artifact through a new route.
			continue
		}
		if !required && !hasChecksum && !hasAssurance {
			continue
		}
		if !hasChecksum || !releaseChecksumPattern.MatchString(checksum) {
			return downloadReleaseMetadata{}, fmt.Errorf("release checksum missing for %s", filename)
		}
		if !hasAssurance && manifest.SchemaVersion >= 3 {
			return downloadReleaseMetadata{}, fmt.Errorf("release assurance missing for %s", filename)
		}
		if !required && !hasAssurance {
			return downloadReleaseMetadata{}, fmt.Errorf("optional release artifact assurance missing for %s", filename)
		}
		signing, err := normalizedSigningState(assurance.Signing)
		if err != nil {
			return downloadReleaseMetadata{}, fmt.Errorf("%s: %w", filename, err)
		}
		validation, err := normalizedNativeValidationState(assurance.NativeValidation)
		if err != nil {
			return downloadReleaseMetadata{}, fmt.Errorf("%s: %w", filename, err)
		}
		if channel == "production" && !validProductionArtifactAssurance(filename, signing, validation) {
			return downloadReleaseMetadata{}, fmt.Errorf("production assurance is incomplete for %s", filename)
		}
		if manifest.SchemaVersion >= 4 && filename == macOSPackageArtifact {
			artifactDigest := strings.ToLower(strings.TrimSpace(assurance.SHA256))
			qualificationFilename := strings.TrimSpace(assurance.Qualification.Filename)
			qualificationDigest := strings.ToLower(strings.TrimSpace(assurance.Qualification.SHA256))
			if artifactDigest != checksum {
				return downloadReleaseMetadata{}, errors.New("macOS package assurance does not match its published checksum")
			}
			if qualificationFilename != macOSQualificationArtifact ||
				!releaseChecksumPattern.MatchString(qualificationDigest) ||
				checksums[qualificationFilename] != qualificationDigest {
				return downloadReleaseMetadata{}, errors.New("macOS qualification assurance does not match its published checksum")
			}
		}
		if manifest.SchemaVersion >= 4 && filename == "wcf-sensor-chrome.zip" {
			artifactDigest := strings.ToLower(strings.TrimSpace(assurance.SHA256))
			if artifactDigest != checksum {
				return downloadReleaseMetadata{}, errors.New("chrome extension assurance does not match its published checksum")
			}
		}
		artifacts = append(artifacts, downloadArtifactMetadata{
			Filename:              filename,
			SHA256:                checksum,
			DownloadURL:           versionedDownloadURL(downloadArtifactRoutes[filename], manifest.Version),
			SigningState:          signing,
			NativeValidationState: validation,
		})
	}

	return downloadReleaseMetadata{
		SchemaVersion: manifest.SchemaVersion,
		Version:       manifest.Version,
		ReleaseDate:   manifest.Published,
		Channel:       channel,
		ChecksumsURL:  versionedDownloadURL("/downloads/checksums.txt", manifest.Version),
		Artifacts:     artifacts,
		releaseTag:    manifest.Tag,
		checksumsSum:  fmt.Sprintf("%x", sha256.Sum256(checksumsBody)),
	}, nil
}

func requiredReleaseDownloadArtifact(schemaVersion int, filename string) bool {
	if !releaseArtifactAppliesToSchema(schemaVersion, filename) {
		return false
	}
	if schemaVersion >= 3 {
		// Schema v4 can describe a stable Windows/Linux/extension release while
		// macOS remains an opt-in alpha. If the package is present, its checksum,
		// notarization, and qualification binding are still mandatory below.
		if schemaVersion >= 4 && filename == macOSPackageArtifact {
			return false
		}
		for _, candidate := range releaseDownloadArtifactOrder {
			if filename == candidate {
				return true
			}
		}
		return false
	}
	for _, candidate := range requiredDownloadArtifacts {
		if filename == candidate {
			return true
		}
	}
	return false
}

func releaseArtifactAppliesToSchema(schemaVersion int, filename string) bool {
	switch filename {
	case legacyMacOSArtifact:
		return schemaVersion < 4
	case macOSPackageArtifact:
		return schemaVersion >= 4
	default:
		return true
	}
}

func releaseDownloadArtifactsForSchema(schemaVersion int) []string {
	artifacts := make([]string, 0, len(releaseDownloadArtifactOrder))
	for _, filename := range releaseDownloadArtifactOrder {
		if releaseArtifactAppliesToSchema(schemaVersion, filename) {
			artifacts = append(artifacts, filename)
		}
	}
	return artifacts
}

func versionedDownloadURL(route, version string) string {
	return route + "?version=" + url.QueryEscape(version)
}

func immutableReleaseBase(latestBase, tag string) (string, error) {
	u, err := url.Parse(latestBase)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid release base URL")
	}
	if !strings.HasSuffix(u.Path, "/latest") {
		return "", errors.New("release base URL must end in /latest")
	}
	version := strings.TrimPrefix(tag, "v")
	if tag != "v"+version || !releaseVersionPattern.MatchString(version) {
		return "", errors.New("invalid immutable release tag")
	}
	u.Path = strings.TrimSuffix(u.Path, "/latest") + "/" + tag
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func resolveReleaseDownload(ctx context.Context, client *http.Client, latestBase, filename, requestedVersion string) (resolvedReleaseDownload, error) {
	if filename != "checksums.txt" && filename != macOSDownloadAlias {
		if _, ok := downloadArtifactRoutes[filename]; !ok {
			return resolvedReleaseDownload{}, errors.New("unknown release artifact")
		}
	}

	metadataBase := latestBase
	if requestedVersion != "" {
		if !releaseVersionPattern.MatchString(requestedVersion) {
			return resolvedReleaseDownload{}, errors.New("invalid requested release version")
		}
		var err error
		metadataBase, err = immutableReleaseBase(latestBase, "v"+requestedVersion)
		if err != nil {
			return resolvedReleaseDownload{}, err
		}
	}

	metadata, err := fetchDownloadReleaseMetadata(ctx, client, metadataBase)
	if err != nil {
		return resolvedReleaseDownload{}, err
	}
	if requestedVersion != "" && metadata.Version != requestedVersion {
		return resolvedReleaseDownload{}, errors.New("immutable release metadata does not match the requested version")
	}
	if filename == macOSDownloadAlias {
		if downloadReleaseContainsArtifact(metadata, macOSPackageArtifact) {
			filename = macOSPackageArtifact
		} else {
			return resolvedReleaseDownload{}, errReleaseArtifactUnpublished
		}
	}
	immutableBase, err := immutableReleaseBase(latestBase, metadata.releaseTag)
	if err != nil {
		return resolvedReleaseDownload{}, err
	}
	if requestedVersion == "" {
		immutableMetadata, err := fetchDownloadReleaseMetadata(ctx, client, immutableBase)
		if err != nil {
			return resolvedReleaseDownload{}, fmt.Errorf("validate immutable release metadata: %w", err)
		}
		if !sameDownloadReleaseMetadata(metadata, immutableMetadata) {
			return resolvedReleaseDownload{}, errors.New("latest and immutable release metadata do not match")
		}
	}
	if filename == "checksums.txt" {
		return resolvedReleaseDownload{
			url:      immutableBase + "/checksums.txt",
			filename: "checksums.txt",
			checksum: metadata.checksumsSum,
		}, nil
	}
	artifact, ok := downloadReleaseArtifact(metadata, filename)
	if !ok || !releaseArtifactEnabledForDirectDownload(artifact) {
		return resolvedReleaseDownload{}, errReleaseArtifactUnpublished
	}
	return resolvedReleaseDownload{
		url:      immutableBase + "/" + filename,
		filename: filename,
		checksum: artifact.SHA256,
	}, nil
}

func resolveReleaseDownloadURL(ctx context.Context, client *http.Client, latestBase, filename, requestedVersion string) (string, error) {
	resolved, err := resolveReleaseDownload(ctx, client, latestBase, filename, requestedVersion)
	if err != nil {
		return "", err
	}
	return resolved.url, nil
}

func downloadReleaseContainsArtifact(metadata downloadReleaseMetadata, filename string) bool {
	_, ok := downloadReleaseArtifact(metadata, filename)
	return ok
}

func downloadReleaseArtifact(metadata downloadReleaseMetadata, filename string) (downloadArtifactMetadata, bool) {
	for _, artifact := range metadata.Artifacts {
		if artifact.Filename == filename {
			return artifact, true
		}
	}
	return downloadArtifactMetadata{}, false
}

func releaseArtifactEnabledForDirectDownload(artifact downloadArtifactMetadata) bool {
	if artifact.Filename == macOSPackageArtifact {
		return artifact.SigningState == "apple_notarized" &&
			artifact.NativeValidationState == "production_e2e_upgrade_passed"
	}
	return true
}

func verifyResolvedReleaseDownload(ctx context.Context, client *http.Client, resolved resolvedReleaseDownload) error {
	expectedURL, err := url.Parse(resolved.url)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, resolved.url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/octet-stream, application/zip;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	if resp.Request == nil || resp.Request.URL == nil ||
		resp.Request.URL.Scheme != expectedURL.Scheme ||
		resp.Request.URL.Host != expectedURL.Host ||
		resp.Request.URL.EscapedPath() != expectedURL.EscapedPath() ||
		resp.Request.URL.RawQuery != expectedURL.RawQuery {
		return errors.New("immutable release asset did not stay bound to the requested URL")
	}
	contentType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || !releaseArtifactContentTypeAllowed(resolved.filename, contentType) {
		return errors.New("immutable release asset returned an unexpected content type")
	}
	disposition, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	if err != nil || !strings.EqualFold(disposition, "attachment") || params["filename"] != resolved.filename {
		return errors.New("immutable release asset attachment metadata did not match the requested artifact")
	}
	hasher := sha256.New()
	written, err := io.Copy(hasher, io.LimitReader(resp.Body, maxReleaseArtifactBytes+1))
	if err != nil {
		return err
	}
	if written == 0 {
		return errors.New("immutable release asset was empty")
	}
	if written > maxReleaseArtifactBytes {
		return errors.New("immutable release asset exceeded the size limit")
	}
	if fmt.Sprintf("%x", hasher.Sum(nil)) != resolved.checksum {
		return errors.New("immutable release asset body did not match the published checksum")
	}
	return nil
}

func releaseArtifactContentTypeAllowed(filename, contentType string) bool {
	switch {
	case strings.HasSuffix(filename, ".zip"):
		return contentType == "application/octet-stream" ||
			contentType == "application/zip" ||
			contentType == "application/x-zip-compressed"
	case strings.HasSuffix(filename, ".msi"):
		return contentType == "application/octet-stream" || contentType == "application/x-msdownload"
	case strings.HasSuffix(filename, ".pkg"):
		return contentType == "application/octet-stream" || contentType == "application/x-newton-compatible-pkg"
	case strings.HasSuffix(filename, ".deb"):
		return contentType == "application/octet-stream" || contentType == "application/vnd.debian.binary-package"
	case strings.HasSuffix(filename, ".rpm"):
		return contentType == "application/octet-stream" || contentType == "application/x-rpm" || contentType == "application/vnd.rpm"
	default:
		return contentType == "application/octet-stream"
	}
}

func sameDownloadReleaseMetadata(left, right downloadReleaseMetadata) bool {
	if left.SchemaVersion != right.SchemaVersion || left.Version != right.Version || left.ReleaseDate != right.ReleaseDate ||
		left.Channel != right.Channel || left.ChecksumsURL != right.ChecksumsURL ||
		left.releaseTag != right.releaseTag || left.checksumsSum != right.checksumsSum ||
		len(left.Artifacts) != len(right.Artifacts) {
		return false
	}
	for index := range left.Artifacts {
		if left.Artifacts[index] != right.Artifacts[index] {
			return false
		}
	}
	return true
}

func requestedDownloadVersion(r *http.Request) (string, error) {
	if r.URL.RawQuery == "" {
		return "", nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["version"]) != 1 {
		return "", errors.New("invalid download query")
	}
	version := values.Get("version")
	if !releaseVersionPattern.MatchString(version) {
		return "", errors.New("invalid requested release version")
	}
	return version, nil
}

func writeReleaseDownloadUnavailable(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "60")
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{
		"code":  "release_download_unavailable",
		"error": "the verified release download is temporarily unavailable",
	})
}

func writeReleaseArtifactUnpublished(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusNotFound, map[string]string{
		"code":  "release_artifact_unpublished",
		"error": "the requested release artifact is not published for this immutable release",
	})
}

func fetchReleaseFile(ctx context.Context, client *http.Client, rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, errors.New("release metadata exceeds the size limit")
	}
	return body, nil
}

func parseReleaseChecksums(body []byte) (map[string]string, error) {
	checksums := make(map[string]string)
	for lineNumber, rawLine := range strings.Split(string(body), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("invalid checksum line %d", lineNumber+1)
		}
		checksum := strings.ToLower(fields[0])
		filename := strings.TrimPrefix(fields[1], "*")
		if !releaseChecksumPattern.MatchString(checksum) || filename == "" || strings.ContainsAny(filename, `/\\`) {
			return nil, fmt.Errorf("invalid checksum line %d", lineNumber+1)
		}
		if _, exists := checksums[filename]; exists {
			return nil, fmt.Errorf("duplicate checksum for %s", filename)
		}
		checksums[filename] = checksum
	}
	return checksums, nil
}

func normalizedSigningState(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "not_attested", nil
	}
	switch value {
	case "authenticode_verified", "apple_notarized", "browser_store_published", "linux_signature_verified", "unsigned", "unpublished", "not_applicable", "not_attested":
		return value, nil
	default:
		return "", errors.New("release manifest has an invalid signing state")
	}
}

func validProductionArtifactAssurance(filename, signing, validation string) bool {
	switch filename {
	case "wcf-client-windows-amd64.msi":
		return signing == "authenticode_verified" &&
			(validation == "passed" || validation == "enrollment_smoke_passed" || validation == "upgrade_smoke_passed")
	case legacyMacOSArtifact:
		return signing == "apple_notarized" && validation == "passed"
	case macOSPackageArtifact:
		return signing == "apple_notarized" && validation == "production_e2e_upgrade_passed"
	case "wcf-sensor-chrome.zip":
		return signing == "browser_store_published" && validation == "passed"
	default:
		if strings.HasPrefix(filename, "wcf-client-linux-") {
			return signing == "linux_signature_verified" && validation == "passed"
		}
		return false
	}
}

func normalizedNativeValidationState(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "not_recorded", nil
	}
	switch value {
	case "passed", "build_smoke_passed", "package_smoke_passed", "install_smoke_passed", "enrollment_smoke_passed", "upgrade_smoke_passed", "production_e2e_upgrade_passed", "not_run", "not_applicable", "not_recorded":
		return value, nil
	default:
		return "", errors.New("release manifest has an invalid native validation state")
	}
}
