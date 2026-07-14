package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	maxReleaseManifestBytes  = 32 << 10
	maxReleaseChecksumsBytes = 64 << 10
)

var (
	releaseVersionPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	releaseChecksumPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type releaseManifestArtifact struct {
	Signing          string `json:"signing"`
	NativeValidation string `json:"native_validation"`
}

type releaseManifest struct {
	Version   string                             `json:"version"`
	Published string                             `json:"published"`
	Channel   string                             `json:"channel"`
	Artifacts map[string]releaseManifestArtifact `json:"artifacts"`
}

type downloadArtifactMetadata struct {
	Filename              string `json:"filename"`
	SHA256                string `json:"sha256"`
	SigningState          string `json:"signing_state"`
	NativeValidationState string `json:"native_validation_state"`
}

type downloadReleaseMetadata struct {
	Version      string                     `json:"version"`
	ReleaseDate  string                     `json:"release_date"`
	Channel      string                     `json:"channel"`
	ChecksumsURL string                     `json:"checksums_url"`
	Artifacts    []downloadArtifactMetadata `json:"artifacts"`
}

var requiredDownloadArtifacts = []string{
	"wcf-client-windows-amd64.msi",
	"wcf-client-macos-universal",
	"wcf-sensor-chrome.zip",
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
	manifest.Version = strings.TrimSpace(manifest.Version)
	if !releaseVersionPattern.MatchString(manifest.Version) {
		return downloadReleaseMetadata{}, errors.New("release manifest has an invalid version")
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
	artifacts := make([]downloadArtifactMetadata, 0, len(requiredDownloadArtifacts))
	for _, filename := range requiredDownloadArtifacts {
		checksum := checksums[filename]
		if !releaseChecksumPattern.MatchString(checksum) {
			return downloadReleaseMetadata{}, fmt.Errorf("release checksum missing for %s", filename)
		}
		assurance := manifest.Artifacts[filename]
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
		artifacts = append(artifacts, downloadArtifactMetadata{
			Filename:              filename,
			SHA256:                checksum,
			SigningState:          signing,
			NativeValidationState: validation,
		})
	}

	return downloadReleaseMetadata{
		Version:      manifest.Version,
		ReleaseDate:  manifest.Published,
		Channel:      channel,
		ChecksumsURL: "/downloads/checksums.txt",
		Artifacts:    artifacts,
	}, nil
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
	case "authenticode_verified", "apple_notarized", "browser_store_published", "unsigned", "unpublished", "not_applicable", "not_attested":
		return value, nil
	default:
		return "", errors.New("release manifest has an invalid signing state")
	}
}

func validProductionArtifactAssurance(filename, signing, validation string) bool {
	switch filename {
	case "wcf-client-windows-amd64.msi":
		return signing == "authenticode_verified" &&
			(validation == "passed" || validation == "enrollment_smoke_passed")
	case "wcf-client-macos-universal":
		return signing == "apple_notarized" && validation == "passed"
	case "wcf-sensor-chrome.zip":
		return signing == "browser_store_published" && validation == "passed"
	default:
		return false
	}
}

func normalizedNativeValidationState(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "not_recorded", nil
	}
	switch value {
	case "passed", "install_smoke_passed", "enrollment_smoke_passed", "not_run", "not_applicable", "not_recorded":
		return value, nil
	default:
		return "", errors.New("release manifest has an invalid native validation state")
	}
}
