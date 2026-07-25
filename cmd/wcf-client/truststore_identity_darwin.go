//go:build darwin

package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	darwinCATrustOwnershipSchema = 1
	darwinCATrustOwnershipFile   = "ca-trust-darwin-ownership.json"
	darwinCATrustCleanupFile     = "ca-trust-cleanup-required.json"
	maxDarwinCATrustStateBytes   = 128 * 1024
)

type darwinCATrustPhase string

const (
	darwinCATrustInstallPending darwinCATrustPhase = "install_pending"
	darwinCATrustActive         darwinCATrustPhase = "active"
	darwinCATrustRemovePending  darwinCATrustPhase = "remove_pending"
)

type darwinCATrustStore string

const (
	darwinCATrustSystemStore darwinCATrustStore = "system"
	darwinCATrustLoginStore  darwinCATrustStore = "login"
)

// darwinCATrustOwnership is the durable authorization boundary for keychain
// cleanup. Presence alone is deliberately not ownership: the record is written
// before invoking security(1), names the one keychain WCF may later mutate, and
// carries the exact certificate so trust settings can still be removed if the
// working CA files are lost.
type darwinCATrustOwnership struct {
	SchemaVersion  int                      `json:"schema_version"`
	OwnerUID       int                      `json:"owner_uid"`
	Phase          darwinCATrustPhase       `json:"phase"`
	Store          darwinCATrustStore       `json:"store"`
	Keychain       string                   `json:"keychain"`
	Identity       persistedCATrustIdentity `json:"identity"`
	CertificateDER []byte                   `json:"certificate_der"`
}

func localDarwinCATrustOwnershipPath() string {
	return filepath.Join(configDir(), darwinCATrustOwnershipFile)
}

func localCATrustCleanupMarkerPath() string {
	return filepath.Join(configDir(), darwinCATrustCleanupFile)
}

func darwinPersistedIdentity(identity caCertificateIdentity) persistedCATrustIdentity {
	return persistedCATrustIdentity{
		SchemaVersion: caTrustIdentitySchemaVersion,
		SHA1:          identity.SHA1,
		SHA256:        identity.SHA256,
	}
}

func (record darwinCATrustOwnership) caIdentity() caCertificateIdentity {
	return caCertificateIdentity{SHA1: record.Identity.SHA1, SHA256: record.Identity.SHA256}
}

func newDarwinCATrustOwnership(phase darwinCATrustPhase, store darwinCATrustStore,
	keychain string, certificate *x509.Certificate,
) darwinCATrustOwnership {
	identity := caIdentityForCertificate(certificate)
	return darwinCATrustOwnership{
		SchemaVersion:  darwinCATrustOwnershipSchema,
		OwnerUID:       os.Getuid(),
		Phase:          phase,
		Store:          store,
		Keychain:       filepath.Clean(keychain),
		Identity:       darwinPersistedIdentity(identity),
		CertificateDER: append([]byte(nil), certificate.Raw...),
	}
}

func validateDarwinCATrustOwnership(record darwinCATrustOwnership) error {
	if record.SchemaVersion != darwinCATrustOwnershipSchema {
		return fmt.Errorf("unsupported macOS CA trust ownership schema %d", record.SchemaVersion)
	}
	if record.OwnerUID != os.Getuid() {
		return fmt.Errorf("macOS CA trust ownership belongs to uid %d, not the current user", record.OwnerUID)
	}
	switch record.Phase {
	case darwinCATrustInstallPending, darwinCATrustActive, darwinCATrustRemovePending:
	default:
		return fmt.Errorf("invalid macOS CA trust ownership phase %q", record.Phase)
	}
	if err := validateDarwinCATrustStore(record.Store, record.Keychain); err != nil {
		return err
	}
	if record.Identity.SchemaVersion != caTrustIdentitySchemaVersion {
		return fmt.Errorf("unsupported macOS CA trust identity schema %d", record.Identity.SchemaVersion)
	}
	identity := record.caIdentity()
	if err := validateCACertificateIdentity(identity); err != nil {
		return err
	}
	if len(record.CertificateDER) == 0 || len(record.CertificateDER) > maxCACertificatePEMBytes {
		return fmt.Errorf("macOS CA trust certificate DER length is outside the supported range")
	}
	certificate, err := x509.ParseCertificate(record.CertificateDER)
	if err != nil {
		return fmt.Errorf("parse macOS CA trust ownership certificate: %w", err)
	}
	if !certificate.IsCA || !certificate.BasicConstraintsValid || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		return fmt.Errorf("macOS CA trust ownership certificate is not a valid signing CA")
	}
	if actual := caIdentityForCertificate(certificate); actual != identity {
		return fmt.Errorf("macOS CA trust ownership certificate does not match its fingerprints")
	}
	return nil
}

func validateDarwinCATrustStore(store darwinCATrustStore, keychain string) error {
	clean := filepath.Clean(strings.TrimSpace(keychain))
	if clean == "." || !filepath.IsAbs(clean) || clean != keychain {
		return fmt.Errorf("macOS CA trust keychain path is not canonical and absolute")
	}
	switch store {
	case darwinCATrustSystemStore:
		if clean != darwinSystemKeychainPath {
			return fmt.Errorf("macOS system CA trust ownership names an unexpected keychain")
		}
	case darwinCATrustLoginStore:
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("resolve current user home for login keychain ownership: %w", err)
		}
		if strings.TrimSpace(home) == "" {
			return fmt.Errorf("resolve current user home for login keychain ownership: empty home directory")
		}
		root := filepath.Join(filepath.Clean(home), "Library", "Keychains")
		relative, err := filepath.Rel(root, clean)
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return fmt.Errorf("macOS login CA trust ownership names a keychain outside the current user profile")
		}
	default:
		return fmt.Errorf("invalid macOS CA trust store %q", store)
	}
	return nil
}

func persistDarwinCATrustOwnership(record darwinCATrustOwnership) error {
	if err := validateDarwinCATrustOwnership(record); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("encode macOS CA trust ownership: %w", err)
	}
	payload = append(payload, '\n')
	if len(payload) > maxDarwinCATrustStateBytes {
		return fmt.Errorf("macOS CA trust ownership exceeds %d bytes", maxDarwinCATrustStateBytes)
	}
	if err := atomicWriteDarwinCATrustState(localDarwinCATrustOwnershipPath(), payload); err != nil {
		return fmt.Errorf("persist macOS CA trust ownership: %w", err)
	}
	return nil
}

func loadDarwinCATrustOwnership() (darwinCATrustOwnership, bool, error) {
	path := localDarwinCATrustOwnershipPath()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return darwinCATrustOwnership{}, false, nil
	}
	if err != nil {
		return darwinCATrustOwnership{}, false, fmt.Errorf("inspect macOS CA trust ownership: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return darwinCATrustOwnership{}, true, fmt.Errorf("macOS CA trust ownership is not a private regular file")
	}
	payload, exists, err := readBoundedRegularFile(path, maxDarwinCATrustStateBytes)
	if err != nil {
		return darwinCATrustOwnership{}, true, fmt.Errorf("read macOS CA trust ownership: %w", err)
	}
	if !exists {
		return darwinCATrustOwnership{}, false, nil
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var record darwinCATrustOwnership
	if err := decoder.Decode(&record); err != nil {
		return darwinCATrustOwnership{}, true, fmt.Errorf("decode macOS CA trust ownership: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return darwinCATrustOwnership{}, true, fmt.Errorf("decode macOS CA trust ownership: %w", err)
	}
	if err := validateDarwinCATrustOwnership(record); err != nil {
		return darwinCATrustOwnership{}, true, err
	}
	return record, true, nil
}

func atomicWriteDarwinCATrustState(path string, payload []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil {
		return err
	}
	if directoryInfo.Mode()&os.ModeSymlink != 0 || !directoryInfo.IsDir() {
		return fmt.Errorf("macOS CA trust state directory is not a directory")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure macOS CA trust state directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace non-regular macOS CA trust state")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".darwin-ca-trust-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	return syncDarwinServiceDirectory(directory)
}

func persistDarwinCATrustCleanupMarker(identity caCertificateIdentity) error {
	existing, err := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath())
	if err == nil {
		if existing != identity {
			return fmt.Errorf("macOS CA trust cleanup marker identifies a different certificate")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := persistCATrustIdentity(localCATrustCleanupMarkerPath(), identity); err != nil {
		return fmt.Errorf("persist macOS CA trust cleanup marker: %w", err)
	}
	return nil
}

func removeDarwinCATrustCleanupMarker() error {
	return removePersistedCATrustIdentity(localCATrustCleanupMarkerPath())
}

func removeDarwinCATrustOwnership() error {
	if err := os.Remove(localDarwinCATrustOwnershipPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove macOS CA trust ownership: %w", err)
	}
	return nil
}

func clearDarwinCATrustEvidence() error {
	return errors.Join(
		removeDarwinCATrustCleanupMarker(),
		removeDarwinCATrustOwnership(),
		removePersistedCATrustIdentity(localCATrustIdentityPath()),
	)
}
