package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	caTrustIdentitySchemaVersion = 1
	caTrustIdentityFileName      = "ca-trust-identity.json"
	maxCATrustIdentityBytes      = 4 * 1024
	maxCACertificatePEMBytes     = 64 * 1024
)

type caCertificateIdentity struct {
	SHA1   string
	SHA256 string
}

type persistedCATrustIdentity struct {
	SchemaVersion int    `json:"schema_version"`
	SHA1          string `json:"sha1"`
	SHA256        string `json:"sha256"`
}

func localCACertPath() string {
	return filepath.Join(configDir(), "ca", "wfca.crt")
}

func loadCACertificate(certPath string) (*x509.Certificate, error) {
	if strings.TrimSpace(certPath) == "" {
		return nil, fmt.Errorf("CA certificate path is empty")
	}
	contents, exists, err := readBoundedRegularFile(certPath, maxCACertificatePEMBytes)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	if !exists {
		return nil, fmt.Errorf("read CA certificate: %w", os.ErrNotExist)
	}
	return parseCACertificatePEM(contents)
}

func parseCACertificatePEM(contents []byte) (*x509.Certificate, error) {
	block, trailing := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(trailing))) != 0 {
		return nil, fmt.Errorf("CA certificate file must contain exactly one PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, fmt.Errorf("certificate is not a valid signing CA")
	}
	return cert, nil
}

func caIdentityForCertificate(cert *x509.Certificate) caCertificateIdentity {
	return caIdentityForDER(cert.Raw)
}

func caIdentityForDER(der []byte) caCertificateIdentity {
	sha1Sum := sha1.Sum(der)
	sha256Sum := sha256.Sum256(der)
	return caCertificateIdentity{
		SHA1:   strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		SHA256: strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
	}
}

func loadCACertificateIdentity(certPath string) (caCertificateIdentity, error) {
	cert, err := loadCACertificate(certPath)
	if err != nil {
		return caCertificateIdentity{}, err
	}
	return caIdentityForCertificate(cert), nil
}

func ensurePersistedCATrustIdentity(path string, identity caCertificateIdentity) error {
	existing, err := loadPersistedCATrustIdentity(path)
	if err == nil {
		if existing != identity {
			return fmt.Errorf("persisted CA trust identity does not match the active certificate")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return persistCATrustIdentity(path, identity)
}

func persistCATrustIdentity(path string, identity caCertificateIdentity) error {
	if err := validateCACertificateIdentity(identity); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(persistedCATrustIdentity{
		SchemaVersion: caTrustIdentitySchemaVersion,
		SHA1:          identity.SHA1,
		SHA256:        identity.SHA256,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode CA trust identity: %w", err)
	}
	payload = append(payload, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create CA trust identity directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".ca-trust-identity-*")
	if err != nil {
		return fmt.Errorf("create CA trust identity staging file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secure CA trust identity staging file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		return fmt.Errorf("write CA trust identity staging file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync CA trust identity staging file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close CA trust identity staging file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish CA trust identity: %w", err)
	}
	return nil
}

func loadPersistedCATrustIdentity(path string) (caCertificateIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return caCertificateIdentity{}, fmt.Errorf("inspect CA trust identity: %w", err)
	}
	if !info.Mode().IsRegular() {
		return caCertificateIdentity{}, fmt.Errorf("CA trust identity is not a regular file")
	}
	if info.Size() > maxCATrustIdentityBytes {
		return caCertificateIdentity{}, fmt.Errorf("CA trust identity exceeds %d bytes", maxCATrustIdentityBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return caCertificateIdentity{}, fmt.Errorf("read CA trust identity: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return caCertificateIdentity{}, fmt.Errorf("inspect opened CA trust identity: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return caCertificateIdentity{}, fmt.Errorf("CA trust identity changed while it was opened")
	}
	contents, err := io.ReadAll(io.LimitReader(file, maxCATrustIdentityBytes+1))
	if err != nil {
		return caCertificateIdentity{}, fmt.Errorf("read CA trust identity: %w", err)
	}
	if len(contents) > maxCATrustIdentityBytes {
		return caCertificateIdentity{}, fmt.Errorf("CA trust identity exceeds %d bytes", maxCATrustIdentityBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	var record persistedCATrustIdentity
	if err := decoder.Decode(&record); err != nil {
		return caCertificateIdentity{}, fmt.Errorf("decode CA trust identity: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return caCertificateIdentity{}, fmt.Errorf("decode CA trust identity: %w", err)
	}
	if record.SchemaVersion != caTrustIdentitySchemaVersion {
		return caCertificateIdentity{}, fmt.Errorf("unsupported CA trust identity schema %d", record.SchemaVersion)
	}
	identity := caCertificateIdentity{SHA1: record.SHA1, SHA256: record.SHA256}
	if err := validateCACertificateIdentity(identity); err != nil {
		return caCertificateIdentity{}, err
	}
	return identity, nil
}

func validateCACertificateIdentity(identity caCertificateIdentity) error {
	for name, value := range map[string]string{"SHA-1": identity.SHA1, "SHA-256": identity.SHA256} {
		wantLength := 40
		if name == "SHA-256" {
			wantLength = 64
		}
		if len(value) != wantLength || value != strings.ToUpper(value) {
			return fmt.Errorf("invalid %s CA trust fingerprint", name)
		}
		if _, err := hex.DecodeString(value); err != nil {
			return fmt.Errorf("invalid %s CA trust fingerprint: %w", name, err)
		}
	}
	return nil
}

func selectCACleanupIdentity(certIdentity, persistedIdentity *caCertificateIdentity) (caCertificateIdentity, bool, error) {
	if certIdentity != nil && persistedIdentity != nil && *certIdentity != *persistedIdentity {
		return caCertificateIdentity{}, false, fmt.Errorf("local certificate and persisted CA trust identities do not match")
	}
	if certIdentity != nil {
		return *certIdentity, true, nil
	}
	if persistedIdentity != nil {
		return *persistedIdentity, true, nil
	}
	return caCertificateIdentity{}, false, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}
