//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	linuxCATrustAnchorFileName      = "webcook-firewall.crt"
	linuxCATrustOwnershipSchema     = 1
	linuxCATrustOwnershipFile       = "/var/lib/wcf-client/ca-trust-ownership.json"
	linuxCATrustCleanupMarker       = "linux-ca-trust-cleanup-required.json"
	linuxDebianCATrustLinkDir       = "/etc/ssl/certs"
	linuxDebianCATrustNamedLink     = "webcook-firewall.pem"
	maxLinuxCATrustOwnershipBytes   = 8 * 1024
	maxLinuxSystemTrustBundleBytes  = 16 * 1024 * 1024
	maxLinuxSystemTrustCertificates = 8192
	linuxCATrustCommandOutputBytes  = 4 * 1024
	linuxCATrustRefreshTimeout      = 20 * time.Second
	linuxCATrustOperationInstall    = "install"
	linuxCATrustOperationRemove     = "remove"
)

type linuxTrustCommand struct {
	Names []string
	Args  []string
}

type linuxCATrustBackend struct {
	ID          string
	AnchorDir   string
	BundlePaths []string
	Refresh     linuxTrustCommand
}

var linuxCATrustBackends = []linuxCATrustBackend{
	{
		ID:          "debian",
		AnchorDir:   "/usr/local/share/ca-certificates",
		BundlePaths: []string{"/etc/ssl/certs/ca-certificates.crt"},
		Refresh: linuxTrustCommand{
			Names: []string{"/usr/sbin/update-ca-certificates", "/usr/bin/update-ca-certificates", "update-ca-certificates"},
		},
	},
	{
		ID:        "rhel",
		AnchorDir: "/etc/pki/ca-trust/source/anchors",
		BundlePaths: []string{
			"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
			"/etc/pki/tls/certs/ca-bundle.crt",
		},
		Refresh: linuxTrustCommand{
			Names: []string{"/usr/bin/update-ca-trust", "/usr/sbin/update-ca-trust", "update-ca-trust"},
			Args:  []string{"extract"},
		},
	},
}

// These seams keep native Linux tests entirely inside an unprivileged
// temporary root while production still uses the real distro trust store.
var (
	errLinuxCATrustCommandUnavailable = errors.New("linux CA trust refresh command is unavailable")

	linuxTrustSystemRoot     = "/"
	linuxTrustLookPath       = exec.LookPath
	linuxTrustRunCommand     = runLinuxTrustCommand
	linuxRemoveCATrustLink   = os.Remove
	linuxInvokeCATrustHelper = invokeLinuxCATrustHelper
	linuxCATrustMu           sync.Mutex
)

type linuxCATrustOwnership struct {
	SchemaVersion int                      `json:"schema_version"`
	OwnerUID      int                      `json:"owner_uid"`
	StateDir      string                   `json:"state_dir"`
	Backend       string                   `json:"backend"`
	Identity      persistedCATrustIdentity `json:"identity"`
}

type linuxFileSnapshot struct {
	Exists bool
	Data   []byte
	Mode   fs.FileMode
}

type linuxCATrustLink struct {
	Path      string
	Target    string
	Removable bool
}

func installCATrust(certPath string) error {
	linuxCATrustMu.Lock()
	defer linuxCATrustMu.Unlock()
	stateDir, err := filepath.Abs(filepath.Clean(configDir()))
	if err != nil {
		return fmt.Errorf("resolve Linux WCF state directory: %w", err)
	}
	if err := validateLinuxCACertPath(certPath, stateDir); err != nil {
		return err
	}
	ca, err := loadExistingLinuxCA(stateDir)
	if err != nil {
		return fmt.Errorf("load active Linux CA pair: %w", err)
	}
	identity := caIdentityForCertificate(ca.caCert)
	identitySnapshot, err := captureLinuxFile(localCATrustIdentityPath(), maxCATrustIdentityBytes)
	if err != nil {
		return fmt.Errorf("snapshot Linux CA trust cleanup identity: %w", err)
	}

	// Persist cleanup evidence before privilege elevation. If the parent is
	// interrupted after the helper mutates the system store, the next run can
	// still reconcile the exact certificate. Rotation intentionally replaces
	// the old user record; the root-owned ownership record retains old authority
	// until the system transaction commits.
	if err := persistCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		return fmt.Errorf("persist Linux CA trust cleanup identity: %w", err)
	}
	if err := reconcileLinuxNSSSupersededSnapAlias(stateDir); err != nil {
		err = &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		markLinuxCATrustCleanupIfRequired(identity, err)
		return err
	}
	nssMutation, err := prepareLinuxNSSCATrustInstall(stateDir, certPath, identity)
	if err != nil {
		err = restoreLinuxCATrustIdentityAfterConclusiveFailure(identitySnapshot, identity, err)
		markLinuxCATrustCleanupIfRequired(identity, err)
		return err
	}
	if err := linuxInvokeCATrustHelper(linuxCATrustOperationInstall, stateDir, identity); err != nil {
		if rollbackErr := nssMutation.rollback(stateDir); rollbackErr != nil {
			err = &caTrustOperationError{
				Code: caTrustCleanupRequiredCode,
				Err:  errors.Join(err, fmt.Errorf("roll back Chromium NSS trust after system trust failure: %w", rollbackErr)),
			}
		}
		err = restoreLinuxCATrustIdentityAfterConclusiveFailure(identitySnapshot, identity, err)
		markLinuxCATrustCleanupIfRequired(identity, err)
		return err
	}
	trusted, err := linuxExactCATrustStatus(stateDir, identity)
	if err != nil || !trusted {
		verifyErr := errors.Join(err, errors.New("linux trust refresh completed without trusting the exact WebCook CA"))
		verifyErr = errors.Join(verifyErr, errorWithContext("roll back Chromium NSS trust", nssMutation.rollback(stateDir)))
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: verifyErr}
	}
	if err := nssMutation.commit(stateDir); err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: fmt.Errorf("commit Chromium NSS trust ownership: %w", err)}
	}
	nssTrusted, err := linuxNSSCATrustStatus(stateDir, identity)
	if err != nil || !nssTrusted {
		verifyErr := errors.Join(err, errors.New("chromium NSS stores do not trust the exact WebCook CA"))
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: verifyErr}
	}
	if err := removeLinuxCATrustCleanupMarker(); err != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	slog.Info("ca_trust_installed", "store", "linux-system", "fingerprint", identity.SHA256)
	return nil
}

func isCATrusted(certPath string) bool {
	linuxCATrustMu.Lock()
	defer linuxCATrustMu.Unlock()
	stateDir, err := filepath.Abs(filepath.Clean(configDir()))
	if err != nil || validateLinuxCACertPath(certPath, stateDir) != nil {
		return false
	}
	ca, err := loadExistingLinuxCA(stateDir)
	if err != nil {
		return false
	}
	identity := caIdentityForCertificate(ca.caCert)
	trusted, err := linuxExactCATrustStatus(stateDir, identity)
	if err != nil {
		slog.Error("ca_trust_check_failed", "err", err)
		return false
	}
	if !trusted {
		return false
	}
	if err := reconcileLinuxNSSSupersededSnapAlias(stateDir); err != nil {
		slog.Error("browser_ca_trust_alias_reconcile_failed", "err", err)
		return false
	}
	trusted, err = linuxNSSCATrustStatus(stateDir, identity)
	if err != nil {
		slog.Error("browser_ca_trust_check_failed", "err", err)
		return false
	}
	if !trusted {
		if err := reconcileLinuxNSSCATrust(stateDir, certPath, identity); err != nil {
			slog.Error("browser_ca_trust_reconcile_failed", "err", err)
			return false
		}
		trusted, err = linuxNSSCATrustStatus(stateDir, identity)
		if err != nil || !trusted {
			slog.Error("browser_ca_trust_reconcile_verify_failed", "trusted", trusted, "err", err)
			return false
		}
	}
	if err := persistCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		slog.Error("ca_trust_identity_persist_failed", "err", err)
		return false
	}
	return true
}

func reconcileLinuxNSSCATrust(stateDir, certPath string, identity caCertificateIdentity) error {
	// The exact root-owned system record and effective bundle were verified by
	// the caller. Reconcile only current-user NSS state, without privilege
	// elevation, so a newly installed native browser or snap revision cannot
	// silently make startup bypass the managed proxy.
	mutation, err := prepareLinuxNSSCATrustInstall(stateDir, certPath, identity)
	if err != nil {
		return err
	}
	if err := mutation.commit(stateDir); err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: fmt.Errorf("commit reconciled Chromium NSS trust: %w", err)}
	}
	return nil
}

func isCATrustCleanupRequired() bool {
	linuxCATrustMu.Lock()
	defer linuxCATrustMu.Unlock()
	if _, err := os.Lstat(localLinuxCATrustCleanupMarkerPath()); err == nil {
		return true
	} else if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	stateDir, err := filepath.Abs(filepath.Clean(configDir()))
	if err != nil || linuxNSSCATrustCleanupRequired(stateDir) {
		return true
	}
	record, exists, err := loadLinuxCATrustOwnership()
	if err != nil {
		return true
	}
	if exists {
		if record.OwnerUID != linuxCurrentUID() || record.StateDir != stateDir {
			return true
		}
		backend, err := linuxTrustBackendByID(record.Backend)
		if err != nil {
			return true
		}
		links, err := linuxBackendCATrustLinks(backend)
		if err != nil {
			return true
		}
		for _, link := range links {
			if !link.Removable {
				return true
			}
		}
		identity := record.caIdentity()
		trusted, err := linuxBackendTrustsIdentity(backend, identity)
		return err != nil || !trusted
	}
	// A fixed WCF anchor without the root-owned record is residue whose owner
	// cannot be proven. Never silently call that a clean or trusted state.
	for _, backend := range linuxCATrustBackends {
		if _, err := os.Lstat(linuxTrustPath(filepath.Join(backend.AnchorDir, linuxCATrustAnchorFileName))); err == nil {
			return true
		} else if !errors.Is(err, os.ErrNotExist) {
			return true
		}
		residue, err := linuxRecoverableUnownedCATrustLinkResidue(backend)
		if err != nil || residue {
			return true
		}
	}
	return false
}

func removeCATrust(certPath string) error {
	linuxCATrustMu.Lock()
	defer linuxCATrustMu.Unlock()
	stateDir, err := filepath.Abs(filepath.Clean(configDir()))
	if err != nil {
		return fmt.Errorf("resolve Linux WCF state directory: %w", err)
	}
	if err := validateLinuxCACertPath(certPath, stateDir); err != nil {
		return err
	}
	identity, haveIdentity, err := authorizedLinuxCATrustRemovalIdentity(stateDir, certPath)
	if err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	systemRemoval := haveIdentity
	nssIdentity, nssOwned, nssErr := linuxNSSOwnedIdentity(stateDir)
	if nssErr != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: nssErr}
	}
	if nssOwned {
		if haveIdentity && nssIdentity != identity {
			_ = persistLinuxCATrustCleanupMarker(identity)
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.New("system and Chromium NSS trust ownership identities differ")}
		}
		if !haveIdentity {
			identity = nssIdentity
			haveIdentity = true
		}
	}
	if !haveIdentity {
		if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
			return err
		}
		return removeLinuxCATrustCleanupMarker()
	}
	if err := reconcileLinuxNSSSupersededSnapAlias(stateDir); err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	nssMutation, err := prepareLinuxNSSCATrustRemoval(stateDir, identity)
	if err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return err
	}
	if systemRemoval {
		if err := linuxInvokeCATrustHelper(linuxCATrustOperationRemove, stateDir, identity); err != nil {
			if rollbackErr := nssMutation.rollback(stateDir); rollbackErr != nil {
				err = &caTrustOperationError{
					Code: caTrustCleanupRequiredCode,
					Err:  errors.Join(err, fmt.Errorf("roll back Chromium NSS trust after system trust removal failure: %w", rollbackErr)),
				}
			}
			_ = persistLinuxCATrustCleanupMarker(identity)
			if caTrustOperationErrorCode(err) == "" {
				err = &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
			}
			return err
		}
	}
	if err := nssMutation.commit(stateDir); err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: fmt.Errorf("commit Chromium NSS trust removal: %w", err)}
	}
	if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
		_ = persistLinuxCATrustCleanupMarker(identity)
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	if err := removeLinuxCATrustCleanupMarker(); err != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	slog.Info("ca_trust_removed", "store", "linux-system", "fingerprint", identity.SHA256)
	return nil
}

func authorizedLinuxCATrustRemovalIdentity(stateDir, certPath string) (caCertificateIdentity, bool, error) {
	record, exists, err := loadLinuxCATrustOwnership()
	if err != nil {
		return caCertificateIdentity{}, false, err
	}
	if exists {
		if record.OwnerUID != linuxCurrentUID() || record.StateDir != stateDir {
			return caCertificateIdentity{}, false, errors.New("linux CA trust belongs to a different WCF owner")
		}
		backend, err := linuxTrustBackendDefinition(record.Backend)
		if err != nil {
			return caCertificateIdentity{}, false, err
		}
		anchorIdentity, anchorExists, err := linuxAnchorIdentity(backend)
		if err != nil {
			return caCertificateIdentity{}, false, err
		}
		if !anchorExists || anchorIdentity == record.caIdentity() {
			return record.caIdentity(), true, nil
		}
		// A crash during rotation can leave the new exact anchor in place while
		// the protected record still names the old committed identity.
		activeIdentity, activeErr := loadCACertificateIdentity(certPath)
		persistedIdentity, persistedErr := loadPersistedCATrustIdentity(filepath.Join(stateDir, caTrustIdentityFileName))
		if activeErr == nil && persistedErr == nil && activeIdentity == persistedIdentity && activeIdentity == anchorIdentity {
			return anchorIdentity, true, nil
		}
		return record.caIdentity(), false, errors.Join(activeErr, persistedErr, errors.New("linux WCF anchor changed outside its protected ownership record"))
	}
	var certIdentity *caCertificateIdentity
	if identity, err := loadCACertificateIdentity(certPath); err == nil {
		certIdentity = &identity
	} else if !errors.Is(err, os.ErrNotExist) {
		return caCertificateIdentity{}, false, err
	}
	var persistedIdentity *caCertificateIdentity
	if identity, err := loadPersistedCATrustIdentity(filepath.Join(stateDir, caTrustIdentityFileName)); err == nil {
		persistedIdentity = &identity
	} else if !errors.Is(err, os.ErrNotExist) {
		return caCertificateIdentity{}, false, err
	}
	identity, present, err := selectCACleanupIdentity(certIdentity, persistedIdentity)
	if err != nil {
		return caCertificateIdentity{}, false, err
	}
	if !present {
		return caCertificateIdentity{}, false, nil
	}
	foundExactSystemState := false
	for _, backend := range linuxCATrustBackends {
		targetExists, targetErr := linuxBackendCATrustRemovalTarget(backend, identity)
		if targetErr != nil {
			return identity, false, targetErr
		}
		foundExactSystemState = foundExactSystemState || targetExists
	}
	// A lone local identity left by a conclusively rolled-back/canceled older
	// install is cleanup evidence, not proof of system mutation. Remove it
	// locally without asking the privileged helper to delete an unowned anchor.
	return identity, foundExactSystemState, nil
}

func validateLinuxCACertPath(certPath, stateDir string) error {
	actual, err := filepath.Abs(filepath.Clean(certPath))
	if err != nil {
		return fmt.Errorf("resolve Linux CA certificate path: %w", err)
	}
	expected := filepath.Join(stateDir, "ca", "wfca.crt")
	if actual != expected || filepath.Clean(certPath) != certPath {
		return errors.New("linux CA trust mutation requires the canonical active WCF certificate")
	}
	return nil
}

func loadExistingLinuxCA(stateDir string) (*WFCA, error) {
	certDir := filepath.Join(stateDir, "ca")
	w := &WFCA{certDir: certDir, now: time.Now, cache: make(map[string]*tls.Certificate)}
	if err := w.load(filepath.Join(certDir, "wfca.crt"), filepath.Join(certDir, "wfca.key")); err != nil {
		return nil, err
	}
	if w.caCert.Subject.CommonName != "WebCook Firewall CA" ||
		!containsString(w.caCert.Subject.Organization, "WebCook Technologies") {
		return nil, errors.New("active CA identity is not a WebCook Firewall CA")
	}
	return w, nil
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func linuxExactCATrustStatus(stateDir string, identity caCertificateIdentity) (bool, error) {
	record, exists, err := loadLinuxCATrustOwnership()
	if err != nil || !exists {
		return false, err
	}
	if record.OwnerUID != linuxCurrentUID() || record.StateDir != stateDir || record.caIdentity() != identity {
		return false, nil
	}
	backend, err := linuxTrustBackendByID(record.Backend)
	if err != nil {
		return false, err
	}
	return linuxBackendTrustsIdentity(backend, identity)
}

func linuxBackendTrustsIdentity(backend linuxCATrustBackend, identity caCertificateIdentity) (bool, error) {
	anchorIdentity, exists, err := linuxAnchorIdentity(backend)
	if err != nil || !exists || anchorIdentity != identity {
		return false, err
	}
	return linuxBackendBundleContainsIdentity(backend, identity)
}

func linuxBackendBundleContainsIdentity(backend linuxCATrustBackend, identity caCertificateIdentity) (bool, error) {
	var foundBundle bool
	for _, rawPath := range backend.BundlePaths {
		contains, exists, err := linuxTrustBundleContainsIdentity(linuxTrustPath(rawPath), identity)
		if err != nil {
			return false, err
		}
		if !exists {
			continue
		}
		foundBundle = true
		if contains {
			return true, nil
		}
	}
	if !foundBundle {
		return false, nil
	}
	return false, nil
}

func linuxTrustBundleContainsIdentity(path string, identity caCertificateIdentity) (bool, bool, error) {
	data, exists, err := readBoundedRegularFile(path, maxLinuxSystemTrustBundleBytes)
	if err != nil || !exists {
		return false, exists, err
	}
	remaining := data
	certificates := 0
	for len(bytes.TrimSpace(remaining)) != 0 {
		block, rest := pem.Decode(remaining)
		if block == nil {
			// Distribution bundles may include comments or metadata around PEM
			// blocks. No further certificate means the identity was not found.
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificates++
		if certificates > maxLinuxSystemTrustCertificates {
			return false, true, fmt.Errorf("linux trust bundle %s contains too many certificates", path)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return false, true, fmt.Errorf("parse Linux trust bundle certificate: %w", err)
		}
		if caIdentityForCertificate(certificate) == identity {
			return true, true, nil
		}
	}
	return false, true, nil
}

func linuxAnchorIdentity(backend linuxCATrustBackend) (caCertificateIdentity, bool, error) {
	path := linuxTrustPath(filepath.Join(backend.AnchorDir, linuxCATrustAnchorFileName))
	if err := validateLinuxProtectedRegularFileIfPresent(path); err != nil {
		return caCertificateIdentity{}, true, err
	}
	data, exists, err := readBoundedRegularFile(path, maxCACertificatePEMBytes)
	if err != nil || !exists {
		return caCertificateIdentity{}, exists, err
	}
	certificate, err := parseCACertificatePEM(data)
	if err != nil {
		return caCertificateIdentity{}, true, fmt.Errorf("validate Linux WCF trust anchor: %w", err)
	}
	return caIdentityForCertificate(certificate), true, nil
}

func linuxTrustBackendByID(id string) (linuxCATrustBackend, error) {
	for _, backend := range linuxCATrustBackends {
		if backend.ID != id {
			continue
		}
		if err := validateLinuxSystemDirectory(linuxTrustPath(backend.AnchorDir)); err != nil {
			return linuxCATrustBackend{}, err
		}
		if _, err := linuxResolvedTrustCommand(backend); err != nil {
			return linuxCATrustBackend{}, err
		}
		return backend, nil
	}
	return linuxCATrustBackend{}, fmt.Errorf("unsupported Linux CA trust backend %q", id)
}

func detectLinuxTrustBackend() (linuxCATrustBackend, error) {
	for _, backend := range linuxCATrustBackends {
		if err := validateLinuxSystemDirectory(linuxTrustPath(backend.AnchorDir)); err != nil {
			continue
		}
		if _, err := linuxResolvedTrustCommand(backend); err != nil {
			continue
		}
		return backend, nil
	}
	return linuxCATrustBackend{}, errors.New("no supported Linux CA trust backend was found (update-ca-certificates or update-ca-trust is required)")
}

func detectLinuxTrustBackendForIdentity(identity caCertificateIdentity) (linuxCATrustBackend, error) {
	var occupied *linuxCATrustBackend
	for _, backend := range linuxCATrustBackends {
		if err := validateLinuxSystemDirectory(linuxTrustPath(backend.AnchorDir)); err != nil {
			continue
		}
		if _, err := linuxResolvedTrustCommand(backend); err != nil {
			continue
		}
		anchorIdentity, exists, err := linuxAnchorIdentity(backend)
		if err != nil {
			return linuxCATrustBackend{}, err
		}
		if !exists {
			continue
		}
		candidate := backend
		occupied = &candidate
		if anchorIdentity == identity {
			return backend, nil
		}
	}
	if occupied != nil {
		return *occupied, nil
	}
	return detectLinuxTrustBackend()
}

func linuxResolvedTrustCommand(backend linuxCATrustBackend) (string, error) {
	var resolutionErrors []error
	for _, candidate := range backend.Refresh.Names {
		resolved, err := linuxTrustLookPath(candidate)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
				continue
			}
			resolutionErrors = append(resolutionErrors, fmt.Errorf("resolve %q: %w", candidate, err))
			continue
		}
		if resolved == "" {
			resolutionErrors = append(resolutionErrors, fmt.Errorf("resolve %q: empty executable path", candidate))
			continue
		}
		if err := validateLinuxRootCommand(resolved); err != nil {
			resolutionErrors = append(resolutionErrors, fmt.Errorf("validate %q resolved as %q: %w", candidate, resolved, err))
			continue
		}
		return resolved, nil
	}
	if len(resolutionErrors) != 0 {
		return "", fmt.Errorf("linux CA trust refresh command for %s has no safe candidate: %w", backend.ID, errors.Join(resolutionErrors...))
	}
	return "", fmt.Errorf("%w for %s", errLinuxCATrustCommandUnavailable, backend.ID)
}

func runLinuxTrustCommand(ctx context.Context, name string, args ...string) error {
	output, err := runLinuxCommandProcessGroup(ctx, name, args...)
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s failed: %s: %w", filepath.Base(name), strings.TrimSpace(string(output)), err)
}

func refreshLinuxSystemTrust(backend linuxCATrustBackend) error {
	command, err := linuxResolvedTrustCommand(backend)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), linuxCATrustRefreshTimeout)
	defer cancel()
	err = linuxTrustRunCommand(ctx, command, backend.Refresh.Args...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("linux CA trust refresh timed out: %w", context.DeadlineExceeded)
	}
	return err
}

func linuxBackendCATrustLinks(backend linuxCATrustBackend) ([]linuxCATrustLink, error) {
	if backend.ID != "debian" {
		return nil, nil
	}
	linkDir := linuxTrustPath(linuxDebianCATrustLinkDir)
	if err := validateLinuxSystemDirectory(linkDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(linkDir)
	if err != nil {
		return nil, err
	}
	namedSystemPath := filepath.Join(linuxDebianCATrustLinkDir, linuxDebianCATrustNamedLink)
	namedPath := linuxTrustPath(namedSystemPath)
	anchorSystemPath := filepath.Join(backend.AnchorDir, linuxCATrustAnchorFileName)
	var links []linuxCATrustLink
	for _, entry := range entries {
		path := filepath.Join(linkDir, entry.Name())
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if path == namedPath {
				links = append(links, linuxCATrustLink{Path: path})
			}
			continue
		}
		target, err := os.Readlink(path)
		if err != nil {
			return nil, err
		}
		if path == namedPath {
			links = append(links, linuxCATrustLink{
				Path:      path,
				Target:    target,
				Removable: linuxCATrustLinkTargets(path, target, anchorSystemPath),
			})
			continue
		}
		if linuxCATrustLinkTargets(path, target, namedSystemPath, anchorSystemPath) {
			links = append(links, linuxCATrustLink{Path: path, Target: target, Removable: true})
		}
	}
	return links, nil
}

func linuxCATrustLinkTargets(linkPath, target string, systemPaths ...string) bool {
	cleanTarget := filepath.Clean(target)
	if filepath.IsAbs(cleanTarget) {
		for _, systemPath := range systemPaths {
			if cleanTarget == filepath.Clean(systemPath) || cleanTarget == linuxTrustPath(systemPath) {
				return true
			}
		}
		return false
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(linkPath), cleanTarget))
	for _, systemPath := range systemPaths {
		if resolved == linuxTrustPath(systemPath) {
			return true
		}
	}
	return false
}

func linuxBackendCATrustLinkResidue(backend linuxCATrustBackend) (bool, error) {
	links, err := linuxBackendCATrustLinks(backend)
	return len(links) != 0, err
}

// linuxRecoverableUnownedCATrustLinks returns compatibility links only for a
// backend this host can actually use. Without a protected ownership record,
// paths belonging to an unavailable distro backend are not ours to inspect or
// mutate. This matters on Fedora, where /etc/ssl/certs is a distro-owned
// symlink but the Debian anchor directory and update command are absent.
//
// An available backend still goes through linuxBackendCATrustLinks, which
// rejects a symlinked link directory. The availability check therefore does
// not weaken the path protections around a backend the product can mutate.
func linuxRecoverableUnownedCATrustLinks(backend linuxCATrustBackend) ([]linuxCATrustLink, error) {
	anchorDir := linuxTrustPath(backend.AnchorDir)
	if err := validateLinuxSystemDirectory(anchorDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if _, err := linuxResolvedTrustCommand(backend); err != nil {
		if errors.Is(err, errLinuxCATrustCommandUnavailable) {
			return nil, nil
		}
		return nil, err
	}
	return linuxBackendCATrustLinks(backend)
}

func linuxRecoverableUnownedCATrustLinkResidue(backend linuxCATrustBackend) (bool, error) {
	links, err := linuxRecoverableUnownedCATrustLinks(backend)
	return len(links) != 0, err
}

func linuxBackendCATrustRemovalTarget(backend linuxCATrustBackend, identity caCertificateIdentity) (bool, error) {
	anchorIdentity, anchorExists, err := linuxAnchorIdentity(backend)
	if err != nil {
		return false, err
	}
	if anchorExists && anchorIdentity != identity {
		return false, fmt.Errorf("unowned Linux WCF anchor for backend %s has a different fingerprint", backend.ID)
	}
	links, err := linuxRecoverableUnownedCATrustLinks(backend)
	if err != nil {
		return false, err
	}
	for _, link := range links {
		if !link.Removable {
			return false, fmt.Errorf("reserved Linux WCF trust link %s has an unexpected type or target", link.Path)
		}
	}
	return anchorExists || len(links) != 0, nil
}

func removeLinuxBackendCATrustLinks(backend linuxCATrustBackend) error {
	links, err := linuxBackendCATrustLinks(backend)
	if err != nil {
		return err
	}
	for _, link := range links {
		if !link.Removable {
			return fmt.Errorf("refusing to remove reserved Linux WCF trust link %s with an unexpected type or target", link.Path)
		}
	}
	for _, link := range links {
		info, err := os.Lstat(link.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("linux WCF trust link %s changed before removal", link.Path)
		}
		target, err := os.Readlink(link.Path)
		if err != nil {
			return err
		}
		if target != link.Target {
			return fmt.Errorf("linux WCF trust link %s changed target before removal", link.Path)
		}
		if err := linuxRemoveCATrustLink(link.Path); err != nil {
			return fmt.Errorf("remove Linux WCF trust link %s: %w", link.Path, err)
		}
	}
	residue, err := linuxBackendCATrustLinkResidue(backend)
	if err != nil {
		return err
	}
	if residue {
		return errors.New("linux WCF trust links remain after cleanup")
	}
	return nil
}

func installLinuxSystemTrust(request linuxCATrustRequest) error {
	backend, record, recordExists, err := authorizeLinuxTrustMutation(request)
	if err != nil {
		return err
	}
	target := request.caIdentity()
	anchorIdentity, anchorExists, err := linuxAnchorIdentity(backend)
	if err != nil {
		return err
	}
	if recordExists {
		owned := record.caIdentity()
		if anchorExists && anchorIdentity != owned && anchorIdentity != target {
			return errors.New("the Linux WCF anchor changed outside its protected ownership record")
		}
	} else if anchorExists && anchorIdentity != target {
		return errors.New("the Linux WCF anchor path contains an unowned certificate")
	}
	if anchorExists && anchorIdentity == target {
		trusted, err := linuxBackendBundleContainsIdentity(backend, target)
		if err == nil && trusted {
			return writeLinuxCATrustOwnership(linuxOwnershipForRequest(request, backend))
		}
	}

	anchorPath := linuxTrustPath(filepath.Join(backend.AnchorDir, linuxCATrustAnchorFileName))
	snapshot, err := captureLinuxFile(anchorPath, maxCACertificatePEMBytes)
	if err != nil {
		return err
	}
	bundleContainedBefore, bundleFoundBefore, err := linuxTrustBundleContainsAny(backend, target)
	if err != nil {
		return fmt.Errorf("snapshot Linux system trust bundle: %w", err)
	}
	certificate, exists, err := readBoundedRegularFile(filepath.Join(request.StateDir, "ca", "wfca.crt"), maxCACertificatePEMBytes)
	if err != nil || !exists {
		return errors.Join(err, errors.New("active Linux CA certificate is unavailable"))
	}
	recordPrecreated := false
	if !recordExists {
		if err := writeLinuxCATrustOwnership(linuxOwnershipForRequest(request, backend)); err != nil {
			return err
		}
		recordPrecreated = true
	}
	if err := atomicWriteLinuxSystemFile(anchorPath, certificate, 0o644); err != nil {
		if recordPrecreated {
			cleanupErr := deleteLinuxCATrustOwnership(linuxOwnershipForRequest(request, backend))
			if cleanupErr != nil {
				return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(err, cleanupErr)}
			}
		}
		return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: err}
	}
	commitErr := refreshLinuxSystemTrust(backend)
	if commitErr == nil {
		var trusted bool
		trusted, commitErr = linuxBackendTrustsIdentity(backend, target)
		if commitErr == nil && !trusted {
			commitErr = errors.New("the exact Linux CA is absent from the effective system trust bundle")
		}
	}
	if commitErr == nil {
		commitErr = writeLinuxCATrustOwnership(linuxOwnershipForRequest(request, backend))
	}
	if commitErr == nil {
		return nil
	}
	rollbackErr := restoreLinuxSystemFile(anchorPath, snapshot)
	rollbackErr = errors.Join(rollbackErr, refreshLinuxSystemTrust(backend))
	if rollbackErr == nil && recordPrecreated {
		rollbackErr = deleteLinuxCATrustOwnership(linuxOwnershipForRequest(request, backend))
	}
	if rollbackErr == nil {
		rollbackErr = verifyLinuxTrustRollback(
			backend, anchorPath, snapshot, target, bundleContainedBefore, bundleFoundBefore, record, recordExists,
		)
	}
	if rollbackErr != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(commitErr, fmt.Errorf("roll back Linux CA trust: %w", rollbackErr))}
	}
	return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: commitErr}
}

func removeLinuxSystemTrust(request linuxCATrustRequest) error {
	backend, record, recordExists, err := authorizeLinuxTrustMutation(request)
	if err != nil {
		return err
	}
	target := request.caIdentity()
	anchorIdentity, anchorExists, err := linuxAnchorIdentity(backend)
	if err != nil {
		return err
	}
	if anchorExists && anchorIdentity != target {
		return errors.New("refusing to remove a Linux trust anchor with a different fingerprint")
	}
	anchorPath := linuxTrustPath(filepath.Join(backend.AnchorDir, linuxCATrustAnchorFileName))
	snapshot, err := captureLinuxFile(anchorPath, maxCACertificatePEMBytes)
	if err != nil {
		return err
	}
	bundleContainedBefore, bundleFoundBefore, err := linuxTrustBundleContainsAny(backend, target)
	if err != nil {
		return fmt.Errorf("snapshot Linux system trust bundle: %w", err)
	}
	if anchorExists {
		if err := os.Remove(anchorPath); err != nil {
			return fmt.Errorf("remove Linux WCF trust anchor: %w", err)
		}
	}
	commitErr := refreshLinuxSystemTrust(backend)
	if commitErr == nil {
		var remains, foundBundle bool
		remains, foundBundle, commitErr = linuxTrustBundleContainsAny(backend, target)
		if commitErr == nil {
			switch {
			case !foundBundle:
				commitErr = errors.New("the effective Linux system trust bundle is unavailable after removal")
			case remains:
				commitErr = errors.New("the exact Linux CA remains in the effective system trust bundle")
			}
		}
	}
	if commitErr == nil {
		commitErr = removeLinuxBackendCATrustLinks(backend)
	}
	if commitErr == nil && recordExists {
		commitErr = deleteLinuxCATrustOwnership(record)
	}
	if commitErr == nil {
		return nil
	}
	rollbackErr := restoreLinuxSystemFile(anchorPath, snapshot)
	rollbackErr = errors.Join(rollbackErr, refreshLinuxSystemTrust(backend))
	if rollbackErr == nil {
		rollbackErr = verifyLinuxTrustRollback(
			backend, anchorPath, snapshot, target, bundleContainedBefore, bundleFoundBefore, record, recordExists,
		)
	}
	return &caTrustOperationError{
		Code: caTrustCleanupRequiredCode,
		Err:  errors.Join(commitErr, errorWithContext("roll back Linux CA trust removal", rollbackErr)),
	}
}

func linuxTrustBundleContainsAny(backend linuxCATrustBackend, identity caCertificateIdentity) (bool, bool, error) {
	foundBundle := false
	for _, rawPath := range backend.BundlePaths {
		contains, exists, err := linuxTrustBundleContainsIdentity(linuxTrustPath(rawPath), identity)
		if err != nil {
			return false, foundBundle || exists, err
		}
		foundBundle = foundBundle || exists
		if contains {
			return true, foundBundle, nil
		}
	}
	return false, foundBundle, nil
}

func authorizeLinuxTrustMutation(request linuxCATrustRequest) (linuxCATrustBackend, linuxCATrustOwnership, bool, error) {
	if err := validateElevatedLinuxCATrustRequest(request); err != nil {
		return linuxCATrustBackend{}, linuxCATrustOwnership{}, false, err
	}
	record, recordExists, err := loadLinuxCATrustOwnership()
	if err != nil {
		return linuxCATrustBackend{}, linuxCATrustOwnership{}, false, err
	}
	backendID := request.Backend
	if recordExists {
		if record.OwnerUID != request.OwnerUID || record.StateDir != request.StateDir {
			return linuxCATrustBackend{}, linuxCATrustOwnership{}, false, errors.New("linux CA trust belongs to a different WCF owner")
		}
		backendID = record.Backend
	}
	var backend linuxCATrustBackend
	if backendID != "" {
		backend, err = linuxTrustBackendByID(backendID)
	} else {
		backend, err = detectLinuxTrustBackend()
	}
	if err != nil {
		return linuxCATrustBackend{}, linuxCATrustOwnership{}, false, err
	}
	if request.Backend != "" && request.Backend != backend.ID {
		return linuxCATrustBackend{}, linuxCATrustOwnership{}, false, errors.New("linux CA trust backend changed during authorization")
	}
	if !recordExists && request.Action == linuxCATrustOperationRemove {
		targetExists, targetErr := linuxBackendCATrustRemovalTarget(backend, request.caIdentity())
		if targetErr != nil || !targetExists {
			return linuxCATrustBackend{}, linuxCATrustOwnership{}, false, errors.Join(targetErr, errors.New("linux CA trust removal lacks ownership or exact recoverable WCF trust state"))
		}
	}
	return backend, record, recordExists, nil
}

func linuxOwnershipForRequest(request linuxCATrustRequest, backend linuxCATrustBackend) linuxCATrustOwnership {
	return linuxCATrustOwnership{
		SchemaVersion: linuxCATrustOwnershipSchema,
		OwnerUID:      request.OwnerUID,
		StateDir:      request.StateDir,
		Backend:       backend.ID,
		Identity: persistedCATrustIdentity{
			SchemaVersion: caTrustIdentitySchemaVersion,
			SHA1:          request.Identity.SHA1,
			SHA256:        request.Identity.SHA256,
		},
	}
}

func (record linuxCATrustOwnership) caIdentity() caCertificateIdentity {
	return caCertificateIdentity{SHA1: record.Identity.SHA1, SHA256: record.Identity.SHA256}
}

func validateLinuxCATrustOwnership(record linuxCATrustOwnership) error {
	if record.SchemaVersion != linuxCATrustOwnershipSchema || record.Identity.SchemaVersion != caTrustIdentitySchemaVersion {
		return errors.New("unsupported Linux CA trust ownership schema")
	}
	if record.OwnerUID < 0 || !filepath.IsAbs(record.StateDir) || filepath.Clean(record.StateDir) != record.StateDir {
		return errors.New("invalid Linux CA trust ownership binding")
	}
	if _, err := linuxTrustBackendDefinition(record.Backend); err != nil {
		return err
	}
	return validateCACertificateIdentity(record.caIdentity())
}

func loadLinuxCATrustOwnership() (linuxCATrustOwnership, bool, error) {
	path := linuxTrustPath(linuxCATrustOwnershipFile)
	if err := validateLinuxProtectedRegularFileIfPresent(path); err != nil {
		return linuxCATrustOwnership{}, true, err
	}
	data, exists, err := readBoundedRegularFile(path, maxLinuxCATrustOwnershipBytes)
	if err != nil || !exists {
		return linuxCATrustOwnership{}, exists, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var record linuxCATrustOwnership
	if err := decoder.Decode(&record); err != nil {
		return linuxCATrustOwnership{}, true, fmt.Errorf("decode Linux CA trust ownership: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return linuxCATrustOwnership{}, true, fmt.Errorf("decode Linux CA trust ownership: %w", err)
	}
	if err := validateLinuxCATrustOwnership(record); err != nil {
		return linuxCATrustOwnership{}, true, err
	}
	return record, true, nil
}

func writeLinuxCATrustOwnership(record linuxCATrustOwnership) error {
	if err := validateLinuxCATrustOwnership(record); err != nil {
		return err
	}
	path := linuxTrustPath(linuxCATrustOwnershipFile)
	if err := ensureLinuxSystemDirectory(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxLinuxCATrustOwnershipBytes {
		return errors.New("linux CA trust ownership record is too large")
	}
	return atomicWriteLinuxSystemFile(path, payload, 0o644)
}

func deleteLinuxCATrustOwnership(expected linuxCATrustOwnership) error {
	current, exists, err := loadLinuxCATrustOwnership()
	if err != nil {
		return err
	}
	if !exists || current != expected {
		return errors.New("linux CA trust ownership changed before deletion")
	}
	path := linuxTrustPath(linuxCATrustOwnershipFile)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	removeEmptyLinuxCATrustOwnershipParent(path)
	return nil
}

func removeEmptyLinuxCATrustOwnershipParent(ownershipPath string) {
	parent := filepath.Dir(ownershipPath)
	if err := os.Remove(parent); err != nil &&
		!errors.Is(err, os.ErrNotExist) &&
		!errors.Is(err, syscall.ENOTEMPTY) &&
		!errors.Is(err, syscall.EEXIST) {
		// The ownership record is already gone, so an optional empty-directory
		// cleanup failure must not turn a completed trust removal into a failed
		// transaction. Never recurse: foreign siblings keep the directory intact.
		slog.Warn("linux_ca_trust_ownership_parent_cleanup_failed", "path", parent, "error", err)
	}
}

func linuxTrustBackendDefinition(id string) (linuxCATrustBackend, error) {
	for _, backend := range linuxCATrustBackends {
		if backend.ID == id {
			return backend, nil
		}
	}
	return linuxCATrustBackend{}, fmt.Errorf("unsupported Linux CA trust backend %q", id)
}

func linuxTrustPath(systemPath string) string {
	clean := filepath.Clean(systemPath)
	if linuxTrustSystemRoot == "/" {
		return clean
	}
	return filepath.Join(filepath.Clean(linuxTrustSystemRoot), strings.TrimPrefix(clean, string(filepath.Separator)))
}

func validateLinuxSystemDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("linux trust path is not a real directory: %s", path)
	}
	if linuxTrustSystemRoot == "/" {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("linux trust directory is not protected by root ownership: %s", path)
		}
	}
	return nil
}

func validateLinuxProtectedRegularFileIfPresent(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("linux trust file is not regular: %s", path)
	}
	if linuxTrustSystemRoot == "/" {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("linux trust file is not protected by root ownership: %s", path)
		}
	}
	return nil
}

func ensureLinuxSystemDirectory(path string, mode fs.FileMode) error {
	requestedMode := mode.Perm()
	if mode != requestedMode || requestedMode&0o022 != 0 {
		return fmt.Errorf("unsafe Linux system directory mode %04o", mode)
	}
	validateExactMode := func() error {
		if err := validateLinuxSystemDirectory(path); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if info.Mode().Perm() != requestedMode {
			return fmt.Errorf(
				"existing Linux system directory %s has mode %04o, want %04o; refusing to change it",
				path, info.Mode().Perm(), requestedMode,
			)
		}
		return nil
	}

	if _, err := os.Lstat(path); err == nil {
		return validateExactMode()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	parent := filepath.Dir(path)
	if parent == path {
		return fmt.Errorf("refusing to create Linux filesystem root as a product directory: %s", path)
	}
	// The caller passes a product-owned leaf below a standard system parent.
	// Validate that parent, but never create or chmod it: changing an unrelated
	// pre-existing system directory would be unsafe.
	if err := validateLinuxSystemDirectory(parent); err != nil {
		return fmt.Errorf("validate Linux system directory parent %s: %w", parent, err)
	}
	if err := os.Mkdir(path, requestedMode); err != nil {
		if errors.Is(err, os.ErrExist) {
			return validateExactMode()
		}
		return err
	}
	cleanupCreatedDirectory := func(cause error) error {
		if cleanupErr := os.Remove(path); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			return errors.Join(cause, fmt.Errorf("remove incomplete Linux product directory %s: %w", path, cleanupErr))
		}
		return cause
	}

	// mkdir applies the process umask. The privileged helper deliberately runs
	// with a restrictive umask, so explicitly restore the requested mode only
	// on the leaf this invocation created.
	if err := os.Chmod(path, requestedMode); err != nil {
		return cleanupCreatedDirectory(fmt.Errorf("set Linux product directory mode: %w", err))
	}
	if err := validateExactMode(); err != nil {
		return cleanupCreatedDirectory(err)
	}
	return nil
}

func atomicWriteLinuxSystemFile(path string, data []byte, mode fs.FileMode) error {
	if err := validateLinuxSystemDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to replace non-regular Linux trust file %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wcf-linux-trust-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func captureLinuxFile(path string, maxSize int64) (linuxFileSnapshot, error) {
	data, exists, err := readBoundedRegularFile(path, maxSize)
	if err != nil || !exists {
		return linuxFileSnapshot{Exists: exists}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return linuxFileSnapshot{}, err
	}
	return linuxFileSnapshot{Exists: true, Data: data, Mode: info.Mode().Perm()}, nil
}

func restoreLinuxSystemFile(path string, snapshot linuxFileSnapshot) error {
	if !snapshot.Exists {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return atomicWriteLinuxSystemFile(path, snapshot.Data, snapshot.Mode)
}

func verifyLinuxTrustRollback(
	backend linuxCATrustBackend,
	anchorPath string,
	anchorBefore linuxFileSnapshot,
	target caCertificateIdentity,
	bundleContainedBefore, bundleFoundBefore bool,
	ownershipBefore linuxCATrustOwnership,
	ownershipExistedBefore bool,
) error {
	var verificationErrs []error
	if err := verifyLinuxFileSnapshot(anchorPath, anchorBefore); err != nil {
		verificationErrs = append(verificationErrs, fmt.Errorf("anchor rollback postcondition: %w", err))
	}
	contained, found, err := linuxTrustBundleContainsAny(backend, target)
	if err != nil {
		verificationErrs = append(verificationErrs, fmt.Errorf("bundle rollback postcondition: %w", err))
	} else if contained != bundleContainedBefore || found != bundleFoundBefore {
		verificationErrs = append(verificationErrs, fmt.Errorf(
			"bundle rollback postcondition changed (contains exact CA %t -> %t, bundle available %t -> %t)",
			bundleContainedBefore, contained, bundleFoundBefore, found,
		))
	}
	ownership, exists, err := loadLinuxCATrustOwnership()
	if err != nil {
		verificationErrs = append(verificationErrs, fmt.Errorf("ownership rollback postcondition: %w", err))
	} else if exists != ownershipExistedBefore || (exists && ownership != ownershipBefore) {
		verificationErrs = append(verificationErrs, fmt.Errorf(
			"ownership rollback postcondition changed (existed %t -> %t)", ownershipExistedBefore, exists,
		))
	}
	return errors.Join(verificationErrs...)
}

func verifyLinuxFileSnapshot(path string, expected linuxFileSnapshot) error {
	actual, err := captureLinuxFile(path, maxCACertificatePEMBytes)
	if err != nil {
		return err
	}
	if actual.Exists != expected.Exists {
		return fmt.Errorf("existence changed from %t to %t", expected.Exists, actual.Exists)
	}
	if !expected.Exists {
		return nil
	}
	if actual.Mode != expected.Mode || !bytes.Equal(actual.Data, expected.Data) {
		return errors.New("contents or permissions differ from the pre-transaction anchor")
	}
	return nil
}

func localLinuxCATrustCleanupMarkerPath() string {
	return filepath.Join(configDir(), linuxCATrustCleanupMarker)
}

func persistLinuxCATrustCleanupMarker(identity caCertificateIdentity) error {
	if err := validateCACertificateIdentity(identity); err != nil {
		return err
	}
	return persistCATrustIdentity(localLinuxCATrustCleanupMarkerPath(), identity)
}

func removeLinuxCATrustCleanupMarker() error {
	return removePersistedCATrustIdentity(localLinuxCATrustCleanupMarkerPath())
}

func markLinuxCATrustCleanupIfRequired(identity caCertificateIdentity, err error) {
	if code := caTrustOperationErrorCode(err); code == caTrustCleanupRequiredCode || code == caTrustHelperTimeoutCode {
		_ = persistLinuxCATrustCleanupMarker(identity)
	}
}

func restoreLinuxCATrustIdentityAfterConclusiveFailure(snapshot linuxFileSnapshot, identity caCertificateIdentity, cause error) error {
	code := caTrustOperationErrorCode(cause)
	if code == caTrustCleanupRequiredCode || code == caTrustHelperTimeoutCode {
		return cause
	}
	var restoreErr error
	if snapshot.Exists {
		if snapshot.Mode != 0o600 {
			restoreErr = errors.New("previous Linux CA trust identity was not private")
		} else {
			restoreErr = atomicWriteLinuxNSSPrivateFile(localCATrustIdentityPath(), snapshot.Data)
		}
	} else {
		restoreErr = removePersistedCATrustIdentity(localCATrustIdentityPath())
	}
	if restoreErr == nil {
		return cause
	}
	_ = persistLinuxCATrustCleanupMarker(identity)
	return &caTrustOperationError{
		Code: caTrustCleanupRequiredCode,
		Err:  errors.Join(cause, fmt.Errorf("restore Linux CA trust identity after conclusive failure: %w", restoreErr)),
	}
}

func errorWithContext(context string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", context, err)
}
