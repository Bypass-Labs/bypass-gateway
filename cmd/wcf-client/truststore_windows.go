//go:build windows

package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsCurrentUserRootRegistryKey = `Software\Microsoft\SystemCertificates\Root`
	caTrustCleanupMarkerFileName      = "ca-trust-cleanup-required.json"
)

// installCATrust authorizes a short-lived elevated helper to install only the
// active WCF CA into LocalMachine Root. Windows deliberately protects writes to
// CurrentUser Root with an unparented confirmation dialog; isolating the
// administrator-approved machine mutation keeps that dialog from freezing the
// dashboard and lets the parent enforce a deadline before routing any traffic.
func installCATrust(certPath string) error { return installCATrustAttempt(certPath, true) }

// installCATrustAttempt installs the CA into the machine Root. mayReconcile lets
// it self-heal ONCE from a same-subject CA rotation (WCF-PROXY-TLS-TRUST-
// REGRESSION): when the HKLM ownership record still names a superseded (old-key)
// certificate but the profile-local identity file is missing, it persists that
// old identity and re-enters so the existing supersede-eviction path removes the
// stale Root cert before installing the new one — instead of hard-failing and
// leaving the old CA trusted forever.
func installCATrustAttempt(certPath string, mayReconcile bool) error {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return err
	}
	if err := validateCanonicalWindowsCACertPath(certPath); err != nil {
		return err
	}
	certificate, err := loadCACertificate(certPath)
	if err != nil {
		return err
	}
	identity := caIdentityForCertificate(certificate)
	if marker, markerErr := loadCATrustCleanupMarker(); markerErr == nil {
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  fmt.Errorf("Windows CA trust cleanup is required for %s before inspection can be enabled", marker.SHA256),
		}
	} else if !errors.Is(markerErr, os.ErrNotExist) {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: markerErr}
	}
	machineRecord, machineRecordExists, err := loadWindowsMachineCATrustRecordForCurrentOwner(configDir())
	if err != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}

	if persisted, loadErr := loadPersistedCATrustIdentity(localCATrustIdentityPath()); loadErr == nil && persisted != identity {
		machinePresent, inspectErr := isCAIdentityInMachineRoot(persisted)
		if inspectErr != nil {
			return fmt.Errorf("inspect superseded machine CA trust: %w", inspectErr)
		}
		var mutationErr error
		if machinePresent || (machineRecordExists && containsCAIdentity(machineRecord.caIdentities(), persisted)) {
			if markerErr := persistCATrustCleanupMarker(persisted); markerErr != nil {
				return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: markerErr}
			}
			mutationErr = invokeWindowsCATrustHelper(windowsCATrustActionRemovePersisted)
		}
		legacyErr := invokeWindowsLegacyCATrustCleanup()
		if caTrustOperationErrorCode(mutationErr) == caTrustHelperTimeoutCode ||
			caTrustOperationErrorCode(legacyErr) == caTrustHelperTimeoutCode {
			if markerErr := persistCATrustCleanupMarker(persisted); markerErr != nil {
				return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(mutationErr, legacyErr, markerErr)}
			}
		}
		machinePresent, machineErr := isCAIdentityInMachineRoot(persisted)
		trusted, trustErr := isCAIdentityTrusted(persisted)
		if machineErr != nil || trustErr != nil || machinePresent || trusted {
			return &caTrustOperationError{
				Code: caTrustCleanupRequiredCode,
				Err: errors.Join(
					mutationErr,
					legacyErr,
					fmt.Errorf("superseded Windows CA trust cleanup is incomplete: machine=%t trusted=%t machine_error=%v trust_error=%v", machinePresent, trusted, machineErr, trustErr),
				),
			}
		}
		if code := firstCATrustErrorCode(mutationErr, legacyErr); code == caTrustHelperTimeoutCode {
			_ = removeCATrustCleanupMarker()
			return &caTrustOperationError{Code: caTrustHelperTimeoutCode, Err: errors.Join(mutationErr, legacyErr)}
		}
		if !isConclusiveWindowsCATrustMutation(mutationErr) {
			return &caTrustOperationError{
				Code: caTrustCleanupRequiredCode,
				Err:  errors.Join(mutationErr, fmt.Errorf("the elevated cleanup launcher ended before WCF could confirm its child stopped")),
			}
		}
		if err := removeCATrustCleanupMarker(); err != nil {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}
		if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
			return err
		}
		machineRecord, machineRecordExists, err = loadWindowsMachineCATrustRecordForCurrentOwner(configDir())
		if err != nil {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}
	} else if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		return loadErr
	}
	if machineRecordExists && (machineRecord.Phase != windowsMachineCATrustActive ||
		!containsCAIdentity(machineRecord.caIdentities(), identity)) {
		// The record identifies a superseded certificate (a rotation happened) but
		// the profile identity file was missing, so the supersede branch above did
		// not run and the old Root cert is orphaned. Self-heal once: persist the
		// recorded superseded identity and re-enter so the eviction path removes it,
		// clears the record, and installs the new CA. Bounded by mayReconcile so a
		// genuine unrecoverable state still surfaces cleanupRequired.
		if mayReconcile && machineRecord.Phase == windowsMachineCATrustActive {
			var superseded caCertificateIdentity
			for _, recorded := range machineRecord.caIdentities() {
				if recorded != identity {
					superseded = recorded
					break
				}
			}
			if superseded != (caCertificateIdentity{}) {
				if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), superseded); err != nil {
					return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
				}
				return installCATrustAttempt(certPath, false)
			}
		}
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  fmt.Errorf("administrator-protected Windows CA trust is pending cleanup or identifies a superseded certificate"),
		}
	}
	alreadyInstalled, err := isCAIdentityInMachineRoot(identity)
	if err != nil {
		return fmt.Errorf("inspect existing machine CA trust: %w", err)
	}
	// Persist exact cleanup evidence before mutating the certificate store. If
	// the store update partially succeeds, uninstall can still identify and
	// remove only the certificate this client attempted to install.
	if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		return fmt.Errorf("persist CA trust cleanup identity: %w", err)
	}
	alreadyOwned := machineRecordExists && machineRecord.Phase == windowsMachineCATrustActive &&
		containsCAIdentity(machineRecord.caIdentities(), identity)
	if alreadyInstalled && alreadyOwned {
		if err := verifyWindowsSystemCATrust(configDir()); err != nil {
			_ = persistCATrustCleanupMarker(identity)
			return &caTrustOperationError{
				Code: caTrustCleanupRequiredCode,
				Err:  fmt.Errorf("the exact WCF CA is present in LocalMachine Root but Windows chain validation failed: %w", err),
			}
		}
		if err := invokeWindowsLegacyCATrustCleanup(); err != nil {
			slog.Warn("legacy_ca_trust_cleanup_deferred", "err", err)
		}
		return nil
	}

	// Mark the operation before launching another process. A launcher crash must
	// never erase evidence while its elevated child could still write later.
	if err := persistCATrustCleanupMarker(identity); err != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	mutationErr := invokeWindowsCATrustHelper(windowsCATrustActionInstall)
	code := caTrustOperationErrorCode(mutationErr)
	if code == caTrustHelperTimeoutCode {
		if markerErr := persistCATrustCleanupMarker(identity); markerErr != nil {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(mutationErr, markerErr)}
		}
	}
	machinePresent, machineErr := waitForCAIdentityMachinePresence(identity, true)
	trusted, trustErr := waitForCAIdentityTrust(identity, true)
	chainErr := verifyWindowsSystemCATrust(configDir())
	machineOwned, ownershipErr := isWindowsMachineCATrustIdentityOwned(configDir(), identity)
	if code != caTrustHelperTimeoutCode && code != caTrustCleanupRequiredCode &&
		machineErr == nil && trustErr == nil && chainErr == nil && ownershipErr == nil &&
		machinePresent && trusted && machineOwned {
		if legacyErr := invokeWindowsLegacyCATrustCleanup(); legacyErr != nil {
			slog.Warn("legacy_ca_trust_cleanup_deferred", "err", legacyErr)
		}
		if err := removeCATrustCleanupMarker(); err != nil {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}
		if mutationErr != nil {
			slog.Warn("ca_trust_install_reconciled", "err", mutationErr)
		}
		slog.Info("ca_trust_installed", "store", "LocalMachine\\Root", "cert", certPath)
		return nil
	}
	verificationErr := errors.Join(machineErr, trustErr, chainErr, ownershipErr)
	if code == caTrustHelperTimeoutCode {
		if !machinePresent && !trusted && !machineOwned && machineErr == nil && trustErr == nil && ownershipErr == nil {
			_ = removeCATrustCleanupMarker()
			if cleanupErr := removePersistedCATrustIdentity(localCATrustIdentityPath()); cleanupErr != nil {
				return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(mutationErr, cleanupErr)}
			}
			return mutationErr
		}
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  errors.Join(mutationErr, verificationErr, fmt.Errorf("the timed-out helper may have changed LocalMachine Root; finish cleanup before retrying")),
		}
	}
	if machinePresent || trusted || machineOwned || machineErr != nil || trustErr != nil || ownershipErr != nil {
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  errors.Join(mutationErr, verificationErr, fmt.Errorf("Windows CA trust installation did not reach a safe final state")),
		}
	}
	if !isConclusiveWindowsCATrustMutation(mutationErr) {
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  errors.Join(mutationErr, verificationErr, fmt.Errorf("the elevated trust launcher ended before WCF could confirm its child stopped")),
		}
	}
	if cleanupErr := removeCATrustCleanupMarker(); cleanupErr != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(mutationErr, cleanupErr)}
	}
	if cleanupErr := removePersistedCATrustIdentity(localCATrustIdentityPath()); cleanupErr != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(mutationErr, cleanupErr)}
	}
	if code != "" {
		return mutationErr
	}
	if mutationErr == nil {
		mutationErr = fmt.Errorf("Windows trust helper completed without installing the requested CA certificate")
	}
	return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: errors.Join(mutationErr, verificationErr)}
}

func addCertificateToStore(store windows.Handle, certificateDER []byte) (*windows.CertContext, error) {
	if len(certificateDER) == 0 || len(certificateDER) > maxCACertificatePEMBytes {
		return nil, fmt.Errorf("CA certificate DER length is outside the supported range")
	}
	context, err := windows.CertCreateCertificateContext(
		windows.X509_ASN_ENCODING,
		&certificateDER[0],
		uint32(len(certificateDER)),
	)
	if err != nil {
		return nil, fmt.Errorf("create Windows CA certificate context: %w", err)
	}
	defer windows.CertFreeCertificateContext(context)
	var storedContext *windows.CertContext
	if err := windows.CertAddCertificateContextToStore(
		store,
		context,
		windows.CERT_STORE_ADD_USE_EXISTING,
		&storedContext,
	); err != nil {
		return nil, fmt.Errorf("add CA certificate to Windows store: %w", err)
	}
	if storedContext == nil {
		return nil, fmt.Errorf("Windows certificate store update returned no certificate context")
	}
	return storedContext, nil
}

func installCAIdentityInMachineRoot(certificate *x509.Certificate, identity caCertificateIdentity) (retErr error) {
	if certificate == nil || caIdentityForCertificate(certificate) != identity {
		return fmt.Errorf("active CA certificate does not match the authorized trust identity")
	}
	alreadyTrusted, err := isCAIdentityInMachineRoot(identity)
	if err != nil {
		return fmt.Errorf("inspect existing machine CA trust: %w", err)
	}
	if alreadyTrusted {
		return nil
	}

	slog.Info("ca_trust_install_started", "store", "LocalMachine\\Root", "sha256", identity.SHA256)
	store, err := openLocalMachineRootStore()
	if err != nil {
		return err
	}
	storeOpen := true
	mutationAttempted := false
	defer func() {
		if retErr == nil || !mutationAttempted {
			return
		}
		if cleanupErr := deleteCAIdentityFromMachineRoot(identity); cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("roll back incomplete machine CA trust installation: %w", cleanupErr))
			return
		}
		slog.Warn("ca_trust_install_rolled_back", "store", "LocalMachine\\Root", "sha256", identity.SHA256)
	}()
	defer func() {
		if storeOpen {
			_ = windows.CertCloseStore(store, 0)
		}
	}()

	slog.Info("ca_trust_store_add_started", "store", "LocalMachine\\Root")
	mutationAttempted = true
	storedContext, err := addCertificateToStore(store, certificate.Raw)
	if err != nil {
		return err
	}
	contextOpen := true
	defer func() {
		if contextOpen {
			_ = windows.CertFreeCertificateContext(storedContext)
		}
	}()
	storedDER, err := certificateContextDER(storedContext)
	if err != nil {
		return fmt.Errorf("verify stored CA certificate: %w", err)
	}
	if !bytes.Equal(storedDER, certificate.Raw) {
		return fmt.Errorf("Windows certificate store returned different CA certificate bytes")
	}
	storedIdentity, err := certificateContextIdentity(storedContext)
	if err != nil {
		return fmt.Errorf("verify stored CA certificate: %w", err)
	}
	if storedIdentity != identity {
		return fmt.Errorf("Windows certificate store returned a different CA certificate")
	}
	if err := windows.CertFreeCertificateContext(storedContext); err != nil {
		contextOpen = false
		return fmt.Errorf("release installed CA certificate context: %w", err)
	}
	contextOpen = false
	if err := windows.CertCloseStore(store, 0); err != nil {
		storeOpen = false
		return fmt.Errorf("close LocalMachine root certificate store: %w", err)
	}
	storeOpen = false

	trusted, err := isCAIdentityInMachineRoot(identity)
	if err != nil {
		return fmt.Errorf("verify installed machine CA trust: %w", err)
	}
	if !trusted {
		return fmt.Errorf("LocalMachine root update completed without the requested CA certificate")
	}
	slog.Info("ca_trust_store_updated", "store", "LocalMachine\\Root", "sha256", identity.SHA256)
	return nil
}

// isCATrusted checks for the exact generated CA rather than accepting another
// certificate that happens to share its display name.
func isCATrusted(certPath string) bool {
	if _, err := loadCATrustCleanupMarker(); err == nil {
		return false
	} else if !errors.Is(err, os.ErrNotExist) {
		slog.Error("ca_trust_cleanup_marker_check_failed", "err", err)
		return false
	}
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil {
		return false
	}
	trusted, err := isCAIdentityInMachineRoot(identity)
	if err != nil {
		slog.Error("ca_trust_check_failed", "err", err)
		return false
	}
	owned, err := isWindowsMachineCATrustIdentityOwned(configDir(), identity)
	if err != nil {
		slog.Error("ca_trust_ownership_check_failed", "err", err)
		return false
	}
	if !owned {
		return false
	}
	if trusted {
		if err := verifyWindowsSystemCATrust(configDir()); err != nil {
			slog.Error("ca_trust_chain_check_failed", "err", err)
			return false
		}
	}
	if trusted {
		// This also migrates exact cleanup evidence for CAs installed by older
		// releases, which only retained wfca.crt.
		if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
			slog.Error("ca_trust_identity_persist_failed", "err", err)
			return false
		}
	}
	return trusted
}

func isCATrustCleanupRequired() bool {
	if _, err := loadCATrustCleanupMarker(); err == nil || !errors.Is(err, os.ErrNotExist) {
		return true
	}
	record, recordExists, err := loadWindowsMachineCATrustRecordForCurrentOwner(configDir())
	if err != nil {
		return true
	}
	identity, identityErr := loadCACertificateIdentity(localCACertPath())
	if identityErr != nil {
		return recordExists
	}
	present, presentErr := isCAIdentityInMachineRoot(identity)
	if presentErr != nil {
		return true
	}
	if !recordExists {
		return present
	}
	if record.Phase != windowsMachineCATrustActive || !containsCAIdentity(record.caIdentities(), identity) || !present {
		return true
	}
	return verifyWindowsSystemCATrust(configDir()) != nil
}

func isCAIdentityTrusted(identity caCertificateIdentity) (bool, error) {
	store, err := openCurrentUserRootTrustStore()
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	context, found, err := findCertificateByIdentity(store, identity)
	if context != nil {
		_ = windows.CertFreeCertificateContext(context)
	}
	return found, err
}

func isCAIdentityInMachineRoot(identity caCertificateIdentity) (bool, error) {
	store, err := openLocalMachineRootStore()
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	context, found, err := findCertificateByIdentity(store, identity)
	if context != nil {
		_ = windows.CertFreeCertificateContext(context)
	}
	return found, err
}

func verifyWindowsSystemCATrust(stateDir string) error {
	ca, err := loadExistingCA(stateDir)
	if err != nil {
		return fmt.Errorf("load CA for Windows chain validation: %w", err)
	}
	const trustCheckHost = "wcf-trust-check.invalid"
	leaf, err := ca.LeafCert(trustCheckHost)
	if err != nil {
		return fmt.Errorf("create Windows trust-check certificate: %w", err)
	}
	if leaf.Leaf == nil {
		return fmt.Errorf("Windows trust-check certificate is unavailable")
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{
		DNSName:   trustCheckHost,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("validate WCF CA through the Windows system chain engine: %w", err)
	}
	return nil
}

// openCurrentUserRootTrustStore uses the normal logical Root view so status
// reflects both inherited LocalMachine roots and effective per-user roots.
func openCurrentUserRootTrustStore() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString("Root")
	if err != nil {
		return 0, fmt.Errorf("encode CurrentUser root trust store name: %w", err)
	}
	store, err := windows.CertOpenSystemStore(0, name)
	runtime.KeepAlive(name)
	if err != nil {
		return 0, fmt.Errorf("open CurrentUser root trust store: %w", err)
	}
	return store, nil
}

// removeCATrust removes every exact WCF-owned identity from the machine store
// and from the legacy per-user registry store used by earlier releases.
func removeCATrust(certPath string) error {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return err
	}
	if err := validateCanonicalWindowsCACertPath(certPath); err != nil {
		return err
	}
	machineRecord, machineRecordExists, err := loadWindowsMachineCATrustRecordForCurrentOwner(configDir())
	if err != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	identities, evidenceErr := loadWindowsCATrustCleanupIdentities(certPath)
	if evidenceErr != nil && !machineRecordExists {
		return evidenceErr
	}
	if evidenceErr != nil {
		slog.Warn("profile_ca_trust_evidence_ignored", "err", evidenceErr)
		identities = nil
	}
	if machineRecordExists {
		for _, identity := range machineRecord.caIdentities() {
			if !containsCAIdentity(identities, identity) {
				identities = append(identities, identity)
			}
		}
	}
	if len(identities) == 0 {
		_ = removeCATrustCleanupMarker()
		return nil
	}
	anyMachine := false
	anyLegacy := false
	for _, identity := range identities {
		machine, err := isCAIdentityInMachineRoot(identity)
		if err != nil {
			return fmt.Errorf("inspect machine CA trust before removal: %w", err)
		}
		legacy, err := isCAIdentityInCurrentUserRegistryRoot(identity)
		if err != nil {
			return fmt.Errorf("inspect legacy current-user CA trust before removal: %w", err)
		}
		anyMachine = anyMachine || machine
		anyLegacy = anyLegacy || legacy
	}
	if anyMachine && !machineRecordExists {
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  fmt.Errorf("LocalMachine Root contains the exact CA without an administrator-protected WCF ownership record"),
		}
	}
	if !anyMachine && !anyLegacy && !machineRecordExists {
		return clearWindowsCATrustCleanupEvidence()
	}

	var legacyMutationErr error
	if anyLegacy {
		legacyMutationErr = invokeWindowsLegacyCATrustCleanup()
	}
	var machineMutationErr error
	if machineRecordExists {
		if markerErr := ensureCATrustCleanupMarkerForCleanup(identities); markerErr != nil {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: markerErr}
		}
		machineMutationErr = invokeWindowsCATrustHelper(windowsCATrustActionRemove)
	}
	operationCode := firstCATrustErrorCode(machineMutationErr, legacyMutationErr)
	if operationCode == caTrustHelperTimeoutCode {
		if markerErr := ensureCATrustCleanupMarkerForCleanup(identities); markerErr != nil {
			return &caTrustOperationError{
				Code: caTrustCleanupRequiredCode,
				Err:  errors.Join(machineMutationErr, legacyMutationErr, markerErr),
			}
		}
	}

	var verificationErr error
	for _, identity := range identities {
		machine, err := waitForCAIdentityMachinePresence(identity, false)
		if err != nil {
			verificationErr = errors.Join(verificationErr, fmt.Errorf("inspect machine CA %s after removal: %w", identity.SHA256, err))
		} else if machine {
			verificationErr = errors.Join(verificationErr, fmt.Errorf("machine CA %s remains after removal", identity.SHA256))
		}
		legacy, err := isCAIdentityInCurrentUserRegistryRoot(identity)
		if err != nil {
			verificationErr = errors.Join(verificationErr, fmt.Errorf("inspect legacy current-user CA %s after removal: %w", identity.SHA256, err))
		} else if legacy {
			verificationErr = errors.Join(verificationErr, fmt.Errorf("legacy current-user CA %s remains after removal", identity.SHA256))
		}
	}
	if _, recordExists, err := loadWindowsMachineCATrustRecordForCurrentOwner(configDir()); err != nil {
		verificationErr = errors.Join(verificationErr, fmt.Errorf("inspect protected machine CA trust ownership after removal: %w", err))
	} else if recordExists {
		verificationErr = errors.Join(verificationErr, fmt.Errorf("protected machine CA trust ownership remained after removal"))
	}
	if verificationErr != nil {
		if markerErr := ensureCATrustCleanupMarkerForCleanup(identities); markerErr != nil {
			verificationErr = errors.Join(verificationErr, markerErr)
		}
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  errors.Join(machineMutationErr, legacyMutationErr, fmt.Errorf("Windows CA trust cleanup is incomplete: %w", verificationErr)),
		}
	}
	if !isConclusiveWindowsCATrustMutation(machineMutationErr) {
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  errors.Join(machineMutationErr, fmt.Errorf("the elevated cleanup launcher ended before WCF could confirm its child stopped")),
		}
	}
	if err := clearWindowsCATrustCleanupEvidence(); err != nil {
		return err
	}
	if operationCode == caTrustHelperTimeoutCode {
		return &caTrustOperationError{Code: caTrustHelperTimeoutCode, Err: errors.Join(machineMutationErr, legacyMutationErr)}
	}
	if machineMutationErr != nil || legacyMutationErr != nil {
		slog.Warn("ca_trust_remove_reconciled", "err", errors.Join(machineMutationErr, legacyMutationErr))
	}
	slog.Info("ca_trust_removed", "store", "LocalMachine\\Root+legacy CurrentUser\\Root", "certificates", len(identities))
	return nil
}

func loadWindowsCATrustCleanupIdentities(certPath string) ([]caCertificateIdentity, error) {
	return loadWindowsCATrustCleanupIdentitiesFromState(filepath.Dir(filepath.Dir(certPath)))
}

func loadWindowsCATrustCleanupIdentitiesFromState(stateDir string) ([]caCertificateIdentity, error) {
	var certIdentity *caCertificateIdentity
	identity, certErr := loadCACertificateIdentity(filepath.Join(stateDir, "ca", "wfca.crt"))
	if certErr == nil {
		certIdentity = &identity
	}
	var persistedIdentity *caCertificateIdentity
	persisted, err := loadPersistedCATrustIdentity(filepath.Join(stateDir, caTrustIdentityFileName))
	if err == nil {
		persistedIdentity = &persisted
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var markerIdentity *caCertificateIdentity
	marker, err := loadPersistedCATrustIdentity(filepath.Join(stateDir, caTrustCleanupMarkerFileName))
	if err == nil {
		markerIdentity = &marker
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load Windows CA trust cleanup marker: %w", err)
	}
	identities := uniqueCAIdentities(certIdentity, persistedIdentity, markerIdentity)
	if len(identities) == 0 && certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
		return nil, certErr
	}
	return identities, nil
}

func deleteCAIdentityFromCurrentUserRegistryRoot(identity caCertificateIdentity) error {
	store, key, exists, err := openCurrentUserRegistryRootStore()
	if err != nil || !exists {
		return err
	}
	defer key.Close()
	defer windows.CertCloseStore(store, 0)
	return deleteCAIdentityFromStore(store, identity, "legacy CurrentUser root")
}

func isCAIdentityInCurrentUserRegistryRoot(identity caCertificateIdentity) (bool, error) {
	store, key, exists, err := openCurrentUserRegistryRootStoreWithAccess(registry.READ)
	if err != nil || !exists {
		return false, err
	}
	defer key.Close()
	defer windows.CertCloseStore(store, 0)
	context, found, err := findCertificateByIdentity(store, identity)
	if context != nil {
		_ = windows.CertFreeCertificateContext(context)
	}
	return found, err
}

func deleteCAIdentityFromMachineRoot(identity caCertificateIdentity) error {
	store, err := openLocalMachineRootStore()
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	return deleteCAIdentityFromStore(store, identity, "LocalMachine root")
}

func deleteCAIdentityFromStore(store windows.Handle, identity caCertificateIdentity, storeName string) error {
	for {
		context, present, err := findCertificateByIdentity(store, identity)
		if err != nil {
			return fmt.Errorf("find CA certificate for removal: %w", err)
		}
		if !present {
			return nil
		}
		// CertDeleteCertificateFromStore frees context even when deletion fails.
		if err := windows.CertDeleteCertificateFromStore(context); err != nil {
			return fmt.Errorf("delete CA certificate from %s store: %w", storeName, err)
		}
	}
}

func openLocalMachineRootStore() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString("Root")
	if err != nil {
		return 0, fmt.Errorf("encode LocalMachine root store name: %w", err)
	}
	store, err := windows.CertOpenStore(
		uintptr(windows.CERT_STORE_PROV_SYSTEM_W),
		0,
		0,
		windows.CERT_SYSTEM_STORE_LOCAL_MACHINE|
			windows.CERT_STORE_OPEN_EXISTING_FLAG,
		uintptr(unsafe.Pointer(name)),
	)
	runtime.KeepAlive(name)
	if err != nil {
		return 0, fmt.Errorf("open LocalMachine root certificate store: %w", err)
	}
	return store, nil
}

func openCurrentUserRegistryRootStore() (windows.Handle, registry.Key, bool, error) {
	return openCurrentUserRegistryRootStoreWithAccess(registry.ALL_ACCESS)
}

func openCurrentUserRegistryRootStoreWithAccess(access uint32) (windows.Handle, registry.Key, bool, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, windowsCurrentUserRootRegistryKey, access)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, 0, false, nil
	}
	if err != nil {
		return 0, 0, false, fmt.Errorf("open legacy CurrentUser root registry store: %w", err)
	}
	store, err := windows.CertOpenStore(uintptr(windows.CERT_STORE_PROV_REG), 0, 0, 0, uintptr(key))
	if err != nil {
		_ = key.Close()
		return 0, 0, false, fmt.Errorf("open legacy CurrentUser root certificate store: %w", err)
	}
	return store, key, true, nil
}

func localCATrustCleanupMarkerPath() string {
	return filepath.Join(configDir(), caTrustCleanupMarkerFileName)
}

func loadCATrustCleanupMarker() (caCertificateIdentity, error) {
	return loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath())
}

func persistCATrustCleanupMarker(identity caCertificateIdentity) error {
	if existing, err := loadCATrustCleanupMarker(); err == nil {
		if existing != identity {
			return fmt.Errorf("Windows CA trust cleanup marker identifies a different certificate")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := persistCATrustIdentity(localCATrustCleanupMarkerPath(), identity); err != nil {
		return fmt.Errorf("persist Windows CA trust cleanup marker: %w", err)
	}
	return nil
}

func ensureCATrustCleanupMarkerForCleanup(identities []caCertificateIdentity) error {
	if len(identities) == 0 {
		return fmt.Errorf("cannot persist Windows CA trust cleanup marker without an identity")
	}
	existing, err := loadCATrustCleanupMarker()
	if err == nil {
		for _, identity := range identities {
			if existing == identity {
				return nil
			}
		}
		return fmt.Errorf("Windows CA trust cleanup marker is outside the authorized cleanup identities")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return persistCATrustCleanupMarker(identities[0])
}

func removeCATrustCleanupMarker() error {
	if err := os.Remove(localCATrustCleanupMarkerPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove Windows CA trust cleanup marker: %w", err)
	}
	return nil
}

func clearWindowsCATrustCleanupEvidence() error {
	return errors.Join(
		removeCATrustCleanupMarker(),
		removePersistedCATrustIdentity(localCATrustIdentityPath()),
	)
}

func uniqueCAIdentities(candidates ...*caCertificateIdentity) []caCertificateIdentity {
	identities := make([]caCertificateIdentity, 0, len(candidates))
	seen := make(map[caCertificateIdentity]struct{}, len(candidates))
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if _, exists := seen[*candidate]; exists {
			continue
		}
		seen[*candidate] = struct{}{}
		identities = append(identities, *candidate)
	}
	return identities
}

func firstCATrustErrorCode(errs ...error) string {
	for _, err := range errs {
		if code := caTrustOperationErrorCode(err); code != "" {
			return code
		}
	}
	return ""
}

func isConclusiveWindowsCATrustMutation(err error) bool {
	if err == nil || errors.Is(err, errWindowsCATrustChildFailed) {
		return true
	}
	code := caTrustOperationErrorCode(err)
	return code == caTrustApprovalCanceledCode || code == caTrustHelperTimeoutCode
}

func validateCanonicalWindowsCACertPath(certPath string) error {
	actual, err := filepath.Abs(filepath.Clean(certPath))
	if err != nil {
		return fmt.Errorf("resolve CA certificate path: %w", err)
	}
	expected, err := filepath.Abs(filepath.Clean(localCACertPath()))
	if err != nil {
		return fmt.Errorf("resolve active CA certificate path: %w", err)
	}
	if !strings.EqualFold(actual, expected) {
		return fmt.Errorf("CA trust mutation is limited to the active WCF certificate")
	}
	return nil
}

func waitForCAIdentityTrust(identity caCertificateIdentity, want bool) (bool, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		trusted, err := isCAIdentityTrusted(identity)
		if err != nil || trusted == want || !time.Now().Before(deadline) {
			return trusted, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func waitForCAIdentityMachinePresence(identity caCertificateIdentity, want bool) (bool, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		present, err := isCAIdentityInMachineRoot(identity)
		if err != nil || present == want || !time.Now().Before(deadline) {
			return present, err
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func findCertificateByIdentity(store windows.Handle, identity caCertificateIdentity) (*windows.CertContext, bool, error) {
	if err := validateCACertificateIdentity(identity); err != nil {
		return nil, false, err
	}
	var previous *windows.CertContext
	for {
		context, err := windows.CertEnumCertificatesInStore(store, previous)
		// CertEnumCertificatesInStore always frees the previous context.
		previous = nil
		if err != nil {
			if errors.Is(err, syscall.Errno(uintptr(windows.CRYPT_E_NOT_FOUND))) ||
				errors.Is(err, windows.ERROR_NO_MORE_FILES) {
				return nil, false, nil
			}
			return nil, false, err
		}
		storedIdentity, identityErr := certificateContextIdentity(context)
		if identityErr != nil {
			_ = windows.CertFreeCertificateContext(context)
			return nil, false, identityErr
		}
		if storedIdentity == identity {
			return context, true, nil
		}
		previous = context
	}
}

func certificateContextIdentity(context *windows.CertContext) (caCertificateIdentity, error) {
	der, err := certificateContextDER(context)
	if err != nil {
		return caCertificateIdentity{}, err
	}
	return caIdentityForDER(der), nil
}

func certificateContextDER(context *windows.CertContext) ([]byte, error) {
	if context == nil || context.EncodedCert == nil || context.Length == 0 {
		return nil, fmt.Errorf("certificate store returned an empty certificate context")
	}
	return unsafe.Slice(context.EncodedCert, int(context.Length)), nil
}
