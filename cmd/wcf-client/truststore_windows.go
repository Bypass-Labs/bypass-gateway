//go:build windows

package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// installCATrust imports the exact WCF CA into the current user's trusted root
// store through CryptoAPI. Avoiding a command-line certificate installer is
// important because Windows can otherwise wait on a hidden confirmation UI.
func installCATrust(certPath string) (retErr error) {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return err
	}
	certificate, err := loadCACertificate(certPath)
	if err != nil {
		return err
	}
	identity := caIdentityForCertificate(certificate)
	if persisted, loadErr := loadPersistedCATrustIdentity(localCATrustIdentityPath()); loadErr == nil && persisted != identity {
		// The local CA was regenerated while exact evidence for the previous CA
		// survived. Remove that stale root by fingerprint before publishing the
		// new identity; otherwise every future install/remove would deadlock on
		// the mismatch and leave the old root trusted indefinitely.
		if err := deleteCAIdentity(persisted); err != nil {
			return fmt.Errorf("remove superseded CA trust: %w", err)
		}
		if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
			return err
		}
	} else if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		return loadErr
	}
	alreadyTrusted, err := isCAIdentityTrusted(identity)
	if err != nil {
		return fmt.Errorf("inspect existing CA trust: %w", err)
	}
	// Persist exact cleanup evidence before mutating the certificate store. If
	// the store update partially succeeds, uninstall can still identify and
	// remove only the certificate this client attempted to install.
	if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		return fmt.Errorf("persist CA trust cleanup identity: %w", err)
	}
	if alreadyTrusted {
		return nil
	}
	mutationAttempted := false
	defer func() {
		if retErr == nil || !mutationAttempted {
			return
		}
		if cleanupErr := deleteCAIdentity(identity); cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("roll back incomplete CA trust installation: %w", cleanupErr))
			return
		}
		if cleanupErr := removePersistedCATrustIdentity(localCATrustIdentityPath()); cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove CA trust cleanup identity after rollback: %w", cleanupErr))
			return
		}
		slog.Warn("ca_trust_install_rolled_back", "store", "CurrentUser\\Root", "sha256", identity.SHA256)
	}()
	slog.Info("ca_trust_install_started", "store", "CurrentUser\\Root", "sha256", identity.SHA256)
	store, err := openCurrentUserRootStore()
	if err != nil {
		return err
	}
	slog.Info("ca_trust_store_opened", "store", "CurrentUser\\Root")
	storeOpen := true
	defer func() {
		if storeOpen {
			_ = windows.CertCloseStore(store, 0)
		}
	}()
	slog.Info("ca_trust_store_add_started", "store", "CurrentUser\\Root")
	mutationAttempted = true
	storedContext, err := addCertificateToStore(store, certificate.Raw)
	if err != nil {
		return err
	}
	slog.Info("ca_trust_store_add_completed", "store", "CurrentUser\\Root")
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
	freeErr := windows.CertFreeCertificateContext(storedContext)
	contextOpen = false
	if freeErr != nil {
		return fmt.Errorf("release installed CA certificate context: %w", freeErr)
	}
	closeErr := windows.CertCloseStore(store, 0)
	storeOpen = false
	if closeErr != nil {
		return fmt.Errorf("close CurrentUser root certificate store: %w", closeErr)
	}
	slog.Info("ca_trust_store_updated", "store", "CurrentUser\\Root", "sha256", identity.SHA256)
	trusted, err := isCAIdentityTrusted(identity)
	if err != nil {
		return fmt.Errorf("verify installed CA trust: %w", err)
	}
	if !trusted {
		return fmt.Errorf("Windows certificate store update completed without trusting the requested CA certificate")
	}
	slog.Info("ca_trust_installed", "store", "CurrentUser\\Root", "cert", certPath)
	return nil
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

// isCATrusted checks for the exact generated CA rather than accepting another
// certificate that happens to share its display name.
func isCATrusted(certPath string) bool {
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil {
		return false
	}
	trusted, err := isCAIdentityTrusted(identity)
	if err != nil {
		slog.Error("ca_trust_check_failed", "err", err)
		return false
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

// openCurrentUserRootTrustStore uses the normal logical Root view so status
// reflects what Windows TLS consumers can actually trust. Managed mutations use
// openCurrentUserRootStore below to bypass only the legacy protected-root UI.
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

// removeCATrust removes the WCF CA from the user's trusted root store.
func removeCATrust(certPath string) error {
	var certIdentity *caCertificateIdentity
	identity, certErr := loadCACertificateIdentity(certPath)
	if certErr == nil {
		certIdentity = &identity
	}

	var persistedIdentity *caCertificateIdentity
	persisted, err := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if err == nil {
		persistedIdentity = &persisted
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	identities := uniqueCACleanupIdentities(certIdentity, persistedIdentity)
	if len(identities) == 0 {
		if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
			return certErr
		}
		return nil
	}
	// If wfca.crt still exists but the durable record does not (for example
	// after upgrading an older release), create the record before deletion.
	if persistedIdentity == nil && certIdentity != nil {
		if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), *certIdentity); err != nil {
			return fmt.Errorf("persist CA trust cleanup identity: %w", err)
		}
	}
	for _, identity := range identities {
		if err := deleteCAIdentity(identity); err != nil {
			return err
		}
	}
	if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
		return err
	}
	slog.Info("ca_trust_removed", "store", "CurrentUser\\Root", "certificates", len(identities))
	return nil
}

func deleteCAIdentity(identity caCertificateIdentity) error {
	store, err := openCurrentUserRootStore()
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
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
			return fmt.Errorf("delete CA certificate from CurrentUser root store: %w", err)
		}
	}
}

func openCurrentUserRootStore() (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString("Root")
	if err != nil {
		return 0, fmt.Errorf("encode CurrentUser root store name: %w", err)
	}
	// CurrentUser Root is a protected logical store. Open it explicitly with the
	// unprotected flag so an application-managed root can be added without the
	// legacy protected-root confirmation path blocking a headless GUI process.
	// The dashboard action is the user's explicit consent, and every mutation is
	// still constrained to the exact certificate fingerprints persisted above.
	store, err := windows.CertOpenStore(
		uintptr(windows.CERT_STORE_PROV_SYSTEM_W),
		0,
		0,
		windows.CERT_SYSTEM_STORE_CURRENT_USER|
			windows.CERT_SYSTEM_STORE_UNPROTECTED_FLAG|
			windows.CERT_STORE_OPEN_EXISTING_FLAG,
		uintptr(unsafe.Pointer(name)),
	)
	runtime.KeepAlive(name)
	if err != nil {
		return 0, fmt.Errorf("open CurrentUser root certificate store: %w", err)
	}
	return store, nil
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
