//go:build windows

package main

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// installCATrust imports the WCF CA into the current user's trusted root
// certificate store using certutil. This allows HTTPS interception to work
// for processes running under this user.
func installCATrust(certPath string) error {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return err
	}
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil {
		return err
	}
	if persisted, loadErr := loadPersistedCATrustIdentity(localCATrustIdentityPath()); loadErr == nil && persisted != identity {
		// The local CA was regenerated while exact evidence for the previous CA
		// survived. Remove that stale root by fingerprint before publishing the
		// new identity; otherwise every future install/remove would deadlock on
		// the mismatch and leave the old root trusted indefinitely.
		if err := deleteCAThumbprint(persisted.SHA1); err != nil {
			return fmt.Errorf("remove superseded CA trust: %w", err)
		}
		if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
			return err
		}
	} else if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		return loadErr
	}
	// Persist exact cleanup evidence before mutating the certificate store. If
	// certutil partially succeeds and then fails, uninstall can still identify
	// and remove only the certificate this client attempted to install.
	if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		return fmt.Errorf("persist CA trust cleanup identity: %w", err)
	}
	cmd := exec.Command("certutil", "-user", "-addstore", "Root", certPath)
	hideConsole(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil: %s: %w", string(out), err)
	}
	trusted, err := isCAThumbprintTrusted(identity.SHA1)
	if err != nil {
		return fmt.Errorf("verify installed CA trust: %w", err)
	}
	if !trusted {
		return fmt.Errorf("certutil completed without trusting the requested CA certificate")
	}
	slog.Info("ca_trust_installed", "store", "CurrentUser\\Root", "cert", certPath)
	return nil
}

// isCATrusted checks for the exact generated CA rather than accepting another
// certificate that happens to share its display name.
func isCATrusted(certPath string) bool {
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil {
		return false
	}
	trusted, err := isCAThumbprintTrusted(identity.SHA1)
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

func isCAThumbprintTrusted(thumbprint string) (bool, error) {
	store, err := openCurrentUserRootStore()
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	context, found, err := findCertificateBySHA1(store, thumbprint)
	if context != nil {
		_ = windows.CertFreeCertificateContext(context)
	}
	return found, err
}

// removeCATrust removes the WCF CA from the user's trusted root store.
func removeCATrust(certPath string) error {
	var certIdentity *caCertificateIdentity
	identity, err := loadCACertificateIdentity(certPath)
	if err == nil {
		certIdentity = &identity
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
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
		if err := deleteCAThumbprint(identity.SHA1); err != nil {
			return err
		}
	}
	if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
		return err
	}
	slog.Info("ca_trust_removed", "store", "CurrentUser\\Root", "certificates", len(identities))
	return nil
}

func uniqueCACleanupIdentities(certIdentity, persistedIdentity *caCertificateIdentity) []caCertificateIdentity {
	identities := make([]caCertificateIdentity, 0, 2)
	if certIdentity != nil {
		identities = append(identities, *certIdentity)
	}
	if persistedIdentity != nil && (certIdentity == nil || *persistedIdentity != *certIdentity) {
		identities = append(identities, *persistedIdentity)
	}
	return identities
}

func deleteCAThumbprint(thumbprint string) error {
	store, err := openCurrentUserRootStore()
	if err != nil {
		return err
	}
	defer windows.CertCloseStore(store, 0)
	for {
		context, present, err := findCertificateBySHA1(store, thumbprint)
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
	store, err := windows.CertOpenSystemStore(0, name)
	if err != nil {
		return 0, fmt.Errorf("open CurrentUser root certificate store: %w", err)
	}
	return store, nil
}

func findCertificateBySHA1(store windows.Handle, thumbprint string) (*windows.CertContext, bool, error) {
	raw, err := hex.DecodeString(thumbprint)
	if err != nil || len(raw) != sha1.Size {
		return nil, false, fmt.Errorf("invalid SHA-1 certificate thumbprint")
	}
	blob := windows.CryptHashBlob{Size: uint32(len(raw)), Data: &raw[0]}
	context, err := windows.CertFindCertificateInStore(
		store,
		windows.X509_ASN_ENCODING|windows.PKCS_7_ASN_ENCODING,
		0,
		windows.CERT_FIND_SHA1_HASH,
		unsafe.Pointer(&blob),
		nil,
	)
	if err != nil {
		if errors.Is(err, syscall.Errno(uintptr(windows.CRYPT_E_NOT_FOUND))) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return context, true, nil
}
