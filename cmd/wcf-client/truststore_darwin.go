//go:build darwin

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
)

// installCATrust imports the WCF CA into the macOS system keychain so all
// processes (browsers, CLIs, SDKs) trust the MITM certificate.
// Requires admin privileges (sudo) for the system keychain.
func installCATrust(certPath string) error {
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil {
		return err
	}
	if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		return fmt.Errorf("persist CA trust cleanup identity: %w", err)
	}
	// Try system keychain first (needs root/sudo).
	cmd := exec.Command("security", "add-trusted-cert",
		"-d", // add to admin trust settings
		"-r", "trustRoot",
		"-k", "/Library/Keychains/System.keychain",
		certPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// Fall back to user login keychain (no root needed).
		slog.Warn("ca_system_keychain_failed", "err", err, "output", string(out))
		cmd2 := exec.Command("security", "add-trusted-cert",
			"-r", "trustRoot",
			"-k", userLoginKeychain(),
			certPath)
		out2, err2 := cmd2.CombinedOutput()
		if err2 != nil {
			return fmt.Errorf("security add-trusted-cert: %s: %w", string(out2), err2)
		}
		slog.Info("ca_trust_installed", "keychain", "login", "cert", certPath)
		trusted, verifyErr := lookupCAFingerprintTrust(identity.SHA256)
		if verifyErr != nil {
			return fmt.Errorf("verify installed CA trust: %w", verifyErr)
		}
		if !trusted {
			return fmt.Errorf("security completed without trusting the requested CA certificate")
		}
		return nil
	}
	slog.Info("ca_trust_installed", "keychain", "System", "cert", certPath)
	trusted, verifyErr := lookupCAFingerprintTrust(identity.SHA256)
	if verifyErr != nil {
		return fmt.Errorf("verify installed CA trust: %w", verifyErr)
	}
	if !trusted {
		return fmt.Errorf("security completed without trusting the requested CA certificate")
	}
	return nil
}

// isCATrusted checks for the exact generated CA rather than accepting another
// certificate that happens to share its display name.
func isCATrusted(certPath string) bool {
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil {
		return false
	}
	trusted, err := lookupCAFingerprintTrust(identity.SHA256)
	if err != nil {
		slog.Error("ca_trust_check_failed", "err", err)
		return false
	}
	if trusted {
		if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
			slog.Error("ca_trust_identity_persist_failed", "err", err)
			return false
		}
	}
	return trusted
}

func isCATrustCleanupRequired() bool { return false }

func lookupCAFingerprintTrust(fingerprint string) (bool, error) {
	for _, keychain := range []string{"/Library/Keychains/System.keychain", userLoginKeychain()} {
		out, err := exec.Command("security", "find-certificate", "-a", "-Z", keychain).Output()
		if err != nil {
			return false, fmt.Errorf("query keychain %s: %w", keychain, err)
		}
		if securityOutputContainsFingerprint(string(out), fingerprint) {
			return true, nil
		}
	}
	return false, nil
}

func securityOutputContainsFingerprint(output, fingerprint string) bool {
	want := strings.ToUpper(strings.TrimSpace(fingerprint))
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.ToUpper(line))
		if len(fields) > 0 && fields[len(fields)-1] == want {
			return true
		}
	}
	return false
}

// removeCATrust removes the WCF CA from keychains. installCATrust may have
// placed it in EITHER the System or the login keychain (and both can end up
// populated over the app's lifetime), so delete from both independently rather
// than stopping at the first success — otherwise isCATrusted would still report
// trusted via the remaining copy.
func removeCATrust(certPath string) error {
	var certIdentity *caCertificateIdentity
	identity, certErr := loadCACertificateIdentity(certPath)
	if certErr == nil {
		certIdentity = &identity
	}
	var persistedIdentity *caCertificateIdentity
	persisted, persistedErr := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if persistedErr == nil {
		persistedIdentity = &persisted
	} else if !errors.Is(persistedErr, os.ErrNotExist) {
		return persistedErr
	}
	identities := uniqueCACleanupIdentities(certIdentity, persistedIdentity)
	if len(identities) == 0 {
		if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
			return certErr
		}
		return nil
	}
	if persistedIdentity == nil && certIdentity != nil {
		if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), *certIdentity); err != nil {
			return fmt.Errorf("persist CA trust cleanup identity: %w", err)
		}
	}
	keychains := []string{"/Library/Keychains/System.keychain", userLoginKeychain()}
	var cleanupErrs []error
	for _, identity := range identities {
		for _, kc := range keychains {
			// Repeat until no more matches: delete-certificate removes one cert per
			// call. Cap iterations so a misbehaving tool can't spin forever.
			for i := 0; i < 100; i++ {
				out, findErr := exec.Command("security", "find-certificate", "-a", "-Z", kc).Output()
				if findErr != nil {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("query keychain %s: %w", kc, findErr))
					break
				}
				if !securityOutputContainsFingerprint(string(out), identity.SHA256) {
					break
				}
				if err := exec.Command("security", "delete-certificate", "-Z", identity.SHA256, kc).Run(); err != nil {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("delete certificate from %s: %w", kc, err))
					break
				}
			}
		}
		trusted, verifyErr := lookupCAFingerprintTrust(identity.SHA256)
		if verifyErr != nil {
			cleanupErrs = append(cleanupErrs, verifyErr)
		} else if trusted {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("delete-certificate: WCF CA still present after removal"))
		}
	}
	if err := errors.Join(cleanupErrs...); err != nil {
		return err
	}
	if err := removePersistedCATrustIdentity(localCATrustIdentityPath()); err != nil {
		return err
	}
	slog.Info("ca_trust_removed", "certificates", len(identities))
	return nil
}

func userLoginKeychain() string {
	out, err := exec.Command("security", "default-keychain").Output()
	if err != nil {
		return "login.keychain"
	}
	// Output is like:    "/Users/foo/Library/Keychains/login.keychain-db"
	s := strings.TrimSpace(string(out))
	s = strings.Trim(s, "\"")
	return s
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
