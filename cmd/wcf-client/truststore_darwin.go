//go:build darwin

package main

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

// installCATrust imports the WCF CA into the macOS system keychain so all
// processes (browsers, CLIs, SDKs) trust the MITM certificate.
// Requires admin privileges (sudo) for the system keychain.
func installCATrust(certPath string) error {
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
		return nil
	}
	slog.Info("ca_trust_installed", "keychain", "System", "cert", certPath)
	return nil
}

// isCATrusted checks if "WebCook Firewall CA" is in the system or login keychain.
func isCATrusted() bool {
	// Check system keychain.
	cmd := exec.Command("security", "find-certificate",
		"-c", "WebCook Firewall CA",
		"/Library/Keychains/System.keychain")
	if cmd.Run() == nil {
		return true
	}
	// Check login keychain.
	cmd2 := exec.Command("security", "find-certificate",
		"-c", "WebCook Firewall CA",
		userLoginKeychain())
	return cmd2.Run() == nil
}

// removeCATrust removes the WCF CA from keychains. installCATrust may have
// placed it in EITHER the System or the login keychain (and both can end up
// populated over the app's lifetime), so delete from both independently rather
// than stopping at the first success — otherwise isCATrusted would still report
// trusted via the remaining copy.
func removeCATrust() error {
	keychains := []string{"/Library/Keychains/System.keychain", userLoginKeychain()}
	for _, kc := range keychains {
		// Repeat until no more matches: delete-certificate removes one cert per
		// call. Cap iterations so a misbehaving tool can't spin forever.
		for i := 0; i < 100; i++ {
			if exec.Command("security", "delete-certificate", "-c", "WebCook Firewall CA", kc).Run() != nil {
				break
			}
		}
	}
	if isCATrusted() {
		return fmt.Errorf("delete-certificate: WCF CA still present after removal")
	}
	slog.Info("ca_trust_removed")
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
