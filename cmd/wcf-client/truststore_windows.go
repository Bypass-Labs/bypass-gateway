//go:build windows

package main

import (
	"fmt"
	"log/slog"
	"os/exec"
)

// installCATrust imports the WCF CA into the current user's trusted root
// certificate store using certutil. This allows HTTPS interception to work
// for processes running under this user.
func installCATrust(certPath string) error {
	cmd := exec.Command("certutil", "-user", "-addstore", "Root", certPath)
	hideConsole(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil: %s: %w", string(out), err)
	}
	slog.Info("ca_trust_installed", "store", "CurrentUser\\Root", "cert", certPath)
	return nil
}

// isCATrusted checks if "WebCook Firewall CA" is in the user's trusted roots.
func isCATrusted() bool {
	cmd := exec.Command("certutil", "-user", "-verifystore", "Root", "WebCook Firewall CA")
	hideConsole(cmd)
	err := cmd.Run()
	return err == nil
}

// removeCATrust removes the WCF CA from the user's trusted root store.
func removeCATrust() error {
	cmd := exec.Command("certutil", "-user", "-delstore", "Root", "WebCook Firewall CA")
	hideConsole(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("certutil: %s: %w", string(out), err)
	}
	slog.Info("ca_trust_removed", "store", "CurrentUser\\Root")
	return nil
}
