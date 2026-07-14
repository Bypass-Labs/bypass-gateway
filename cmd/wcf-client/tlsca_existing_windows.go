//go:build windows

package main

import (
	"crypto/tls"
	"path/filepath"
	"time"
)

// loadExistingCA validates an already generated CA pair without creating or
// repairing files. Privileged trust helpers must never authorize a different
// certificate than the pair the running proxy already loaded.
func loadExistingCA(configDir string) (*WFCA, error) {
	certDir := filepath.Join(configDir, "ca")
	w := &WFCA{certDir: certDir, now: time.Now, cache: make(map[string]*tls.Certificate)}
	if err := w.load(filepath.Join(certDir, "wfca.crt"), filepath.Join(certDir, "wfca.key")); err != nil {
		return nil, err
	}
	return w, nil
}
