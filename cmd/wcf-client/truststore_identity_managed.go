//go:build windows || darwin || linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Keep cleanup evidence outside the CA material directory. If the certificate
// is lost or corrupted, cleanup can still select only the exact trusted root.
func localCATrustIdentityPath() string {
	return filepath.Join(configDir(), caTrustIdentityFileName)
}

func removePersistedCATrustIdentity(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove CA trust identity: %w", err)
	}
	return nil
}
