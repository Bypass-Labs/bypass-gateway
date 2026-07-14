//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// localCATrustIdentityPath is deliberately outside the CA material directory.
// If wfca.crt is lost or partially removed, Windows cleanup can still select
// the exact CurrentUser root certificate without falling back to its name.
func localCATrustIdentityPath() string {
	return filepath.Join(configDir(), caTrustIdentityFileName)
}

func removePersistedCATrustIdentity(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove CA trust identity: %w", err)
	}
	return nil
}
