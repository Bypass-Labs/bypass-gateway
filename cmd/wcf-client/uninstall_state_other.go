//go:build !windows

package main

import "fmt"

func captureOwnedRoutingSnapshot(_, _, _ string) (ownedRoutingSnapshot, error) {
	return ownedRoutingSnapshot{}, nil
}

func captureOwnedCATrustSnapshot(_ string) (ownedCATrustSnapshot, error) {
	return ownedCATrustSnapshot{}, nil
}

func restoreOwnedRoutingSnapshot(_, _, _ string, _ ownedRoutingSnapshot) error {
	return nil
}

func validateOwnedCATrustRollback(_ string, snapshot ownedCATrustSnapshot) error {
	if snapshot.any() {
		return fmt.Errorf("windows MSI CA trust snapshot is unsupported on this platform")
	}
	return nil
}

func commitOwnedCATrustForUninstall(_ string, snapshot ownedCATrustSnapshot) error {
	if snapshot.any() {
		return fmt.Errorf("windows MSI CA trust snapshot is unsupported on this platform")
	}
	return nil
}

func clientMachineTrustFinalizationComplete(_ string, snapshot ownedCATrustSnapshot) (bool, error) {
	if len(snapshot.MachineRoot) != 0 {
		return false, fmt.Errorf("windows MSI machine CA trust snapshot is unsupported on this platform")
	}
	return true, nil
}

func removeTransactionalTLSArtifacts() error {
	return removeLocalTLSArtifacts()
}

func runMSIMachineTrustAction(action string) error {
	return fmt.Errorf("windows MSI machine trust action %q is unavailable on this platform", action)
}
