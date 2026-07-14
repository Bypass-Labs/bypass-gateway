//go:build !windows

package main

func captureOwnedRoutingSnapshot(_, _, _ string) (ownedRoutingSnapshot, error) {
	return ownedRoutingSnapshot{}, nil
}

func ownedCATrustedForSnapshot(certPath string) (bool, error) {
	return isCATrusted(certPath), nil
}

func restoreOwnedRoutingSnapshot(_, _, _ string, _ ownedRoutingSnapshot) error {
	return nil
}
