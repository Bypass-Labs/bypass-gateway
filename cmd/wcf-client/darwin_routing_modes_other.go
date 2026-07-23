//go:build !darwin

package main

func runInternalDarwinRoutingModeIfRequested([]string) (bool, error) {
	return false, nil
}
