//go:build darwin

package main

import "testing"

func TestDarwinStartupMayInstallCATrust(t *testing.T) {
	if !startupMayInstallCATrust() {
		t.Fatal("macOS startup must preserve automatic exact-CA trust bootstrap")
	}
}
