//go:build linux

package main

import "testing"

func TestLinuxStartupNeverInstallsCATrust(t *testing.T) {
	if startupMayInstallCATrust() {
		t.Fatal("Linux background startup must not request privileged CA trust installation")
	}
}
