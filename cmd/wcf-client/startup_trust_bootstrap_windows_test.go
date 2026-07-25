//go:build windows

package main

import "testing"

func TestWindowsStartupMayInstallCATrust(t *testing.T) {
	if !startupMayInstallCATrust() {
		t.Fatal("Windows startup must preserve automatic exact-CA trust bootstrap")
	}
}
