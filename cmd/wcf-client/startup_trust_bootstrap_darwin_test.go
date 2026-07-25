//go:build darwin

package main

import "testing"

func TestDarwinStartupMayInstallCATrust(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "")
	if !startupMayInstallCATrust() {
		t.Fatal("macOS startup must preserve automatic exact-CA trust bootstrap")
	}
	if !startupMayBootstrapCATrust() {
		t.Fatal("interactive macOS startup must allow exact-CA trust bootstrap")
	}
}

func TestDarwinBackgroundStartupNeverPromptsForCATrust(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	if startupMayBootstrapCATrust() {
		t.Fatal("macOS LaunchAgent startup must not initiate interactive CA trust")
	}
}
