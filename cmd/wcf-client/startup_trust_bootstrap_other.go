//go:build !windows && !darwin && !linux

package main

func startupMayInstallCATrust() bool { return false }
