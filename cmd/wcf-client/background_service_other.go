//go:build !linux && !darwin

package main

func runningAsBackgroundService() bool { return false }
