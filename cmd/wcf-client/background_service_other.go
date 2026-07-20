//go:build !linux

package main

func runningAsBackgroundService() bool { return false }
