package main

import "errors"

var errClientInstanceRunning = errors.New("another Bypass Gateway Client instance is starting or running")

func acquireCAStartupLock(configDir string) (func(), error) {
	return acquireExclusiveFileLock(configDir, ".ca-startup.lock", caStartupLockWait, nil)
}

func acquireClientInstanceLock(configDir string) (func(), error) {
	return acquireExclusiveFileLock(configDir, ".client-instance.lock", 0, errClientInstanceRunning)
}
