//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

const caStartupLockWait = 15 * time.Second

func acquireExclusiveFileLock(configDir, name string, wait time.Duration, busyError error) (func(), error) {
	path := filepath.Join(configDir, name)
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("CA startup lock path is a symbolic link")
	} else if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("CA startup lock path is not a regular file")
	}
	var overlapped windows.Overlapped
	deadline := time.Now().Add(caStartupLockWait)
	for {
		err = windows.LockFileEx(
			windows.Handle(file.Fd()),
			windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
			0, 1, 0, &overlapped,
		)
		if err == nil {
			return func() {
				_ = windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
				_ = file.Close()
			}, nil
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			file.Close()
			return nil, err
		}
		if wait <= 0 && busyError != nil {
			file.Close()
			return nil, busyError
		}
		if !time.Now().Before(deadline) {
			file.Close()
			return nil, fmt.Errorf("timed out waiting %s for another client", caStartupLockWait)
		}
		time.Sleep(25 * time.Millisecond)
	}
}
