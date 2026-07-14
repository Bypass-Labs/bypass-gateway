//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const caStartupLockWait = 15 * time.Second

func acquireExclusiveFileLock(configDir, name string, wait time.Duration, busyError error) (func(), error) {
	path := filepath.Join(configDir, name)
	fd, err := unix.Open(path, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("create CA startup lock handle")
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("CA startup lock path is not a regular file")
	}
	deadline := time.Now().Add(caStartupLockWait)
	for {
		err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() {
				_ = unix.Flock(fd, unix.LOCK_UN)
				_ = file.Close()
			}, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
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
