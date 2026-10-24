//go:build !windows

package main

import "os"

func secureRequestHistoryFile(f *os.File) error { return f.Chmod(0o600) }
