//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// createNoWindow stops a console window from flashing on screen when the
// GUI-subsystem client spawns console child processes (certutil, dsregcmd).
const createNoWindow = 0x08000000 // CREATE_NO_WINDOW

// hideConsole configures cmd so its child process runs without a console window.
func hideConsole(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
