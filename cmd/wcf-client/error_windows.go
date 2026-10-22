//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	user32         = syscall.NewLazyDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
)

// showFatalError displays a Windows MessageBox with the error message.
func showFatalError(msg string) {
	title, _ := syscall.UTF16PtrFromString("Bypass Gateway Client Error")
	text, _ := syscall.UTF16PtrFromString(msg)
	const mbIconError = 0x00000010
	procMessageBox.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), mbIconError)
}
