//go:build windows

package main

import (
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// setSystemProxy sets user-level HTTPS_PROXY and HTTP_PROXY environment
// variables via the Windows registry and broadcasts WM_SETTINGCHANGE so
// new processes (Explorer, terminals, etc.) pick them up immediately.
func setSystemProxy(proxyAddr string) error {
	proxyURL := "http://" + proxyAddr

	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open registry Environment key: %w", err)
	}
	defer k.Close()

	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
		if err := k.SetStringValue(name, proxyURL); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
		slog.Info("proxy_env_set", "var", name, "value", proxyURL)
	}

	broadcastSettingChange()
	return nil
}

// clearSystemProxy removes user-level HTTPS_PROXY and HTTP_PROXY if they
// point to this proxy, then broadcasts the change.
func clearSystemProxy(proxyAddr string) error {
	proxyURL := "http://" + proxyAddr

	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open registry Environment key: %w", err)
	}
	defer k.Close()

	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
		val, _, err := k.GetStringValue(name)
		if err != nil {
			continue // not set
		}
		if strings.EqualFold(val, proxyURL) {
			_ = k.DeleteValue(name)
			slog.Info("proxy_env_cleared", "var", name)
		}
	}

	broadcastSettingChange()
	return nil
}

// isSystemProxySet checks if user-level HTTPS_PROXY points to this proxy.
func isSystemProxySet(proxyAddr string) bool {
	proxyURL := "http://" + proxyAddr

	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()

	val, _, err := k.GetStringValue("HTTPS_PROXY")
	if err != nil {
		return false
	}
	return strings.EqualFold(val, proxyURL)
}

// broadcastSettingChange sends WM_SETTINGCHANGE so running shells and
// Explorer pick up the new environment variables without reboot.
func broadcastSettingChange() {
	user32 := syscall.NewLazyDLL("user32.dll")
	sendMessageTimeout := user32.NewProc("SendMessageTimeoutW")

	env, _ := syscall.UTF16PtrFromString("Environment")
	const HWND_BROADCAST = 0xFFFF
	const WM_SETTINGCHANGE = 0x001A
	const SMTO_ABORTIFHUNG = 0x0002

	sendMessageTimeout.Call(
		uintptr(HWND_BROADCAST),
		uintptr(WM_SETTINGCHANGE),
		0,
		uintptr(unsafe.Pointer(env)),
		uintptr(SMTO_ABORTIFHUNG),
		uintptr(5000),
		0,
	)
}
