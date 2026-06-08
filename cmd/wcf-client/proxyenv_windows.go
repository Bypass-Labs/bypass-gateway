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

// setSystemProxy configures the machine so all new processes route through WCF:
//  1. User-level HTTPS_PROXY / HTTP_PROXY env vars (Node, Python, curl, Go)
//  2. WinINET system proxy (Chrome, Edge, IE, most Windows apps)
//  3. CA trust env vars so Node/Python accept the MITM cert
func setSystemProxy(proxyAddr, caCertPath string) error {
	proxyURL := "http://" + proxyAddr

	// --- 1. Environment variables ---
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open registry Environment key: %w", err)
	}
	defer envKey.Close()

	envVars := map[string]string{
		"HTTPS_PROXY": proxyURL,
		"HTTP_PROXY":  proxyURL,
	}
	if caCertPath != "" {
		envVars["NODE_EXTRA_CA_CERTS"] = caCertPath
		envVars["REQUESTS_CA_BUNDLE"] = caCertPath
		envVars["SSL_CERT_FILE"] = caCertPath
	}
	for name, val := range envVars {
		if err := envKey.SetStringValue(name, val); err != nil {
			return fmt.Errorf("set %s: %w", name, err)
		}
		slog.Info("proxy_env_set", "var", name, "value", val)
	}

	// --- 2. WinINET system proxy (browsers, WinHTTP-based apps) ---
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE)
	if err != nil {
		slog.Warn("wininet_proxy_skip", "err", err)
	} else {
		defer inetKey.Close()
		_ = inetKey.SetDWordValue("ProxyEnable", 1)
		_ = inetKey.SetStringValue("ProxyServer", proxyAddr)
		// Bypass local addresses and the dashboard itself.
		_ = inetKey.SetStringValue("ProxyOverride", "localhost;127.0.0.1;<local>")
		slog.Info("wininet_proxy_set", "server", proxyAddr)
	}

	broadcastSettingChange()
	broadcastInternetSettingChange()
	return nil
}

// clearSystemProxy removes proxy settings if they point to this proxy.
func clearSystemProxy(proxyAddr string) error {
	proxyURL := "http://" + proxyAddr

	// --- 1. Environment variables ---
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return fmt.Errorf("open registry Environment key: %w", err)
	}
	defer envKey.Close()

	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
		val, _, err := envKey.GetStringValue(name)
		if err != nil {
			continue
		}
		if strings.EqualFold(val, proxyURL) {
			_ = envKey.DeleteValue(name)
			slog.Info("proxy_env_cleared", "var", name)
		}
	}
	// Remove CA trust vars only if they point to a WCF path.
	for _, name := range []string{"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
		val, _, err := envKey.GetStringValue(name)
		if err != nil {
			continue
		}
		if strings.Contains(strings.ToLower(val), "wcf") || strings.Contains(strings.ToLower(val), "wfca") {
			_ = envKey.DeleteValue(name)
			slog.Info("ca_env_cleared", "var", name)
		}
	}

	// --- 2. WinINET ---
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE|registry.QUERY_VALUE)
	if err == nil {
		defer inetKey.Close()
		// Only disable if currently pointing to us.
		val, _, err := inetKey.GetStringValue("ProxyServer")
		if err == nil && strings.EqualFold(val, proxyAddr) {
			_ = inetKey.SetDWordValue("ProxyEnable", 0)
			_ = inetKey.DeleteValue("ProxyServer")
			_ = inetKey.DeleteValue("ProxyOverride")
			slog.Info("wininet_proxy_cleared")
		}
	}

	broadcastSettingChange()
	broadcastInternetSettingChange()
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

// broadcastSettingChange sends WM_SETTINGCHANGE for Environment so new
// processes pick up env var changes.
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

// broadcastInternetSettingChange notifies WinINET consumers (browsers)
// that proxy settings changed.
func broadcastInternetSettingChange() {
	wininet := syscall.NewLazyDLL("wininet.dll")
	internetSetOption := wininet.NewProc("InternetSetOptionW")

	const INTERNET_OPTION_SETTINGS_CHANGED = 39
	const INTERNET_OPTION_REFRESH = 37

	internetSetOption.Call(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
	internetSetOption.Call(0, INTERNET_OPTION_REFRESH, 0, 0)
}
