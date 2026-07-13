//go:build windows

package main

import (
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

func systemProxySupported() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && !isService
}

// setSystemProxy configures the machine so new processes route AI traffic
// through WCF:
//  1. User-level HTTPS_PROXY / HTTP_PROXY env vars (Node, Python, curl, Go)
//  2. WinINET via a PAC (Chrome, Edge, IE, most Windows apps) — ONLY AI hosts
//     go through the proxy; everything else is DIRECT, so if WCF stops, general
//     browsing keeps working instead of the whole machine losing internet.
//  3. CA trust env vars so Node/Python accept the MITM cert
func setSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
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

	// --- 2. WinINET via PAC (browsers, WinHTTP-based apps) ---
	// Use a PAC instead of a machine-wide manual proxy so ONLY AI hosts route
	// through WCF and everything else stays DIRECT. This bounds the blast
	// radius: if WCF stops, the OS can't reach the PAC/proxy and falls back to
	// DIRECT, so general browsing survives instead of dying on a dead port.
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		slog.Warn("wininet_proxy_skip", "err", err)
	} else {
		defer inetKey.Close()
		// Don't clobber a pre-existing enterprise PAC (mirrors the darwin guard).
		// There's no reliable way to restore an overwritten corporate
		// AutoConfigURL, so leave it intact — WCF just won't intercept browser
		// AI traffic on this machine (the CLI env vars still cover terminals).
		existing, _, _ := inetKey.GetStringValue("AutoConfigURL")
		if existing != "" && !strings.Contains(strings.ToLower(existing), "/proxy.pac") {
			slog.Warn("wininet_foreign_pac", "url", existing,
				"detail", "existing PAC left intact; WCF will not intercept browser AI traffic on this machine")
		} else {
			pacURL := "http://" + dashboardAddr + "/proxy.pac"
			_ = inetKey.SetStringValue("AutoConfigURL", pacURL)
			// Disable any manual proxy so the PAC is the only thing steering
			// routing (and so an older version's machine-wide proxy is undone).
			_ = inetKey.SetDWordValue("ProxyEnable", 0)
			_ = inetKey.DeleteValue("ProxyServer")
			_ = inetKey.DeleteValue("ProxyOverride")
			slog.Info("wininet_pac_set", "pac", pacURL)
		}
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
		// Clear the PAC if it is ours (points at /proxy.pac).
		if val, _, err := inetKey.GetStringValue("AutoConfigURL"); err == nil &&
			strings.Contains(strings.ToLower(val), "/proxy.pac") {
			_ = inetKey.DeleteValue("AutoConfigURL")
			slog.Info("wininet_pac_cleared")
		}
		// Disable a legacy machine-wide manual proxy if it still points to us
		// (older versions set ProxyServer instead of a PAC).
		if val, _, err := inetKey.GetStringValue("ProxyServer"); err == nil && strings.EqualFold(val, proxyAddr) {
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
