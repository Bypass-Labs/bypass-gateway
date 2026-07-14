//go:build windows

package main

import (
	"errors"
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
	pacURL := expectedPACURL(dashboardAddr)

	// A PAC is executable policy. Fetching and composing an arbitrary managed
	// PAC safely would require preserving its authentication, failover, DNS, and
	// return semantics. Refuse automatic setup instead of silently bypassing it
	// or reporting coverage that browsers do not have.
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return routingOperationError("opening browser proxy settings", err)
	}
	defer inetKey.Close()
	existingPAC, _, _ := inetKey.GetStringValue("AutoConfigURL")
	if existingPAC != "" && !isOwnedPACURL(existingPAC, "") {
		slog.Warn("wininet_foreign_pac", "code", "foreign_pac_deployment_blocked",
			"detail", "managed PAC left unchanged; automatic WCF routing was not enabled")
		return foreignPACSetupError()
	}

	// --- 1. Environment variables ---
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return routingOperationError("opening process proxy settings", err)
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
	type previousRegistryValue struct {
		value  string
		exists bool
	}
	previous := make(map[string]previousRegistryValue, len(envVars))
	for name := range envVars {
		value, _, readErr := envKey.GetStringValue(name)
		previous[name] = previousRegistryValue{value: value, exists: readErr == nil}
	}
	restoreEnvironment := func() {
		for name, old := range previous {
			if old.exists {
				_ = envKey.SetStringValue(name, old.value)
			} else {
				_ = envKey.DeleteValue(name)
			}
		}
	}
	for name, val := range envVars {
		if err := envKey.SetStringValue(name, val); err != nil {
			restoreEnvironment()
			return routingOperationError("setting process proxy variables", err)
		}
		slog.Info("proxy_env_set", "var", name, "value", val)
	}

	// --- 2. WinINET via PAC (browsers, WinHTTP-based apps) ---
	// Use a PAC instead of a machine-wide manual proxy so ONLY AI hosts route
	// through WCF and everything else stays DIRECT. This bounds the blast
	// radius: if WCF stops, the OS can't reach the PAC/proxy and falls back to
	// DIRECT, so general browsing survives instead of dying on a dead port.
	if err := inetKey.SetStringValue("AutoConfigURL", pacURL); err != nil {
		restoreEnvironment()
		return routingOperationError("publishing the browser PAC", err)
	}
	// Disable any manual proxy so the PAC is the only setting steering browser
	// traffic (and so an older WCF version cannot remain active in parallel).
	if err := inetKey.SetDWordValue("ProxyEnable", 0); err != nil {
		restoreEnvironment()
		if existingPAC == "" {
			_ = inetKey.DeleteValue("AutoConfigURL")
		} else {
			_ = inetKey.SetStringValue("AutoConfigURL", existingPAC)
		}
		return routingOperationError("disabling the legacy browser proxy", err)
	}
	_ = inetKey.DeleteValue("ProxyServer")
	_ = inetKey.DeleteValue("ProxyOverride")
	slog.Info("wininet_pac_set")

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
		if val, _, err := inetKey.GetStringValue("AutoConfigURL"); err == nil && isOwnedPACURL(val, "") {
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

func inspectSystemProxy(proxyAddr, dashboardAddr string) systemProxyHealth {
	proxyURL := "http://" + proxyAddr
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: err})
	}
	defer envKey.Close()
	httpProxy, _, httpErr := envKey.GetStringValue("HTTP_PROXY")
	httpsProxy, _, httpsErr := envKey.GetStringValue("HTTPS_PROXY")

	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: err})
	}
	defer inetKey.Close()
	pacURL, _, pacErr := inetKey.GetStringValue("AutoConfigURL")
	if pacErr != nil && !errors.Is(pacErr, registry.ErrNotExist) {
		return classifyRoutingCoverage(routingObservation{InspectionError: pacErr})
	}
	observation := routingObservation{
		Targets:          1,
		EnvironmentHTTP:  httpErr == nil && strings.EqualFold(httpProxy, proxyURL),
		EnvironmentHTTPS: httpsErr == nil && strings.EqualFold(httpsProxy, proxyURL),
	}
	if pacURL != "" {
		if isOwnedPACURL(pacURL, dashboardAddr) {
			observation.OwnedEnabled = 1
		} else if isOwnedPACURL(pacURL, "") {
			// A stale WCF PAC is incomplete coverage, but it is safe for WCF to
			// replace and must not be mislabeled as enterprise-managed policy.
		} else {
			observation.ForeignPACs = 1
		}
	}
	return classifyRoutingCoverage(observation)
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
