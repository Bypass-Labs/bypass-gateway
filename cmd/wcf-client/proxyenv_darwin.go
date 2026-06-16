//go:build darwin

package main

import (
	"log/slog"
	"os/exec"
	"strings"
)

// setSystemProxy configures macOS so new processes route through WCF:
//  1. macOS system proxy via networksetup (browsers, system apps)
//  2. launchctl setenv for HTTPS_PROXY, HTTP_PROXY (new GUI processes)
//  3. CA trust env vars for Node, Python, curl
func setSystemProxy(proxyAddr, caCertPath string) error {
	parts := strings.SplitN(proxyAddr, ":", 2)
	host := parts[0]
	port := "8400"
	if len(parts) == 2 {
		port = parts[1]
	}

	// 1. System proxy via networksetup (affects browsers, system apps).
	for _, svc := range activeNetworkServices() {
		if autoProxyEnabled(svc) {
			// A PAC/auto-proxy (common on managed Macs) takes precedence over
			// the manual proxy in CFNetwork apps, so AI traffic on this service
			// may bypass inspection. Surface it instead of silently failing.
			slog.Warn("auto_proxy_active", "service", svc,
				"detail", "PAC/auto-proxy configured; AI traffic on this service may bypass WCF inspection")
		}
		_ = exec.Command("networksetup", "-setsecurewebproxy", svc, host, port).Run()
		_ = exec.Command("networksetup", "-setwebproxy", svc, host, port).Run()
		slog.Info("system_proxy_set", "service", svc, "host", host, "port", port)
	}

	// 2. Environment variables via launchctl (picked up by new GUI processes).
	proxyURL := "http://" + proxyAddr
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
		if err := exec.Command("launchctl", "setenv", name, val).Run(); err != nil {
			slog.Warn("launchctl_setenv_failed", "var", name, "err", err)
		} else {
			slog.Info("proxy_env_set", "var", name, "value", val)
		}
	}

	return nil
}

// clearSystemProxy removes proxy settings if they point to this proxy.
func clearSystemProxy(proxyAddr string) error {
	parts := strings.SplitN(proxyAddr, ":", 2)
	host := parts[0]
	port := "8400"
	if len(parts) == 2 {
		port = parts[1]
	}

	// 1. Disable system proxy only on services whose HTTPS proxy actually
	//    points at THIS host:port — matching isSystemProxySet, so we never
	//    clobber an unrelated proxy a user has on the same host, other port.
	for _, svc := range activeNetworkServices() {
		if h, p, enabled := getSecureProxy(svc); enabled && h == host && p == port {
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
			slog.Info("system_proxy_cleared", "service", svc)
		}
	}

	// 2. Unset environment variables.
	proxyURL := "http://" + proxyAddr
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
		val := launchctlGetenv(name)
		if strings.EqualFold(val, proxyURL) {
			_ = exec.Command("launchctl", "unsetenv", name).Run()
			slog.Info("proxy_env_cleared", "var", name)
		}
	}
	for _, name := range []string{"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
		val := launchctlGetenv(name)
		lower := strings.ToLower(val)
		if strings.Contains(lower, "wcf") || strings.Contains(lower, "wfca") {
			_ = exec.Command("launchctl", "unsetenv", name).Run()
			slog.Info("ca_env_cleared", "var", name)
		}
	}

	return nil
}

// isSystemProxySet checks if the system proxy on any active service points to this proxy.
func isSystemProxySet(proxyAddr string) bool {
	parts := strings.SplitN(proxyAddr, ":", 2)
	host := parts[0]
	port := "8400"
	if len(parts) == 2 {
		port = parts[1]
	}

	for _, svc := range activeNetworkServices() {
		h, p, enabled := getSecureProxy(svc)
		if enabled && h == host && p == port {
			return true
		}
	}
	// Also report set if our launchctl env var still points here, so the
	// shutdown teardown fires even when the networksetup proxy was turned off
	// independently — otherwise HTTPS_PROXY would dangle after exit.
	if strings.EqualFold(launchctlGetenv("HTTPS_PROXY"), "http://"+proxyAddr) {
		return true
	}
	return false
}

// activeNetworkServices returns names of active network services (Wi-Fi, Ethernet, etc.).
func activeNetworkServices() []string {
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return []string{"Wi-Fi"}
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		services = append(services, line)
	}
	if len(services) == 0 {
		return []string{"Wi-Fi"}
	}
	return services
}

// getSecureProxy returns the host, port, and enabled state of the HTTPS proxy for a service.
func getSecureProxy(service string) (host, port string, enabled bool) {
	out, err := exec.Command("networksetup", "-getsecurewebproxy", service).Output()
	if err != nil {
		return "", "", false
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Enabled:") {
			enabled = strings.TrimSpace(strings.TrimPrefix(line, "Enabled:")) == "Yes"
		} else if strings.HasPrefix(line, "Server:") {
			host = strings.TrimSpace(strings.TrimPrefix(line, "Server:"))
		} else if strings.HasPrefix(line, "Port:") {
			port = strings.TrimSpace(strings.TrimPrefix(line, "Port:"))
		}
	}
	return host, port, enabled
}

// autoProxyEnabled reports whether a PAC/auto-proxy URL is active on the service.
func autoProxyEnabled(service string) bool {
	out, err := exec.Command("networksetup", "-getautoproxyurl", service).Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Enabled:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Enabled:")) == "Yes"
		}
	}
	return false
}

func launchctlGetenv(name string) string {
	out, err := exec.Command("launchctl", "getenv", name).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
