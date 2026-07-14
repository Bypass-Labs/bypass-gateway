//go:build darwin

package main

import (
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
)

func systemProxySupported() bool { return true }

// setSystemProxy configures macOS so new processes route AI traffic through WCF:
//  1. macOS auto-proxy (PAC) via networksetup — ONLY AI hosts go through the
//     proxy; everything else is DIRECT, so if WCF stops, general browsing keeps
//     working instead of the whole machine losing internet (mirrors Windows).
//  2. launchctl setenv for HTTPS_PROXY, HTTP_PROXY (new GUI processes)
//  3. CA trust env vars for Node, Python, curl
func setSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	parts := strings.SplitN(proxyAddr, ":", 2)
	host := parts[0]
	port := "8400"
	if len(parts) == 2 {
		port = parts[1]
	}
	pacURL := "http://" + dashboardAddr + "/proxy.pac"
	services := activeNetworkServices()
	type previousPAC struct {
		url     string
		enabled bool
	}
	previous := make(map[string]previousPAC, len(services))
	for _, service := range services {
		url, enabled, err := getAutoProxyURL(service)
		if err != nil {
			return routingOperationError("reading browser PAC settings", err)
		}
		previous[service] = previousPAC{url: url, enabled: enabled}
		if url != "" && !isOwnedPACURL(url, "") {
			slog.Warn("auto_proxy_foreign", "service", service,
				"code", "foreign_pac_deployment_blocked",
				"detail", "managed PAC left unchanged; automatic WCF routing was not enabled")
			return foreignPACSetupError()
		}
	}
	restorePACs := func() {
		for service, old := range previous {
			if old.url == "" {
				_ = exec.Command("networksetup", "-setautoproxystate", service, "off").Run()
				continue
			}
			_ = exec.Command("networksetup", "-setautoproxyurl", service, old.url).Run()
			state := "off"
			if old.enabled {
				state = "on"
			}
			_ = exec.Command("networksetup", "-setautoproxystate", service, state).Run()
		}
	}

	// 1. Auto-proxy (PAC) via networksetup — selective AI-only routing.
	for _, svc := range services {
		if err := exec.Command("networksetup", "-setautoproxyurl", svc, pacURL).Run(); err != nil {
			restorePACs()
			return routingOperationError("publishing the browser PAC", fmt.Errorf("service %q: %w", svc, err))
		}
		if err := exec.Command("networksetup", "-setautoproxystate", svc, "on").Run(); err != nil {
			restorePACs()
			return routingOperationError("enabling the browser PAC", fmt.Errorf("service %q: %w", svc, err))
		}
		// Undo any legacy machine-wide manual proxy an older version set on this
		// service (only if it still points at us), so we don't leave both on.
		if h, p, on := getSecureProxy(svc); on && h == host && p == port {
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
		}
		slog.Info("system_pac_set", "service", svc)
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
	previousEnvironment := make(map[string]string, len(envVars))
	for name := range envVars {
		previousEnvironment[name] = launchctlGetenv(name)
	}
	restoreEnvironment := func() {
		for name, value := range previousEnvironment {
			if value == "" {
				_ = exec.Command("launchctl", "unsetenv", name).Run()
			} else {
				_ = exec.Command("launchctl", "setenv", name, value).Run()
			}
		}
	}
	for name, val := range envVars {
		if err := exec.Command("launchctl", "setenv", name, val).Run(); err != nil {
			restorePACs()
			restoreEnvironment()
			return routingOperationError("setting process proxy variables", fmt.Errorf("%s: %w", name, err))
		}
		slog.Info("proxy_env_set", "var", name, "value", val)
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

	// 1. Disable our routing per service. Only turn off OUR PAC (one that points
	//    at /proxy.pac) so a foreign/enterprise PAC is never disabled, and only
	//    turn off a legacy manual proxy that still points at THIS host:port, so
	//    we never clobber an unrelated proxy the user set on another port.
	for _, svc := range activeNetworkServices() {
		if url, enabled, _ := getAutoProxyURL(svc); enabled && isOwnedPACURL(url, "") {
			_ = exec.Command("networksetup", "-setautoproxystate", svc, "off").Run()
			slog.Info("system_pac_cleared", "service", svc)
		}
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

func inspectSystemProxy(proxyAddr, dashboardAddr string) systemProxyHealth {
	proxyURL := "http://" + proxyAddr
	services := activeNetworkServices()
	observation := routingObservation{
		Targets:          len(services),
		EnvironmentHTTP:  strings.EqualFold(launchctlGetenv("HTTP_PROXY"), proxyURL),
		EnvironmentHTTPS: strings.EqualFold(launchctlGetenv("HTTPS_PROXY"), proxyURL),
	}
	for _, service := range services {
		url, enabled, err := getAutoProxyURL(service)
		if err != nil {
			observation.InspectionError = err
			break
		}
		if url == "" {
			continue
		}
		if !isOwnedPACURL(url, dashboardAddr) {
			if isOwnedPACURL(url, "") {
				continue
			}
			observation.ForeignPACs++
			continue
		}
		if enabled {
			observation.OwnedEnabled++
		}
	}
	return classifyRoutingCoverage(observation)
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

// getAutoProxyURL returns the PAC URL and enabled state for a service.
// networksetup -getautoproxyurl prints:
//
//	URL: http://localhost:8401/proxy.pac
//	Enabled: Yes
func getAutoProxyURL(service string) (url string, enabled bool, err error) {
	out, err := exec.Command("networksetup", "-getautoproxyurl", service).Output()
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "URL:") {
			url = strings.TrimSpace(strings.TrimPrefix(line, "URL:"))
			if url == "(null)" {
				url = ""
			}
		} else if strings.HasPrefix(line, "Enabled:") {
			enabled = strings.TrimSpace(strings.TrimPrefix(line, "Enabled:")) == "Yes"
		}
	}
	return url, enabled, nil
}

func launchctlGetenv(name string) string {
	out, err := exec.Command("launchctl", "getenv", name).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
