//go:build !darwin

package main

func setSystemProxyForPolicy(proxyAddr, dashboardAddr, certPath string, _ systemProxyPolicy) error {
	return setSystemProxy(proxyAddr, dashboardAddr, certPath)
}

func inspectSystemProxyForPolicy(proxyAddr, dashboardAddr string, _ systemProxyPolicy) systemProxyHealth {
	return inspectSystemProxy(proxyAddr, dashboardAddr)
}
