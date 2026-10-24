//go:build !darwin

package main

func systemProxyPolicyReconciliationRequired() bool {
	return false
}

func setSystemProxyForPolicy(proxyAddr, dashboardAddr, certPath string, _ systemProxyPolicy) error {
	return setSystemProxy(proxyAddr, dashboardAddr, certPath)
}

func inspectSystemProxyForPolicy(proxyAddr, dashboardAddr string, _ systemProxyPolicy) systemProxyHealth {
	return inspectSystemProxy(proxyAddr, dashboardAddr)
}

func inspectSystemProxyForPolicyMutation(proxyAddr, dashboardAddr string, policy systemProxyPolicy) systemProxyHealth {
	return inspectSystemProxyForPolicy(proxyAddr, dashboardAddr, policy)
}
