package main

import (
	"errors"
	"fmt"
)

// reconcileStartupRoutingTrust prevents persisted WCF routing from steering
// HTTPS into interception after the exact CA was removed or became unusable.
func reconcileStartupRoutingTrust(proxyAddr, dashboardAddr, certPath string,
	inspect func(string, string) systemProxyHealth,
	clear func(string, string, string) error,
	trusted func(string) bool,
) (bool, error) {
	routing := inspect(proxyAddr, dashboardAddr)
	if !routingMustStayTrusted(routing) || trusted(certPath) {
		return false, nil
	}
	clearErr := clear(proxyAddr, dashboardAddr, certPath)
	after := inspect(proxyAddr, dashboardAddr)
	if !routingIsConclusiveWCFInactive(after) {
		return false, errors.Join(
			clearErr,
			fmt.Errorf("WCF routing remained %s after startup trust reconciliation", after.State),
		)
	}
	// Some platform cleanup helpers can report a failure after clearing the
	// WCF-owned values. The inspected postcondition is authoritative: do not
	// disable the proxy when WCF routing is conclusively gone.
	return true, nil
}
