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

// activateStartupRouting makes exact CA trust a prerequisite of publishing any
// proxy configuration. A missing or rotated CA is repaired first; routing stays
// off unless the operating system subsequently trusts that exact certificate.
func activateStartupRouting(proxyAddr, dashboardAddr, certPath string,
	trusted func(string) bool,
	installTrust func(string) error,
	setRouting func(string, string, string) error,
) error {
	if !trusted(certPath) {
		if err := installTrust(certPath); err != nil {
			return fmt.Errorf("install startup CA trust: %w", err)
		}
	}
	if !trusted(certPath) {
		return errors.New("startup CA installation completed without trusting the exact certificate")
	}
	if err := setRouting(proxyAddr, dashboardAddr, certPath); err != nil {
		return fmt.Errorf("configure startup routing: %w", err)
	}
	return nil
}
