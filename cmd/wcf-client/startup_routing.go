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

// activateStartupRouting serializes the startup trust/routing transaction with
// dashboard mutations. The dashboard starts listening before this transaction
// so its PAC endpoint is available, but callers must observe an in-progress
// operation instead of treating the helper's temporary cleanup marker as a
// durable trust failure.
func (d *Dashboard) activateStartupRouting(proxyAddr, dashboardAddr, certPath string) error {
	if !d.beginRoutingOperation("activating_startup_routing") {
		return errors.New("another routing or CA trust operation is already in progress")
	}
	defer d.finishRoutingOperation()

	hooks := d.resolvedRoutingHooks()
	err := activateStartupRouting(
		proxyAddr, dashboardAddr, certPath,
		hooks.isTrusted, hooks.installTrust, hooks.setProxy,
	)
	if err != nil {
		d.recordTrustResult(caTrustOperationErrorCode(err), err.Error(), hooks.cleanupTrust())
		return err
	}
	d.recordTrustResult("", "", false)
	return nil
}
