package main

import (
	"errors"
	"fmt"
)

func shouldAutoActivateRouting(snap ConfigSnapshot) bool {
	switch snap.Mode {
	case "guest":
		return true
	case "selfserve":
		return snap.AuthToken != ""
	case "org":
		return snap.Enrolled()
	default:
		return false
	}
}

// startupMayBootstrapCATrust reports whether this process may initiate a new
// trust mutation. A background service must never manufacture an interactive
// Keychain/UAC prompt during login or crash recovery. It may still restore PAC
// routing when the exact WCF CA is already trusted and owned.
func startupMayBootstrapCATrust() bool {
	return startupMayInstallCATrust() && !runningAsBackgroundService()
}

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

// activateStartupRouting serializes startup with every dashboard routing and
// trust mutation. Linux deliberately passes mayInstallTrust=false: an ordinary
// background-service start may restore routing only after the exact CA was
// explicitly trusted by the user; it must never manufacture a pkexec prompt.
// Windows and macOS retain their existing interactive startup bootstrap.
func (d *Dashboard) activateStartupRouting(proxyAddr, dashboardAddr, certPath string,
	mayInstallTrust bool,
) (bool, error) {
	if !d.beginRoutingOperation("activating_startup_routing") {
		return false, errors.New("another routing or CA trust operation is already in progress")
	}
	defer d.finishRoutingOperation()

	hooks := d.resolvedRoutingHooks()
	enabled, err := d.activateStartupRoutingLocked(
		proxyAddr, dashboardAddr, certPath, mayInstallTrust, hooks,
	)
	if err != nil {
		status := d.routingStatusSnapshot()
		if status.TrustCode == "" && !status.TrustCleanupRequired {
			d.recordTrustResult(caTrustOperationErrorCode(err), err.Error(), hooks.cleanupTrust())
		}
		return false, err
	}
	d.recordTrustResult("", "", false)
	return enabled, nil
}

// reconcileSystemProxyPolicy updates native process-routing semantics before
// the enforcer publishes a newly authenticated bundle. A failed rotation
// disables every exactly owned route and environment value; the previous
// policy remains published until a later sync can reconcile conclusively.
func (d *Dashboard) reconcileSystemProxyPolicy(next systemProxyPolicy) error {
	if !systemProxySupported() {
		return nil
	}
	if !d.routingMu.TryLock() {
		return errors.New("another routing or CA trust operation is already in progress")
	}
	defer d.finishRoutingOperation()

	hooks := d.resolvedPolicyReconciliationHooks()
	snap := d.cfg.Snapshot()
	current := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	if routingIsConclusiveWCFInactive(current) {
		return nil
	}
	if current.State == routingStateError || current.State == routingStateDeploymentBlocked ||
		current.State == routingStateUnsupported {
		return fmt.Errorf("inspect routing before policy rotation: %s", current.Detail)
	}
	d.markRoutingOperationLocked("reconciling_policy_routing")

	// Stage the exact immutable body before the OS can fetch its versioned URL.
	// The snapshot survives the gap between this return and enforcer publication.
	next = d.stagePACPolicy(next)
	d.setPendingSystemProxyPolicy(&next)
	// Both mutation and its postcondition inspection must resolve the same
	// authenticated policy. The enforcer deliberately publishes next only
	// after this function returns successfully, so clearing pending here would
	// make inspection compare the new environment to the still-published old
	// policy and tear down a valid exclusion rotation.
	defer d.setPendingSystemProxyPolicy(nil)
	setErr := hooks.setProxy(snap.ProxyAddr, snap.DashboardAddr, d.caCertPath())
	if setErr == nil {
		after := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
		if after.Ready {
			return nil
		}
		setErr = fmt.Errorf("native routing policy rotation ended in %s: %s", after.State, after.Detail)
	}
	// A failed background lease may be observed by policy reconciliation before
	// its monitor runs. Transfer that generation's cleanup/restart responsibility
	// before clearProxy retires it; otherwise the stale monitor cannot restart it.
	var restart interface{ CommitRoutingRestart() bool }
	if errors.As(setErr, &restart) && restart.CommitRoutingRestart() {
		defer reportRoutingLifecycleFailure(setErr)
	}

	clearErr := hooks.clearProxy(snap.ProxyAddr, snap.DashboardAddr, d.caCertPath())
	after := hooks.inspect(snap.ProxyAddr, snap.DashboardAddr)
	if !routingIsConclusiveWCFInactive(after) {
		return errors.Join(setErr, clearErr,
			fmt.Errorf("native routing policy rotation failed and exact WCF routing remains %s", after.State))
	}
	return errors.Join(fmt.Errorf("native routing policy rotation failed; exact WCF routing was disabled: %w", setErr), clearErr)
}

// activateStartupRoutingLocked applies the same fail-safe transaction contract
// as the dashboard Enable action. Callers must hold routingMu.
func (d *Dashboard) activateStartupRoutingLocked(proxyAddr, dashboardAddr, certPath string,
	mayInstallTrust bool, hooks dashboardRoutingHooks,
) (bool, error) {
	if d.proxy == nil || !d.proxy.TLSEnabled() {
		return false, errors.New("TLS inspection is unavailable; startup routing remains off")
	}
	if !hooks.supported() {
		return false, errors.New("automatic system proxy configuration is unsupported")
	}

	routing := hooks.inspect(proxyAddr, dashboardAddr)
	trustedBefore := hooks.isTrusted(certPath)
	if d.routingStatusSnapshot().TrustCleanupRequired || hooks.cleanupTrust() {
		message := dashboardTrustCleanupRequiredMessage("Startup routing remains off")
		d.recordTrustResult(caTrustCleanupRequiredCode, message, true)
		return false, errors.New(message)
	}
	if routing.State == routingStateDeploymentBlocked || routing.State == routingStateUnsupported {
		return false, fmt.Errorf("startup routing preflight blocked: %s", routing.Detail)
	}
	if routing.State == routingStateError {
		return false, fmt.Errorf("startup routing inspection failed: %s", routing.Detail)
	}
	if routing.Ready && trustedBefore {
		return true, nil
	}

	// Never layer a new transaction over WCF-owned partial coverage. Clear it
	// first and treat the inspected postcondition, rather than a helper exit
	// code, as authoritative.
	if routing.Ready || routing.Partial {
		clearErr := hooks.clearProxy(proxyAddr, dashboardAddr, certPath)
		routing = hooks.inspect(proxyAddr, dashboardAddr)
		if !routingIsConclusiveWCFInactive(routing) {
			return false, errors.Join(clearErr,
				fmt.Errorf("WCF routing remained %s after startup preflight cleanup", routing.State))
		}
	}
	if !routingIsInactive(routing) {
		return false, fmt.Errorf("startup routing requires a conclusively inactive configuration: %s", routing.Detail)
	}

	if !trustedBefore && !mayInstallTrust {
		return false, nil
	}

	installedTrust := false
	if !trustedBefore {
		d.routingStatusMu.Lock()
		d.routingStatus.Operation = "awaiting_administrator"
		d.routingStatusMu.Unlock()
		if err := hooks.installTrust(certPath); err != nil {
			trustedNow := hooks.isTrusted(certPath)
			cleanupObserved := hooks.cleanupTrust()
			if trustedNow || cleanupObserved {
				outcome := d.removeDashboardCATrust(certPath, hooks)
				if outcome.failed() {
					d.recordTrustResult(outcome.Code, outcome.Message, outcome.CleanupRequired)
					return false, errors.Join(fmt.Errorf("install startup CA trust: %w", err), outcome.Err)
				}
			}
			_, code, message, cleanupRequired := trustOperationFailure(
				err, "install", false, false,
			)
			d.recordTrustResult(code, message, cleanupRequired)
			return false, fmt.Errorf("install startup CA trust: %w", err)
		}
		installedTrust = true
	}

	// Helper success is not proof. Verify the exact certificate immediately
	// before publishing PAC/environment routing.
	if !hooks.isTrusted(certPath) {
		var outcome dashboardTrustRemovalOutcome
		if installedTrust {
			outcome = d.removeDashboardCATrust(certPath, hooks)
		}
		message := "startup CA installation completed without trusting the exact certificate"
		code := caTrustInstallFailedCode
		if outcome.failed() {
			message = dashboardTrustCleanupRequiredMessage("Startup CA verification failed")
			code = caTrustCleanupRequiredCode
		}
		d.recordTrustResult(code, message, outcome.CleanupRequired)
		return false, errors.Join(errors.New(message), outcome.Err)
	}

	d.routingStatusMu.Lock()
	d.routingStatus.Operation = "configuring_routing"
	d.routingStatusMu.Unlock()
	if err := hooks.setProxy(proxyAddr, dashboardAddr, certPath); err != nil {
		return false, d.rollbackStartupRouting(
			proxyAddr, dashboardAddr, certPath, hooks, installedTrust,
			fmt.Errorf("configure startup routing: %w", err),
		)
	}
	routing = hooks.inspect(proxyAddr, dashboardAddr)
	if !routing.Ready || !hooks.isTrusted(certPath) {
		return false, d.rollbackStartupRouting(
			proxyAddr, dashboardAddr, certPath, hooks, installedTrust,
			fmt.Errorf("startup routing postcondition failed: state=%s detail=%s", routing.State, routing.Detail),
		)
	}
	return true, nil
}

func (d *Dashboard) rollbackStartupRouting(proxyAddr, dashboardAddr, certPath string,
	hooks dashboardRoutingHooks, installedTrust bool, setupErr error,
) error {
	clearErr := hooks.clearProxy(proxyAddr, dashboardAddr, certPath)
	routing := hooks.inspect(proxyAddr, dashboardAddr)
	routingInactive := routingIsConclusiveWCFInactive(routing)
	var trustOutcome dashboardTrustRemovalOutcome
	if installedTrust && routingInactive {
		d.routingStatusMu.Lock()
		d.routingStatus.Operation = "removing_trust"
		d.routingStatusMu.Unlock()
		trustOutcome = d.removeDashboardCATrust(certPath, hooks)
	}
	trusted := hooks.isTrusted(certPath)
	cleanupRequired := installedTrust && (trustOutcome.CleanupRequired ||
		(!routingInactive && (trusted || hooks.cleanupTrust())))
	if cleanupRequired {
		code := caTrustCleanupRequiredCode
		message := dashboardTrustCleanupRequiredMessage("Startup routing failed and is off")
		if !routingInactive {
			code = "routing_and_trust_cleanup_required"
			message = dashboardRoutingAndTrustCleanupRequiredMessage()
		}
		d.recordTrustResult(code, message, true)
		return errors.Join(setupErr, clearErr, trustOutcome.Err, errors.New(message))
	}
	if !routingInactive {
		message := fmt.Sprintf("startup routing rollback left WCF coverage in state %s", routing.State)
		d.recordTrustResult("routing_cleanup_required", message, false)
		return errors.Join(setupErr, clearErr, errors.New(message))
	}
	d.recordTrustResult("", "", false)
	return errors.Join(setupErr, clearErr, trustOutcome.Err)
}
