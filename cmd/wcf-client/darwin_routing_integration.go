//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

const (
	darwinRoutingLifecycleTimeout = 75 * time.Second
	darwinRoutingHealthTimeout    = 10 * time.Second
)

type darwinRoutingLeaseHandle interface {
	Done() <-chan struct{}
	Err() error
	Check(context.Context) error
	Release(context.Context) error
}

type darwinRoutingEnvironmentWatchdogHandle interface {
	Done() <-chan struct{}
	Err() error
	TriggerCleanup(context.Context) error
	Disarm(context.Context) error
	Terminate() error
}

var (
	// This seam is closed in production. Darwin unit tests that predate the
	// package-owned broker explicitly enable it to exercise their fake
	// networksetup host; shipped code always uses the broker path.
	darwinRoutingDirectPACForTests bool

	darwinRoutingAcquireLease = func(ctx context.Context, pacURL string) (darwinRoutingLeaseHandle, error) {
		return acquireDarwinRoutingBrokerLease(ctx, pacURL)
	}
	darwinRoutingStartEnvironmentWatchdog = func() (darwinRoutingEnvironmentWatchdogHandle, error) {
		return startDarwinRoutingEnvironmentWatchdog()
	}
	darwinRoutingRecover               = recoverDarwinRoutingBroker
	darwinRoutingCleanupAfterLeaseLoss = cleanupDarwinRoutingEnvironmentAfterLeaseLoss

	darwinActiveRoutingLease      darwinRoutingLeaseHandle
	darwinActiveRoutingPACURL     string
	darwinActiveRoutingWatchdog   darwinRoutingEnvironmentWatchdogHandle
	darwinActiveRoutingGeneration uint64
	darwinRoutingRestartCommitted bool
)

type darwinRoutingGenerationFailure struct {
	cause      error
	generation uint64
}

func (failure *darwinRoutingGenerationFailure) Error() string { return failure.cause.Error() }
func (failure *darwinRoutingGenerationFailure) Unwrap() error { return failure.cause }

func (failure *darwinRoutingGenerationFailure) CommitRoutingRestart() bool {
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()
	if darwinRoutingRestartCommitted || darwinActiveRoutingGeneration != failure.generation {
		return false
	}
	darwinRoutingRestartCommitted = true
	// The caller now owns cleanup and notification. Retire only the monitor;
	// retain the handles so clearSystemProxyViaBrokerLocked can release them.
	darwinActiveRoutingGeneration++
	return true
}

// Called with darwinRoutingMu held. Interactive callers keep their current
// behavior; only background policy reconciliation claims automatic restart.
func darwinRoutingGenerationError(operation string, err error) error {
	cause := routingOperationError(operation, err)
	if !runningAsBackgroundService() {
		return cause
	}
	return &darwinRoutingGenerationFailure{cause: cause, generation: darwinActiveRoutingGeneration}
}

func setSystemProxyForPolicyViaBroker(proxyAddr, dashboardAddr, caCertPath string,
	policy systemProxyPolicy,
) error {
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()
	if darwinRoutingRestartCommitted {
		return &systemProxySetupError{
			State: routingStateError, Code: "routing_restart_pending",
			Message: "automatic routing cannot start while the macOS background client is committed to a fail-safe restart",
		}
	}

	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if err != nil {
		return err
	}
	inputs.processProxy = true
	inputs.noProxy, err = darwinNoProxyForPolicy(policy)
	if err != nil {
		return routingOperationError("deriving signed macOS host bypasses", err)
	}
	if policy.PACRevision != "" {
		if _, valid := pacRevisionQuery("v=" + policy.PACRevision); !valid {
			return errors.New("native PAC revision is invalid")
		}
		inputs.pacURL += "?v=" + policy.PACRevision
	}
	if darwinActiveRoutingLease != nil && darwinActiveRoutingPACURL != inputs.pacURL {
		// Finish the old generation under the same serialization lock before
		// creating new ownership. Its monitor then observes a detached generation
		// and cannot erase the new lease's environment after rotation.
		if err := clearSystemProxyViaBrokerLocked(proxyAddr, dashboardAddr, caCertPath); err != nil {
			return routingOperationError("retiring the previous macOS PAC revision", err)
		}
	}
	before, err := readDarwinEnvironmentRoutingState()
	if err != nil {
		return routingOperationError("reading macOS launchd routing environment", err)
	}
	ownership, ownershipExists, err := loadDarwinRoutingOwnership()
	if err != nil {
		return routingOperationError("reading macOS routing ownership", err)
	}
	var ownershipPtr *darwinRoutingEnvironmentOwnership
	if ownershipExists {
		ownershipPtr = &ownership
	}
	if err := preflightDarwinRoutingState(before, inputs, ownershipPtr); err != nil {
		return err
	}

	lease := darwinActiveRoutingLease
	watchdog := darwinActiveRoutingWatchdog
	if lease != nil {
		if darwinActiveRoutingPACURL != inputs.pacURL {
			return routingOperationError("rotating the privileged macOS routing lease",
				errors.New("the active PAC lease must be cleared before its endpoint changes"))
		}
		if err := liveDarwinRoutingLeaseError(lease); err != nil {
			return darwinRoutingGenerationError("checking the privileged macOS routing lease", err)
		}
		checkContext, cancel := context.WithTimeout(context.Background(), darwinRoutingHealthTimeout)
		checkErr := lease.Check(checkContext)
		cancel()
		if checkErr != nil {
			return darwinRoutingGenerationError("verifying the privileged macOS routing lease", checkErr)
		}
		if watchdog == nil {
			return darwinRoutingGenerationError("checking the macOS routing environment watchdog",
				errors.New("the active routing lease has no environment watchdog"))
		}
		if err := liveDarwinRoutingWatchdogError(watchdog); err != nil {
			return darwinRoutingGenerationError("checking the macOS routing environment watchdog", err)
		}
	} else if watchdog != nil {
		return routingOperationError("checking the macOS routing environment watchdog",
			errors.New("an environment watchdog remains without a routing lease"))
	}

	desiredEnvironment := darwinDesiredEnvironment(inputs)
	desiredIdentity := darwinEnvironmentIdentity(inputs)
	pendingOwnership := newDarwinRoutingOwnership(desiredIdentity, ownershipPtr)
	if err := persistDarwinRoutingOwnership(pendingOwnership); err != nil {
		return routingOperationError("recording macOS routing ownership", err)
	}
	rollbacks := []darwinRollback{{
		description: "restore macOS routing ownership",
		run:         func() error { return restoreDarwinRoutingOwnership(ownership, ownershipExists) },
	}}

	newWatchdog := false
	if watchdog == nil {
		watchdog, err = darwinRoutingStartEnvironmentWatchdog()
		if err != nil {
			return errors.Join(
				routingOperationError("starting the macOS routing environment watchdog", err),
				rollbackDarwinMutations(rollbacks),
			)
		}
		if watchdog == nil {
			return errors.Join(
				routingOperationError("starting the macOS routing environment watchdog",
					errors.New("the watchdog factory returned no watchdog")),
				rollbackDarwinMutations(rollbacks),
			)
		}
		newWatchdog = true
	}

	newLease := false
	fail := func(operation string, operationErr error) error {
		var cleanupErrs []error
		if newLease && lease != nil {
			releaseContext, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
			cleanupErrs = append(cleanupErrs, lease.Release(releaseContext))
			cancel()
		}
		rollbackErr := rollbackDarwinMutations(rollbacks)
		cleanupErrs = append(cleanupErrs, rollbackErr)
		if newWatchdog && watchdog != nil {
			watchdogContext, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
			// The child re-reads the durable ownership record and is therefore the
			// final authority for any environment residue left by a failed rollback.
			watchdogErr := watchdog.TriggerCleanup(watchdogContext)
			cancel()
			if watchdogErr != nil {
				watchdogErr = errors.Join(watchdogErr, watchdog.Terminate(),
					cleanupDarwinRoutingEnvironmentAfterLeaseLoss())
			}
			cleanupErrs = append(cleanupErrs, watchdogErr)
		}
		return errors.Join(routingOperationError(operation, operationErr), errors.Join(cleanupErrs...))
	}

	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "NODE_EXTRA_CA_CERTS"} {
		want := desiredEnvironment[name]
		if darwinEnvironmentEqual(name, before.environment[name], want) {
			continue
		}
		previous := before.environment[name]
		rollbacks = append(rollbacks, darwinEnvironmentRollback(name, previous))
		var mutationErr error
		if want == "" {
			mutationErr = unsetDarwinEnvironment(name)
		} else {
			mutationErr = setDarwinEnvironment(name, want)
		}
		if mutationErr != nil {
			return fail("setting process proxy variables", mutationErr)
		}
		current, readErr := getDarwinEnvironment(name)
		if readErr != nil {
			return fail("verifying process proxy variables", readErr)
		}
		if !darwinEnvironmentEqual(name, current, want) {
			return fail("verifying process proxy variables",
				fmt.Errorf("launchd did not retain %s", name))
		}
		slog.Info("proxy_env_set", "var", name)
	}
	for _, name := range []string{"REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
		previous := before.environment[name]
		if inputs.caPath == "" || previous != inputs.caPath {
			continue
		}
		rollbacks = append(rollbacks, darwinEnvironmentRollback(name, previous))
		if err := unsetDarwinEnvironment(name); err != nil {
			return fail("removing legacy CA process variables", err)
		}
		current, readErr := getDarwinEnvironment(name)
		if readErr != nil {
			return fail("verifying removal of legacy CA process variables", readErr)
		}
		if current != "" {
			return fail("verifying removal of legacy CA process variables",
				fmt.Errorf("launchd retained %s", name))
		}
		slog.Info("legacy_ca_env_cleared", "var", name)
	}

	if lease == nil {
		acquireContext, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
		lease, err = darwinRoutingAcquireLease(acquireContext, inputs.pacURL)
		cancel()
		if err != nil {
			return fail("acquiring the privileged macOS routing lease", err)
		}
		if lease == nil {
			return fail("acquiring the privileged macOS routing lease",
				errors.New("the routing broker returned no lease"))
		}
		newLease = true
	}
	if err := liveDarwinRoutingLeaseError(lease); err != nil {
		return fail("verifying the privileged macOS routing lease", err)
	}
	after, err := readDarwinEnvironmentRoutingState()
	if err != nil {
		return fail("verifying macOS launchd routing environment", err)
	}
	if err := verifyDarwinEnvironmentConfigured(after, desiredEnvironment); err != nil {
		return fail("verifying macOS launchd routing environment", err)
	}
	activeOwnership := darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema,
		OwnerUID:      pendingOwnership.OwnerUID,
		Phase:         darwinRoutingOwnershipActive,
		Owned:         []darwinRoutingEnvironmentIdentity{desiredIdentity},
		Desired:       desiredIdentity,
	}
	if err := persistDarwinRoutingOwnership(activeOwnership); err != nil {
		return fail("committing macOS routing ownership", err)
	}

	if newLease {
		darwinActiveRoutingLease = lease
		darwinActiveRoutingPACURL = inputs.pacURL
		darwinActiveRoutingWatchdog = watchdog
		darwinActiveRoutingGeneration++
		generation := darwinActiveRoutingGeneration
		go monitorDarwinRoutingGeneration(lease, watchdog, generation)
	}
	return nil
}

func clearSystemProxyViaBroker(proxyAddr, dashboardAddr, caCertPath string) error {
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()
	return clearSystemProxyViaBrokerLocked(proxyAddr, dashboardAddr, caCertPath)
}

func clearSystemProxyViaBrokerLocked(proxyAddr, dashboardAddr, caCertPath string) error {
	inputs, validationErr := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	var cleanupErrs []error
	if validationErr != nil {
		cleanupErrs = append(cleanupErrs, validationErr)
	}
	ownership, ownershipExists, ownershipErr := loadDarwinRoutingOwnership()
	if ownershipErr != nil {
		cleanupErrs = append(cleanupErrs,
			routingOperationError("reading macOS routing ownership for cleanup", ownershipErr))
	}
	state, stateErr := readDarwinEnvironmentRoutingState()
	if stateErr != nil {
		cleanupErrs = append(cleanupErrs,
			routingOperationError("reading macOS launchd routing environment for cleanup", stateErr))
	}
	var ownershipPtr *darwinRoutingEnvironmentOwnership
	if ownershipErr == nil && ownershipExists {
		ownershipPtr = &ownership
	}
	if stateErr == nil && ownershipErr == nil && validationErr == nil {
		for _, name := range darwinEnvironmentNames {
			current := state.environment[name]
			owned := darwinOwnershipMatches(ownershipPtr, name, current)
			if (name == "REQUESTS_CA_BUNDLE" || name == "SSL_CERT_FILE") &&
				inputs.caPath != "" && current == inputs.caPath {
				owned = true
			}
			if current == "" || !owned {
				continue
			}
			if err := unsetDarwinEnvironment(name); err != nil {
				cleanupErrs = append(cleanupErrs,
					routingOperationError("clearing process variable "+name, err))
			} else {
				slog.Info("proxy_env_cleared", "var", name)
			}
		}
		after, err := readDarwinEnvironmentRoutingState()
		if err != nil {
			cleanupErrs = append(cleanupErrs,
				routingOperationError("verifying macOS launchd routing cleanup", err))
		} else if remains := darwinOwnedRoutingRemains(after, inputs, ownershipPtr); len(remains) > 0 {
			cleanupErrs = append(cleanupErrs, &systemProxySetupError{
				State: routingStatePartial, Code: "routing_cleanup_required",
				Message: "WCF-owned macOS routing environment remains after cleanup: " +
					fmt.Sprint(remains),
			})
		}
	}
	environmentClean := len(cleanupErrs) == 0
	if environmentClean && ownershipExists {
		if err := removeDarwinRoutingOwnership(); err != nil {
			cleanupErrs = append(cleanupErrs,
				routingOperationError("removing macOS routing ownership", err))
			environmentClean = false
		}
	}

	lease := darwinActiveRoutingLease
	watchdog := darwinActiveRoutingWatchdog
	darwinActiveRoutingLease = nil
	darwinActiveRoutingPACURL = ""
	darwinActiveRoutingWatchdog = nil
	darwinActiveRoutingGeneration++
	if lease != nil {
		releaseContext, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
		if err := lease.Release(releaseContext); err != nil {
			cleanupErrs = append(cleanupErrs,
				routingOperationError("releasing the privileged macOS routing lease", err))
		}
		cancel()
	}
	// A fresh --clear-proxy/--uninstall-cleanup process has no process-local
	// lease. The authenticated recover operation is therefore mandatory even
	// after a local release: it proves the root journal/PAC transaction is clean.
	recoveryContext, cancelRecovery := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
	if err := darwinRoutingRecover(recoveryContext); err != nil {
		cleanupErrs = append(cleanupErrs,
			routingOperationError("recovering privileged macOS routing state", err))
	}
	cancelRecovery()
	if watchdog != nil {
		watchdogContext, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
		var err error
		if environmentClean {
			err = watchdog.Disarm(watchdogContext)
		} else {
			err = watchdog.TriggerCleanup(watchdogContext)
		}
		cancel()
		if err != nil {
			err = errors.Join(err, watchdog.Terminate())
			if !environmentClean {
				err = errors.Join(err, cleanupDarwinRoutingEnvironmentAfterLeaseLoss())
			}
			cleanupErrs = append(cleanupErrs,
				routingOperationError("stopping the macOS routing environment watchdog", err))
		}
	}
	return errors.Join(cleanupErrs...)
}

func inspectSystemProxyForPolicyViaBroker(proxyAddr, dashboardAddr string,
	policy systemProxyPolicy,
) systemProxyHealth {
	// Dashboard status is polled independently by every open tab. Never queue a
	// read-only inspection behind a native routing mutation or another status
	// request: macOS commands and broker verification are bounded, but a polling
	// interval shorter than their combined latency otherwise creates an
	// unbounded mutex convoy and makes the dashboard appear dead.
	if !darwinRoutingMu.TryLock() {
		return systemProxyHealth{
			State:  routingStateError,
			Code:   "routing_inspection_busy",
			Detail: "WCF is already reconciling or inspecting macOS routing.",
		}
	}
	defer darwinRoutingMu.Unlock()
	return inspectSystemProxyForPolicyViaBrokerLocked(proxyAddr, dashboardAddr, policy)
}

// Callers must hold darwinRoutingMu. Status reads acquire it nonblockingly,
// while serialized policy transactions wait for any existing inspection.
func inspectSystemProxyForPolicyViaBrokerLocked(proxyAddr, dashboardAddr string,
	policy systemProxyPolicy,
) systemProxyHealth {
	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, localCACertPath())
	if err != nil {
		return systemProxyHealth{State: routingStateError, Code: "routing_inspection_failed",
			Detail: "WCF could not validate its macOS routing addresses."}
	}
	if policy.PACRevision != "" {
		if _, valid := pacRevisionQuery("v=" + policy.PACRevision); !valid {
			return systemProxyHealth{State: routingStateError, Code: "routing_inspection_failed",
				Detail: "WCF could not validate its macOS PAC revision."}
		}
		inputs.pacURL += "?v=" + policy.PACRevision
	}
	inputs.processProxy = true
	inputs.noProxy, err = darwinNoProxyForPolicy(policy)
	if err != nil {
		return systemProxyHealth{State: routingStateError, Code: "routing_inspection_failed",
			Detail: "WCF could not derive signed macOS host bypasses."}
	}
	state, err := readDarwinEnvironmentRoutingState()
	if err != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: err})
	}
	ownership, exists, err := loadDarwinRoutingOwnership()
	if err != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: err})
	}
	var ownershipPtr *darwinRoutingEnvironmentOwnership
	if exists {
		ownershipPtr = &ownership
	}
	leaseReady := darwinActiveRoutingPACURL == inputs.pacURL &&
		liveDarwinRoutingLeaseError(darwinActiveRoutingLease) == nil &&
		liveDarwinRoutingWatchdogError(darwinActiveRoutingWatchdog) == nil
	// The lease owns a five-second authenticated heartbeat and the generation
	// monitor fails closed when that heartbeat ends. A second synchronous ping
	// from every dashboard poll duplicates the same native PAC verification and
	// can take longer than the UI polling interval, so inspection consumes the
	// monitored lease state instead of adding another broker round trip.
	state.services = []darwinNetworkServiceState{{
		name: "package-owned privileged routing broker",
		pac:  darwinPACState{url: inputs.pacURL, enabled: leaseReady},
	}}
	return darwinSystemProxyHealth(state, inputs, ownershipPtr)
}

func readDarwinEnvironmentRoutingState() (darwinRoutingState, error) {
	state := darwinRoutingState{environment: make(map[string]string, len(darwinEnvironmentNames))}
	for _, name := range darwinEnvironmentNames {
		value, err := getDarwinEnvironment(name)
		if err != nil {
			return darwinRoutingState{}, fmt.Errorf("read launchd variable %s: %w", name, err)
		}
		state.environment[name] = value
	}
	return state, nil
}

func verifyDarwinEnvironmentConfigured(state darwinRoutingState, desired map[string]string) error {
	for _, name := range darwinEnvironmentNames {
		if !darwinEnvironmentEqual(name, state.environment[name], desired[name]) {
			return fmt.Errorf("launchd variable %s did not satisfy the exact WCF postcondition", name)
		}
	}
	return nil
}

func liveDarwinRoutingLeaseError(lease darwinRoutingLeaseHandle) error {
	if lease == nil {
		return errors.New("the privileged routing lease is unavailable")
	}
	select {
	case <-lease.Done():
		if err := lease.Err(); err != nil {
			return err
		}
		return errors.New("the privileged routing lease ended")
	default:
	}
	return lease.Err()
}

func liveDarwinRoutingWatchdogError(watchdog darwinRoutingEnvironmentWatchdogHandle) error {
	if watchdog == nil {
		return errors.New("the routing environment watchdog is unavailable")
	}
	select {
	case <-watchdog.Done():
		if err := watchdog.Err(); err != nil {
			return err
		}
		return errors.New("the routing environment watchdog ended")
	default:
	}
	return watchdog.Err()
}

func monitorDarwinRoutingGeneration(lease darwinRoutingLeaseHandle,
	watchdog darwinRoutingEnvironmentWatchdogHandle, generation uint64,
) {
	if lease == nil || watchdog == nil {
		if runningAsBackgroundService() {
			reportRoutingLifecycleFailure(
				errors.New("the active macOS routing generation has an unavailable lease or watchdog; restart is required"))
		}
		return
	}
	watchdogEnded := false
	select {
	case <-lease.Done():
	case <-watchdog.Done():
		watchdogEnded = true
	}
	// Resolve the both-ready case deterministically as watchdog death; calling
	// TriggerCleanup on an exited child cannot provide cleanup assurance.
	select {
	case <-watchdog.Done():
		watchdogEnded = true
	default:
	}
	generationErr := liveDarwinRoutingLeaseError(lease)
	if watchdogEnded {
		generationErr = liveDarwinRoutingWatchdogError(watchdog)
	}
	darwinRoutingMu.Lock()
	owned := darwinActiveRoutingGeneration == generation && darwinActiveRoutingLease == lease
	if !owned || watchdog == nil {
		darwinRoutingMu.Unlock()
		return
	}
	// Keep routing serialization held until the old-generation watchdog has
	// finished. Otherwise a reconcile can publish a new identical ownership
	// record and the old child can erase the new lease's environment afterward.
	cleanupContext, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
	var err error
	if watchdogEnded {
		err = errors.Join(lease.Release(cleanupContext), darwinRoutingCleanupAfterLeaseLoss())
	} else {
		err = watchdog.TriggerCleanup(cleanupContext)
		if err != nil {
			err = errors.Join(err, watchdog.Terminate(), darwinRoutingCleanupAfterLeaseLoss())
		}
	}
	cancel()
	darwinActiveRoutingLease = nil
	darwinActiveRoutingPACURL = ""
	darwinActiveRoutingWatchdog = nil
	darwinActiveRoutingGeneration++
	backgroundRestart := runningAsBackgroundService()
	if backgroundRestart {
		// Commit to shutdown while holding the same lock used by every Darwin
		// routing mutation. No policy refresh or dashboard Enable can publish a
		// healthy generation in the gap before main consumes the failure event.
		darwinRoutingRestartCommitted = true
	}
	darwinRoutingMu.Unlock()
	if err != nil {
		slog.Error("routing_generation_fail_closed_cleanup_failed", "watchdog_ended", watchdogEnded,
			"generation_err", generationErr, "cleanup_err", err)
	} else {
		slog.Warn("routing_generation_fail_closed", "watchdog_ended", watchdogEnded, "err", generationErr)
	}
	// A package-installed LaunchAgent has KeepAlive and can safely reacquire a
	// fresh authenticated lease only by replaying the complete startup contract
	// (current identity, cached policy, CA trust, and PAC postconditions). Ask the
	// main lifecycle to shut down after exact-generation cleanup; launchd then
	// performs the bounded restart. A foreground process stays alive, visibly
	// degraded and direct, because silently terminating an interactive session
	// would be surprising and an in-process retry needs explicit desired-state
	// tracking to avoid racing a user's Disable action.
	if backgroundRestart {
		reportRoutingLifecycleFailure(errors.Join(
			errors.New("the active macOS routing lease or environment watchdog ended; restart is required"),
			generationErr,
			err,
		))
	}
}
