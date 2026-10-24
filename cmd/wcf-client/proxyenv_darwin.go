//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	darwinNetworkSetupCommand    = "/usr/sbin/networksetup"
	darwinLaunchctlCommand       = "/bin/launchctl"
	darwinRoutingCommandMaxBytes = 128 * 1024
)

var (
	darwinRoutingMu             sync.Mutex
	darwinRoutingRunCommand     = runDarwinRoutingCommand
	darwinRoutingCommandTimeout = 10 * time.Second
)

// Keep this list closed. Values outside the four assignments WCF publishes
// can change proxy selection or replace native trust roots, so setup treats
// every non-empty value as foreign instead of silently layering over it.
var darwinEnvironmentNames = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"http_proxy",
	"https_proxy",
	"ALL_PROXY",
	"all_proxy",
	"NO_PROXY",
	"no_proxy",
	"NODE_EXTRA_CA_CERTS",
	"REQUESTS_CA_BUNDLE",
	"SSL_CERT_FILE",
	"CURL_CA_BUNDLE",
	"GIT_SSL_CAINFO",
	"AWS_CA_BUNDLE",
}

var darwinManualProxyKinds = []darwinManualProxyKind{
	{name: "http", getCommand: "-getwebproxy", setStateCommand: "-setwebproxystate"},
	{name: "https", getCommand: "-getsecurewebproxy", setStateCommand: "-setsecurewebproxystate"},
	{name: "socks", getCommand: "-getsocksfirewallproxy", setStateCommand: "-setsocksfirewallproxystate"},
}

type darwinRoutingInputs struct {
	proxyURL     string
	pacURL       string
	caPath       string
	processProxy bool
	noProxy      string
}

type darwinPACState struct {
	url     string
	enabled bool
}

type darwinManualProxyKind struct {
	name            string
	getCommand      string
	setStateCommand string
}

type darwinManualProxyState struct {
	kind    darwinManualProxyKind
	host    string
	port    string
	enabled bool
}

type darwinNetworkServiceState struct {
	name    string
	pac     darwinPACState
	manuals []darwinManualProxyState
}

type darwinRoutingState struct {
	services    []darwinNetworkServiceState
	environment map[string]string
}

type darwinRollback struct {
	description string
	run         func() error
}

func systemProxySupported() bool { return true }

// setSystemProxy installs an exact WCF PAC and a minimal launchd environment.
// It serializes native mutations, refuses foreign proxy layers before mutation,
// and records an inverse before each command so even a command that mutates and
// then reports failure is covered by rollback.
func setSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	return setSystemProxyForPolicy(proxyAddr, dashboardAddr, caCertPath,
		systemProxyPolicy{TrafficMode: "ai_only"})
}

func systemProxyPolicyReconciliationRequired() bool {
	return true
}

func setSystemProxyForPolicy(proxyAddr, dashboardAddr, caCertPath string, policy systemProxyPolicy) error {
	if darwinRoutingDirectPACForTests {
		return setSystemProxyForPolicyLegacyDarwin(proxyAddr, dashboardAddr, caCertPath, policy)
	}
	return setSystemProxyForPolicyViaBroker(proxyAddr, dashboardAddr, caCertPath, policy)
}

func setSystemProxyForPolicyLegacyDarwin(proxyAddr, dashboardAddr, caCertPath string, policy systemProxyPolicy) error {
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()

	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if err != nil {
		return err
	}
	// launchd variables route process traffic to the local selector in every
	// mode, matching Windows. ai_only still tunnels unrelated destinations
	// without inspection or Activity; the local proxy, not NO_PROXY, selects AI.
	inputs.processProxy = true
	inputs.noProxy, err = darwinNoProxyForPolicy(policy)
	if err != nil {
		return routingOperationError("deriving signed macOS host bypasses", err)
	}
	before, err := readDarwinRoutingState()
	if err != nil {
		return routingOperationError("reading macOS routing settings", err)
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

	var rollbacks []darwinRollback
	fail := func(operation string, commandErr error) error {
		return errors.Join(
			routingOperationError(operation, commandErr),
			rollbackDarwinMutations(rollbacks),
		)
	}

	desiredEnvironment := darwinDesiredEnvironment(inputs)
	desiredIdentity := darwinEnvironmentIdentity(inputs)
	pendingOwnership := newDarwinRoutingOwnership(desiredIdentity, ownershipPtr)
	if err := persistDarwinRoutingOwnership(pendingOwnership); err != nil {
		return routingOperationError("recording macOS routing ownership", err)
	}
	rollbacks = append(rollbacks, darwinRollback{
		description: "restore macOS routing ownership",
		run:         func() error { return restoreDarwinRoutingOwnership(ownership, ownershipExists) },
	})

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
		current, err := getDarwinEnvironment(name)
		if err != nil {
			return fail("verifying process proxy variables", err)
		}
		if !darwinEnvironmentEqual(name, current, want) {
			return fail("verifying process proxy variables",
				fmt.Errorf("launchd did not retain %s", name))
		}
		slog.Info("proxy_env_set", "var", name)
	}
	// Older macOS clients set these to the generated root alone. That replaces,
	// rather than augments, public roots for Python/curl. Remove only an exact
	// WCF-owned legacy value; native Keychain trust covers those runtimes.
	for _, name := range []string{"REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
		previous := before.environment[name]
		if inputs.caPath == "" || previous != inputs.caPath {
			continue
		}
		rollbacks = append(rollbacks, darwinEnvironmentRollback(name, previous))
		if err := unsetDarwinEnvironment(name); err != nil {
			return fail("removing legacy CA process variables", err)
		}
		current, err := getDarwinEnvironment(name)
		if err != nil {
			return fail("verifying removal of legacy CA process variables", err)
		}
		if current != "" {
			return fail("verifying removal of legacy CA process variables",
				fmt.Errorf("launchd retained %s", name))
		}
		slog.Info("legacy_ca_env_cleared", "var", name)
	}

	for serviceIndex := range before.services {
		service := before.services[serviceIndex]
		if service.pac.url != inputs.pacURL {
			oldPAC := service.pac
			serviceName := service.name
			rollbacks = append(rollbacks, darwinRollback{
				description: "restore PAC configuration for " + serviceName,
				run: func() error {
					return restoreDarwinPAC(serviceName, oldPAC)
				},
			})
			// networksetup documents that publishing the URL also enables PAC.
			if err := setDarwinPACURL(service.name, inputs.pacURL); err != nil {
				return fail("publishing the browser PAC", err)
			}
			current, err := getDarwinAutoProxyURL(service.name)
			if err != nil {
				return fail("verifying the published browser PAC", err)
			}
			if current.url != inputs.pacURL || !current.enabled {
				return fail("verifying the published browser PAC",
					fmt.Errorf("network service %q did not retain the enabled WCF PAC", service.name))
			}
		} else if !service.pac.enabled {
			serviceName := service.name
			rollbacks = append(rollbacks, darwinRollback{
				description: "restore PAC state for " + serviceName,
				run: func() error {
					return setDarwinPACState(serviceName, false)
				},
			})
			if err := setDarwinPACState(service.name, true); err != nil {
				return fail("enabling the browser PAC", err)
			}
			current, err := getDarwinAutoProxyURL(service.name)
			if err != nil {
				return fail("verifying the enabled browser PAC", err)
			}
			if current.url != inputs.pacURL || !current.enabled {
				return fail("verifying the enabled browser PAC",
					fmt.Errorf("network service %q did not enable the WCF PAC", service.name))
			}
		}
		slog.Info("system_pac_set", "service", service.name)
	}

	after, err := readDarwinRoutingState()
	if err != nil {
		return fail("verifying macOS routing configuration", err)
	}
	if err := verifyDarwinConfiguredState(before, after, inputs); err != nil {
		return fail("verifying macOS routing configuration", err)
	}
	activeOwnership := darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema, OwnerUID: pendingOwnership.OwnerUID,
		Phase: darwinRoutingOwnershipActive,
		Owned: []darwinRoutingEnvironmentIdentity{desiredIdentity}, Desired: desiredIdentity,
	}
	if err := persistDarwinRoutingOwnership(activeOwnership); err != nil {
		return fail("committing macOS routing ownership", err)
	}
	return nil
}

// clearSystemProxy removes only state that identifies this exact dashboard and
// proxy. Foreign state is never rewritten. Cleanup reports every command error
// and then independently verifies that no owned routing remains active.
func clearSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	if darwinRoutingDirectPACForTests {
		return clearSystemProxyLegacyDarwin(proxyAddr, dashboardAddr, caCertPath)
	}
	return clearSystemProxyViaBroker(proxyAddr, dashboardAddr, caCertPath)
}

func clearSystemProxyLegacyDarwin(proxyAddr, dashboardAddr, caCertPath string) error {
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()

	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if err != nil {
		return err
	}
	state, err := readDarwinRoutingState()
	if err != nil {
		return routingOperationError("reading macOS routing settings for cleanup", err)
	}
	ownership, ownershipExists, err := loadDarwinRoutingOwnership()
	if err != nil {
		return routingOperationError("reading macOS routing ownership for cleanup", err)
	}
	var ownershipPtr *darwinRoutingEnvironmentOwnership
	if ownershipExists {
		ownershipPtr = &ownership
	}

	var cleanupErrs []error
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

	for serviceIndex := range state.services {
		service := state.services[serviceIndex]
		if service.pac.enabled && isOwnedPACURL(service.pac.url, darwinDashboardAddress(inputs)) {
			if err := setDarwinPACState(service.name, false); err != nil {
				cleanupErrs = append(cleanupErrs,
					routingOperationError("disabling the browser PAC", err))
			} else {
				// networksetup has no URL-deletion operation; the disabled exact
				// URL is inert and intentionally retained for a reversible toggle.
				slog.Info("system_pac_disabled", "service", service.name)
			}
		}
	}

	after, inspectErr := readDarwinRoutingState()
	if inspectErr != nil {
		cleanupErrs = append(cleanupErrs,
			routingOperationError("verifying macOS routing cleanup", inspectErr))
	} else if remains := darwinOwnedRoutingRemains(after, inputs, ownershipPtr); len(remains) > 0 {
		cleanupErrs = append(cleanupErrs, &systemProxySetupError{
			State:   routingStatePartial,
			Code:    "routing_cleanup_required",
			Message: "WCF-owned macOS routing remains after cleanup: " + strings.Join(remains, ", "),
		})
	}
	if len(cleanupErrs) == 0 && ownershipExists {
		if err := removeDarwinRoutingOwnership(); err != nil {
			cleanupErrs = append(cleanupErrs,
				routingOperationError("removing macOS routing ownership", err))
		}
	}
	return errors.Join(cleanupErrs...)
}

func inspectSystemProxy(proxyAddr, dashboardAddr string) systemProxyHealth {
	return inspectSystemProxyForPolicy(proxyAddr, dashboardAddr,
		systemProxyPolicy{TrafficMode: "ai_only"})
}

func inspectSystemProxyForPolicy(proxyAddr, dashboardAddr string, policy systemProxyPolicy) systemProxyHealth {
	if darwinRoutingDirectPACForTests {
		return inspectSystemProxyForPolicyLegacyDarwin(proxyAddr, dashboardAddr, policy)
	}
	return inspectSystemProxyForPolicyViaBroker(proxyAddr, dashboardAddr, policy)
}

func inspectSystemProxyForPolicyMutation(proxyAddr, dashboardAddr string, policy systemProxyPolicy) systemProxyHealth {
	if darwinRoutingDirectPACForTests {
		return inspectSystemProxyForPolicyLegacyDarwin(proxyAddr, dashboardAddr, policy)
	}
	// Policy reconciliation already holds the dashboard mutation lock, so only
	// one transaction can wait here. A transient status read must not reject a
	// new bundle or turn a successful native rotation into cleanup.
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()
	return inspectSystemProxyForPolicyViaBrokerLocked(proxyAddr, dashboardAddr, policy)
}

func inspectSystemProxyForPolicyLegacyDarwin(proxyAddr, dashboardAddr string, policy systemProxyPolicy) systemProxyHealth {
	darwinRoutingMu.Lock()
	defer darwinRoutingMu.Unlock()
	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, localCACertPath())
	if err != nil {
		return systemProxyHealth{State: routingStateError, Code: "routing_inspection_failed", Detail: "WCF could not validate its macOS routing addresses."}
	}
	inputs.processProxy = true
	inputs.noProxy, err = darwinNoProxyForPolicy(policy)
	if err != nil {
		return systemProxyHealth{State: routingStateError, Code: "routing_inspection_failed", Detail: "WCF could not derive signed macOS host bypasses."}
	}
	return inspectDarwinSystemProxyInputs(inputs)
}

func inspectDarwinSystemProxy(proxyAddr, dashboardAddr, caCertPath string) systemProxyHealth {
	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if err != nil {
		return systemProxyHealth{
			State: routingStateError, Code: "routing_inspection_failed",
			Detail: "WCF could not validate its macOS routing addresses.",
		}
	}
	return inspectDarwinSystemProxyInputs(inputs)
}

func inspectDarwinSystemProxyInputs(inputs darwinRoutingInputs) systemProxyHealth {
	state, err := readDarwinRoutingState()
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
	return darwinSystemProxyHealth(state, inputs, ownershipPtr)
}

func darwinSystemProxyHealth(state darwinRoutingState, inputs darwinRoutingInputs,
	ownership *darwinRoutingEnvironmentOwnership,
) systemProxyHealth {
	observation := routingObservation{Targets: len(state.services)}
	for serviceIndex := range state.services {
		service := state.services[serviceIndex]
		serviceReady := service.pac.enabled && isOwnedPACURL(service.pac.url, darwinDashboardAddress(inputs))
		for manualIndex := range service.manuals {
			manual := service.manuals[manualIndex]
			if !manual.enabled {
				continue
			}
			// Host and port alone cannot prove which local product owns a manual
			// proxy. Without a durable WCF ownership record every enabled manual
			// proxy remains foreign, including legacy-looking loopback values.
			observation.ForeignManualProxies++
		}
		if serviceReady {
			observation.OwnedEnabled++
		} else if service.pac.url != "" {
			if isOwnedPACURL(service.pac.url, darwinDashboardAddress(inputs)) {
				if service.pac.enabled {
					observation.RetainedWCFEnvironmentValues++
				}
			} else {
				// A disabled foreign URL is inert today but still occupies the
				// single PAC slot, so setup cannot proceed without overwriting it.
				observation.ForeignPACs++
			}
		}
	}

	desired := darwinDesiredEnvironment(inputs)
	httpExact := !inputs.processProxy
	httpsExact := !inputs.processProxy
	if inputs.processProxy {
		httpExact = darwinEnvironmentEqual("HTTP_PROXY", state.environment["HTTP_PROXY"], desired["HTTP_PROXY"]) &&
			darwinOwnershipMatches(ownership, "HTTP_PROXY", state.environment["HTTP_PROXY"])
		httpsExact = darwinEnvironmentEqual("HTTPS_PROXY", state.environment["HTTPS_PROXY"], desired["HTTPS_PROXY"]) &&
			darwinOwnershipMatches(ownership, "HTTPS_PROXY", state.environment["HTTPS_PROXY"])
	}
	environmentSupportExact := true
	for _, name := range []string{"NO_PROXY", "NODE_EXTRA_CA_CERTS"} {
		want := desired[name]
		current := state.environment[name]
		if want == "" {
			environmentSupportExact = environmentSupportExact && current == ""
		} else {
			environmentSupportExact = environmentSupportExact && current == want &&
				darwinOwnershipMatches(ownership, name, current)
		}
	}
	for _, name := range darwinEnvironmentNames {
		current := state.environment[name]
		if current == "" {
			continue
		}
		if want, wanted := desired[name]; wanted && darwinEnvironmentEqual(name, current, want) &&
			darwinOwnershipMatches(ownership, name, current) {
			continue
		}
		if (name == "REQUESTS_CA_BUNDLE" || name == "SSL_CERT_FILE") &&
			inputs.caPath != "" && current == inputs.caPath {
			observation.RetainedWCFEnvironmentValues++
			environmentSupportExact = false
			continue
		}
		observation.ForeignEnvironmentValues++
		environmentSupportExact = false
	}
	observation.EnvironmentHTTP = httpExact && environmentSupportExact
	observation.EnvironmentHTTPS = httpsExact && environmentSupportExact
	if !observation.EnvironmentHTTP || !observation.EnvironmentHTTPS {
		if httpExact {
			observation.RetainedWCFEnvironmentValues++
		}
		if httpsExact {
			observation.RetainedWCFEnvironmentValues++
		}
		if desired["NODE_EXTRA_CA_CERTS"] != "" && state.environment["NODE_EXTRA_CA_CERTS"] == desired["NODE_EXTRA_CA_CERTS"] &&
			darwinOwnershipMatches(ownership, "NODE_EXTRA_CA_CERTS", state.environment["NODE_EXTRA_CA_CERTS"]) {
			observation.RetainedWCFEnvironmentValues++
		}
	}

	health := classifyRoutingCoverage(observation)
	if health.State == routingStatePartial {
		health.Detail = fmt.Sprintf(
			"%s macOS PAC coverage: %d/%d; launchd HTTP: %t; HTTPS: %t.",
			health.Detail, observation.OwnedEnabled, observation.Targets,
			observation.EnvironmentHTTP, observation.EnvironmentHTTPS,
		)
	}
	return health
}

func validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caCertPath string) (darwinRoutingInputs, error) {
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:8400"
	}
	if dashboardAddr == "" {
		dashboardAddr = "127.0.0.1:8401"
	}
	for name, value := range map[string]string{
		"proxy address": proxyAddr, "dashboard address": dashboardAddr, "CA certificate path": caCertPath,
	} {
		if value != strings.TrimSpace(value) || containsDarwinControlCharacter(value) {
			return darwinRoutingInputs{}, fmt.Errorf("%s contains whitespace or control characters", name)
		}
	}
	proxyURL := "http://" + proxyAddr
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil || parsedProxy.Scheme != "http" || parsedProxy.User != nil ||
		parsedProxy.Path != "" || parsedProxy.RawQuery != "" || parsedProxy.Fragment != "" ||
		!isLoopbackHostname(parsedProxy.Hostname()) || parsedProxy.Port() == "" {
		return darwinRoutingInputs{}, fmt.Errorf("proxy address must be an explicit loopback host and port")
	}
	if !validDarwinPort(parsedProxy.Port()) {
		return darwinRoutingInputs{}, fmt.Errorf("proxy address must use a valid port")
	}
	pacURL := expectedPACURL(dashboardAddr)
	if !isOwnedPACURL(pacURL, dashboardAddr) {
		return darwinRoutingInputs{}, fmt.Errorf("dashboard address must be an explicit loopback host and port")
	}
	parsedDashboard, err := url.Parse(pacURL)
	if err != nil {
		return darwinRoutingInputs{}, fmt.Errorf("dashboard address is invalid")
	}
	if !validDarwinPort(parsedDashboard.Port()) {
		return darwinRoutingInputs{}, fmt.Errorf("dashboard address must use a valid port")
	}
	if caCertPath != "" && !filepath.IsAbs(caCertPath) {
		return darwinRoutingInputs{}, fmt.Errorf("CA certificate path must be absolute")
	}
	return darwinRoutingInputs{proxyURL: proxyURL, pacURL: pacURL, caPath: caCertPath}, nil
}

func validDarwinPort(raw string) bool {
	if raw == "" {
		return false
	}
	for _, character := range raw {
		if character < '0' || character > '9' {
			return false
		}
	}
	port, err := strconv.Atoi(raw)
	return err == nil && port >= 1 && port <= 65535
}

func containsDarwinControlCharacter(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

func preflightDarwinRoutingState(state darwinRoutingState, inputs darwinRoutingInputs,
	ownership *darwinRoutingEnvironmentOwnership,
) error {
	for serviceIndex := range state.services {
		service := state.services[serviceIndex]
		// A loopback /proxy.pac URL is not ownership evidence by itself: local
		// VPNs and security products commonly publish PACs on loopback too. The
		// persisted dashboard address supplied in inputs is the only PAC identity
		// this client may reuse or replace.
		if service.pac.url != "" &&
			!isOwnedPACURL(service.pac.url, darwinDashboardAddress(inputs)) {
			slog.Warn("auto_proxy_foreign", "service", service.name,
				"code", "foreign_pac_deployment_blocked",
				"detail", "managed PAC left unchanged; automatic WCF routing was not enabled")
			return foreignPACSetupError()
		}
		for manualIndex := range service.manuals {
			manual := service.manuals[manualIndex]
			if !manual.enabled {
				continue
			}
			slog.Warn("manual_proxy_foreign", "service", service.name, "kind", manual.kind.name,
				"code", "foreign_manual_proxy_deployment_blocked",
				"detail", "enabled manual proxy left unchanged; automatic WCF routing was not enabled")
			return foreignManualProxySetupError()
		}
	}

	for _, name := range darwinEnvironmentNames {
		current := state.environment[name]
		if current == "" {
			continue
		}
		if darwinOwnershipMatches(ownership, name, current) {
			continue
		}
		if (name == "REQUESTS_CA_BUNDLE" || name == "SSL_CERT_FILE") &&
			inputs.caPath != "" && current == inputs.caPath {
			continue
		}
		slog.Warn("foreign_proxy_environment", "code", "foreign_environment_deployment_blocked",
			"var", name, "detail", "existing value left unchanged; automatic WCF routing was not enabled")
		return foreignEnvironmentSetupError(name)
	}
	return nil
}

func verifyDarwinConfiguredState(before, after darwinRoutingState, inputs darwinRoutingInputs) error {
	if len(before.services) != len(after.services) {
		return fmt.Errorf("the active network service set changed during routing setup")
	}
	beforeNames := make(map[string]bool, len(before.services))
	for _, service := range before.services {
		beforeNames[service.name] = true
	}
	for serviceIndex := range after.services {
		service := after.services[serviceIndex]
		if !beforeNames[service.name] || !service.pac.enabled || service.pac.url != inputs.pacURL {
			return fmt.Errorf("network service %q did not retain the exact WCF PAC", service.name)
		}
		for manualIndex := range service.manuals {
			if service.manuals[manualIndex].enabled {
				return fmt.Errorf("network service %q retained an enabled manual proxy", service.name)
			}
		}
	}
	desired := darwinDesiredEnvironment(inputs)
	for _, name := range darwinEnvironmentNames {
		want := desired[name]
		if !darwinEnvironmentEqual(name, after.environment[name], want) {
			return fmt.Errorf("launchd variable %s did not satisfy the exact WCF postcondition", name)
		}
	}
	ownership, exists, err := loadDarwinRoutingOwnership()
	if err != nil || !exists {
		return fmt.Errorf("macOS routing ownership is unavailable after setup: %w", err)
	}
	health := darwinSystemProxyHealth(after, inputs, &ownership)
	if !health.Ready || health.State != routingStateReady {
		return fmt.Errorf("macOS routing postcondition is %s: %s", health.State, health.Detail)
	}
	return nil
}

func darwinOwnedRoutingRemains(state darwinRoutingState, inputs darwinRoutingInputs,
	ownership *darwinRoutingEnvironmentOwnership,
) []string {
	var remains []string
	for serviceIndex := range state.services {
		service := state.services[serviceIndex]
		if service.pac.enabled && isOwnedPACURL(service.pac.url, darwinDashboardAddress(inputs)) {
			remains = append(remains, "PAC:"+service.name)
		}
	}
	for _, name := range darwinEnvironmentNames {
		current := state.environment[name]
		if current == "" {
			continue
		}
		if darwinOwnershipMatches(ownership, name, current) {
			remains = append(remains, name)
			continue
		}
		if (name == "REQUESTS_CA_BUNDLE" || name == "SSL_CERT_FILE") &&
			inputs.caPath != "" && current == inputs.caPath {
			remains = append(remains, name)
		}
	}
	return remains
}

func darwinDesiredEnvironment(inputs darwinRoutingInputs) map[string]string {
	desired := make(map[string]string)
	if !inputs.processProxy {
		return desired
	}
	desired["HTTP_PROXY"] = inputs.proxyURL
	desired["HTTPS_PROXY"] = inputs.proxyURL
	if inputs.noProxy != "" {
		desired["NO_PROXY"] = inputs.noProxy
	}
	if inputs.caPath != "" {
		desired["NODE_EXTRA_CA_CERTS"] = inputs.caPath
	}
	return desired
}

func darwinEnvironmentEqual(name, current, desired string) bool {
	if name == "HTTP_PROXY" || name == "HTTPS_PROXY" {
		return strings.EqualFold(current, desired)
	}
	return current == desired
}

func darwinDashboardAddress(inputs darwinRoutingInputs) string {
	parsed, err := url.Parse(inputs.pacURL)
	if err != nil {
		return ""
	}
	return parsed.Host
}

func readDarwinRoutingState() (darwinRoutingState, error) {
	services, err := activeNetworkServices()
	if err != nil {
		return darwinRoutingState{}, err
	}
	state := darwinRoutingState{
		services:    make([]darwinNetworkServiceState, 0, len(services)),
		environment: make(map[string]string, len(darwinEnvironmentNames)),
	}
	for _, service := range services {
		pac, err := getDarwinAutoProxyURL(service)
		if err != nil {
			return darwinRoutingState{}, fmt.Errorf("read PAC for %s: %w", service, err)
		}
		serviceState := darwinNetworkServiceState{
			name: service, pac: pac, manuals: make([]darwinManualProxyState, 0, len(darwinManualProxyKinds)),
		}
		for _, kind := range darwinManualProxyKinds {
			manual, err := getDarwinManualProxy(service, kind)
			if err != nil {
				return darwinRoutingState{}, fmt.Errorf("read %s proxy for %s: %w", kind.name, service, err)
			}
			serviceState.manuals = append(serviceState.manuals, manual)
		}
		state.services = append(state.services, serviceState)
	}
	for _, name := range darwinEnvironmentNames {
		value, err := getDarwinEnvironment(name)
		if err != nil {
			return darwinRoutingState{}, fmt.Errorf("read launchd variable %s: %w", name, err)
		}
		state.environment[name] = value
	}
	return state, nil
}

func activeNetworkServices() ([]string, error) {
	out, err := darwinRoutingRunCommand(darwinNetworkSetupCommand, "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var services []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		if strings.ContainsAny(line, "\x00\r\n") || seen[line] {
			return nil, fmt.Errorf("networksetup returned an invalid network service list")
		}
		seen[line] = true
		services = append(services, line)
	}
	if len(services) == 0 {
		return nil, fmt.Errorf("networksetup returned no enabled network services")
	}
	return services, nil
}

func getDarwinAutoProxyURL(service string) (darwinPACState, error) {
	out, err := darwinRoutingRunCommand(darwinNetworkSetupCommand, "-getautoproxyurl", service)
	if err != nil {
		return darwinPACState{}, err
	}
	var state darwinPACState
	urlSeen, enabledSeen := false, false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "URL:"):
			if urlSeen {
				return darwinPACState{}, fmt.Errorf("duplicate PAC URL field")
			}
			urlSeen = true
			state.url = strings.TrimSpace(strings.TrimPrefix(line, "URL:"))
			if state.url == "(null)" {
				state.url = ""
			}
		case strings.HasPrefix(line, "Enabled:"):
			if enabledSeen {
				return darwinPACState{}, fmt.Errorf("duplicate PAC state field")
			}
			enabledSeen = true
			value := strings.TrimSpace(strings.TrimPrefix(line, "Enabled:"))
			if value != "Yes" && value != "No" {
				return darwinPACState{}, fmt.Errorf("invalid PAC state")
			}
			state.enabled = value == "Yes"
		}
	}
	if !urlSeen || !enabledSeen || strings.ContainsAny(state.url, "\x00\r\n") {
		return darwinPACState{}, fmt.Errorf("networksetup returned incomplete PAC state")
	}
	if state.enabled && state.url == "" {
		return darwinPACState{}, fmt.Errorf("networksetup returned an enabled PAC without a URL")
	}
	return state, nil
}

func getDarwinManualProxy(service string, kind darwinManualProxyKind) (darwinManualProxyState, error) {
	out, err := darwinRoutingRunCommand(darwinNetworkSetupCommand, kind.getCommand, service)
	if err != nil {
		return darwinManualProxyState{}, err
	}
	state := darwinManualProxyState{kind: kind}
	enabledSeen, serverSeen, portSeen := false, false, false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "Enabled:"):
			if enabledSeen {
				return darwinManualProxyState{}, fmt.Errorf("duplicate manual proxy state field")
			}
			enabledSeen = true
			value := strings.TrimSpace(strings.TrimPrefix(line, "Enabled:"))
			if value != "Yes" && value != "No" {
				return darwinManualProxyState{}, fmt.Errorf("invalid manual proxy state")
			}
			state.enabled = value == "Yes"
		case strings.HasPrefix(line, "Server:"):
			if serverSeen {
				return darwinManualProxyState{}, fmt.Errorf("duplicate manual proxy server field")
			}
			serverSeen = true
			state.host = strings.TrimSpace(strings.TrimPrefix(line, "Server:"))
		case strings.HasPrefix(line, "Port:"):
			if portSeen {
				return darwinManualProxyState{}, fmt.Errorf("duplicate manual proxy port field")
			}
			portSeen = true
			state.port = strings.TrimSpace(strings.TrimPrefix(line, "Port:"))
		}
	}
	if !enabledSeen || !serverSeen || !portSeen || strings.ContainsAny(state.host+state.port, "\x00\r\n") {
		return darwinManualProxyState{}, fmt.Errorf("networksetup returned incomplete manual proxy state")
	}
	if state.enabled {
		port, err := strconv.Atoi(state.port)
		if state.host == "" || err != nil || port < 1 || port > 65535 {
			return darwinManualProxyState{}, fmt.Errorf("networksetup returned an invalid enabled manual proxy")
		}
	}
	return state, nil
}

func setDarwinPACURL(service, pacURL string) error {
	_, err := darwinRoutingRunCommand(darwinNetworkSetupCommand, "-setautoproxyurl", service, pacURL)
	return err
}

func setDarwinPACState(service string, enabled bool) error {
	state := "off"
	if enabled {
		state = "on"
	}
	_, err := darwinRoutingRunCommand(darwinNetworkSetupCommand, "-setautoproxystate", service, state)
	return err
}

func restoreDarwinPAC(service string, state darwinPACState) error {
	// networksetup cannot delete a PAC URL: an empty -setautoproxyurl argument is
	// rejected. When the snapshot had no URL, disabling the newly published URL
	// restores the exact active-routing state and leaves only inert WCF metadata.
	// A non-empty prior URL can be restored exactly; setting it enables PAC, so
	// always reassert the snapshotted enablement afterward.
	var restoreErr error
	restoreEnabled := state.enabled
	if state.url != "" {
		restoreErr = setDarwinPACURL(service, state.url)
	} else {
		// "Enabled" with no URL is inert. Once a URL has been published,
		// restoring that flag would activate WCF where the snapshot had no
		// effective PAC, so preserve the effective state by disabling it.
		restoreEnabled = false
	}
	return errors.Join(restoreErr, setDarwinPACState(service, restoreEnabled))
}

func getDarwinEnvironment(name string) (string, error) {
	out, err := darwinRoutingRunCommand(darwinLaunchctlCommand, "getenv", name)
	if err != nil {
		return "", err
	}
	out = strings.TrimSuffix(out, "\n")
	if strings.ContainsAny(out, "\x00\r\n") {
		return "", fmt.Errorf("launchctl returned an invalid environment value")
	}
	return out, nil
}

func setDarwinEnvironment(name, value string) error {
	_, err := darwinRoutingRunCommand(darwinLaunchctlCommand, "setenv", name, value)
	return err
}

func unsetDarwinEnvironment(name string) error {
	_, err := darwinRoutingRunCommand(darwinLaunchctlCommand, "unsetenv", name)
	return err
}

func darwinEnvironmentRollback(name, previous string) darwinRollback {
	return darwinRollback{
		description: "restore launchd variable " + name,
		run: func() error {
			if previous == "" {
				return unsetDarwinEnvironment(name)
			}
			return setDarwinEnvironment(name, previous)
		},
	}
}

func rollbackDarwinMutations(rollbacks []darwinRollback) error {
	var rollbackErrs []error
	for index := len(rollbacks) - 1; index >= 0; index-- {
		if err := rollbacks[index].run(); err != nil {
			rollbackErrs = append(rollbackErrs,
				fmt.Errorf("macOS routing rollback failed while %s: %w", rollbacks[index].description, err))
		}
	}
	return errors.Join(rollbackErrs...)
}

func runDarwinRoutingCommand(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinRoutingCommandTimeout)
	defer cancel()
	output := &darwinBoundedCommandOutput{remaining: darwinRoutingCommandMaxBytes}
	command := exec.CommandContext(ctx, name, args...)
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s timed out after %s: %w", filepath.Base(name), darwinRoutingCommandTimeout, ctx.Err())
	}
	if output.truncated {
		return "", fmt.Errorf("%s exceeded the bounded output limit", filepath.Base(name))
	}
	if err != nil {
		// Command output may contain a foreign proxy URL. Keep it out of logs and
		// evidence while preserving the executable and exit failure for diagnosis.
		return "", fmt.Errorf("%s failed: %w", filepath.Base(name), err)
	}
	return output.buffer.String(), nil
}
