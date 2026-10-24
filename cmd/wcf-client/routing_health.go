package main

import (
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
)

type routingCoverageState string

const (
	routingStateInactive          routingCoverageState = "inactive"
	routingStateReady             routingCoverageState = "ready"
	routingStatePartial           routingCoverageState = "partial"
	routingStateDeploymentBlocked routingCoverageState = "deployment_blocked"
	routingStateUnsupported       routingCoverageState = "unsupported"
	routingStateError             routingCoverageState = "error"
)

type systemProxyHealth struct {
	State   routingCoverageState
	Ready   bool
	Partial bool
	Code    string
	Detail  string
}

type routingObservation struct {
	Targets                  int
	OwnedEnabled             int
	ForeignPACs              int
	ForeignManualProxies     int
	ForeignEnvironmentValues int
	// RetainedWCFEnvironmentValues counts exact, self-identifying WCF proxy or
	// CA values that remain in environment.d or the user manager without the
	// complete owned environment postcondition. They are not enough to report
	// routing ready, but they are active/durable WCF coverage that must block CA
	// trust removal and a successful cleanup claim.
	RetainedWCFEnvironmentValues int
	EnvironmentHTTP              bool
	EnvironmentHTTPS             bool
	InspectionError              error
}

type systemProxySetupError struct {
	State   routingCoverageState
	Code    string
	Message string
	Cause   error
}

func (e *systemProxySetupError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func (e *systemProxySetupError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

func classifyRoutingCoverage(observation routingObservation) systemProxyHealth {
	if observation.InspectionError != nil {
		return systemProxyHealth{
			State: routingStateError, Code: "routing_inspection_failed",
			Detail: "WCF could not verify the operating system proxy configuration.",
		}
	}
	covered := observation.OwnedEnabled > 0 || observation.EnvironmentHTTP || observation.EnvironmentHTTPS ||
		observation.RetainedWCFEnvironmentValues > 0
	if observation.ForeignManualProxies > 0 || observation.ForeignEnvironmentValues > 0 {
		if covered {
			return systemProxyHealth{
				State: routingStatePartial, Partial: true, Code: "foreign_routing_configuration_partial_coverage",
				Detail: "Existing proxy or process environment settings prevent complete WCF routing coverage.",
			}
		}
		return systemProxyHealth{
			State: routingStateDeploymentBlocked, Code: "foreign_routing_configuration_deployment_blocked",
			Detail: "Existing proxy or process environment settings must be removed by their owner before WCF routing can be enabled.",
		}
	}
	if observation.ForeignPACs > 0 {
		if covered {
			return systemProxyHealth{
				State: routingStatePartial, Partial: true, Code: "foreign_pac_partial_coverage",
				Detail: "A managed PAC prevents complete WCF browser coverage; some process-level routing may still be active.",
			}
		}
		return systemProxyHealth{
			State: routingStateDeploymentBlocked, Code: "foreign_pac_deployment_blocked",
			Detail: "A managed PAC is already configured. WCF will not overwrite or chain it automatically.",
		}
	}
	if observation.Targets > 0 && observation.OwnedEnabled == observation.Targets &&
		observation.EnvironmentHTTP && observation.EnvironmentHTTPS {
		return systemProxyHealth{
			State: routingStateReady, Ready: true, Code: "routing_ready",
			Detail: "WCF browser and process routing are active.",
		}
	}
	if covered {
		return systemProxyHealth{
			State: routingStatePartial, Partial: true, Code: "routing_partial_coverage",
			Detail: "Only part of the required browser and process routing is active.",
		}
	}
	return systemProxyHealth{
		State: routingStateInactive, Code: "routing_inactive",
		Detail: "WCF system routing is not active.",
	}
}

func foreignManualProxySetupError() error {
	return &systemProxySetupError{
		State: routingStateDeploymentBlocked,
		Code:  "foreign_manual_proxy_deployment_blocked",
		Message: "automatic routing is blocked because an enabled manual browser proxy is already configured; " +
			"remove it through the application or management system that owns it, then retry",
	}
}

func foreignEnvironmentSetupError(name string) error {
	return &systemProxySetupError{
		State: routingStateDeploymentBlocked,
		Code:  "foreign_environment_deployment_blocked",
		Message: "automatic routing is blocked because " + name + " already has a non-WCF value; " +
			"remove it through the application or management system that owns it, then retry",
	}
}

func isOwnedManualProxy(server, proxyAddr string) bool {
	return strings.EqualFold(server, proxyAddr) || strings.EqualFold(server, "http://"+proxyAddr)
}

func manualProxyOwnership(enabled bool, server, proxyAddr string) (owned, foreign bool) {
	if !enabled || server == "" {
		return false, false
	}
	if isOwnedManualProxy(server, proxyAddr) {
		return true, false
	}
	return false, true
}

func registryEnvironmentValueConflicts(current, desired string) bool {
	return current != "" && !strings.EqualFold(current, desired)
}

func foreignPACSetupError() error {
	return &systemProxySetupError{
		State: routingStateDeploymentBlocked,
		Code:  "foreign_pac_deployment_blocked",
		Message: "automatic routing is blocked because a managed PAC is already configured; " +
			"deploy WCF through the enterprise PAC or remove that PAC through the owning management system",
	}
}

func expectedPACURL(dashboardAddr string) string {
	return "http://" + dashboardAddr + "/proxy.pac"
}

func isOwnedPACURL(raw, dashboardAddr string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(parsed.Scheme, "http") || parsed.User != nil ||
		parsed.ForceQuery || parsed.Fragment != "" || parsed.Path != "/proxy.pac" ||
		!isLoopbackHostname(parsed.Hostname()) {
		return false
	}
	if _, valid := pacRevisionQuery(parsed.RawQuery); !valid {
		return false
	}
	if parsed.RawQuery != "" {
		// Versioned PAC ownership is implemented only by the macOS broker.
		// Other platform cleanup paths must retain their strict no-query rule.
		if runtime.GOOS != "darwin" {
			return false
		}
		host := parsed.Hostname()
		port, portErr := strconv.Atoi(parsed.Port())
		if portErr != nil || port < 1 || port > 65535 ||
			(host != "127.0.0.1" && host != "localhost" && host != "::1") ||
			raw != "http://"+net.JoinHostPort(host, strconv.Itoa(port))+"/proxy.pac?"+parsed.RawQuery {
			return false
		}
	}
	if dashboardAddr == "" {
		return true
	}
	expected, err := url.Parse(expectedPACURL(dashboardAddr))
	return err == nil && strings.EqualFold(parsed.Host, expected.Host)
}
