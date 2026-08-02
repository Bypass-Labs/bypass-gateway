package main

import (
	"fmt"
	"net"
	"strings"
)

const invalidWindowsSessionID = ^uint32(0)

type msiUserContextFacts struct {
	serviceAccount   bool
	interactiveGroup bool
	serviceGroup     bool
	sessionID        uint32
}

func validateMSIUserContextFacts(facts msiUserContextFacts) error {
	if facts.serviceAccount || facts.serviceGroup || !facts.interactiveGroup ||
		facts.sessionID == 0 || facts.sessionID == invalidWindowsSessionID {
		return fmt.Errorf("WCF MSI maintenance must run in the signed-in WCF user's interactive Windows session; SYSTEM and service deployment contexts cannot safely access that user's proxy, certificate store, or WCF profile")
	}
	return nil
}

func validateExpectedMSIUserSID(actual, expected string) error {
	actual = strings.TrimSpace(actual)
	expected = strings.TrimSpace(expected)
	if actual == "" || expected == "" || !strings.EqualFold(actual, expected) {
		return fmt.Errorf("installer user identity does not match the impersonated WCF maintenance process")
	}
	return nil
}

func validateInstalledOwnerSID(actual, owner string, ownerExists bool) error {
	if !ownerExists {
		return nil
	}
	if err := validateExpectedMSIUserSID(actual, owner); err != nil {
		return fmt.Errorf("WebCook Client belongs to a different Windows user; sign in as the user who installed WebCook Client before changing or removing it")
	}
	return nil
}

func validateFinalWindowsMSIStateKey(subkeys, values []string) error {
	if len(subkeys) != 0 || len(values) != 0 {
		return fmt.Errorf(
			"Windows MSI machine state still contains %d subkey(s) and %d value(s)",
			len(subkeys), len(values),
		)
	}
	return nil
}

func validateRuntimeOwnerState(actual, owner string, ownerExists, currentMSIInstalled bool) error {
	if currentMSIInstalled && !ownerExists {
		return fmt.Errorf("WCF installation ownership is missing or damaged; contact the administrator from the original Windows user session before enabling routing")
	}
	if ownerExists && !currentMSIInstalled {
		return fmt.Errorf("WCF installation marker is missing or damaged; contact the administrator before enabling routing")
	}
	return validateInstalledOwnerSID(actual, owner, ownerExists)
}

func validatePersistedClientAddresses(cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("WebCook Client ownership configuration is unavailable")
	}
	for name, addr := range map[string]string{
		"proxy": cfg.GetProxyAddr(), "dashboard": cfg.GetDashboardAddr(),
	} {
		host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil || strings.TrimSpace(port) == "" || !isLoopbackHostname(host) {
			return fmt.Errorf("persisted WCF %s address is not a valid loopback endpoint", name)
		}
	}
	return nil
}
