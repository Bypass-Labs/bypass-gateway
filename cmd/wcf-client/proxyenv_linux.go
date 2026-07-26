//go:build linux

package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

const (
	linuxEnvironmentFileName   = "90-wcf-client.conf"
	linuxEnvironmentFileHeader = "# Managed by WebCook Firewall. Do not edit.\n"
	linuxEnvironmentFileLimit  = 64 * 1024

	linuxGNOMEProxySchema = "org.gnome.system.proxy"
	linuxKDEProxyGroup    = "Proxy Settings"
	linuxKDEProxyTypeKey  = "ProxyType"
	linuxKDEPACKey        = "Proxy Config Script"
	linuxLoopbackNoProxy  = "localhost,127.0.0.1,::1"
)

var linuxEnvironmentNames = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"http_proxy",
	"https_proxy",
	"NO_PROXY",
	"no_proxy",
	"NODE_EXTRA_CA_CERTS",
	"REQUESTS_CA_BUNDLE",
	"SSL_CERT_FILE",
}

// These hooks keep the native adapter deterministic under Linux tests. The
// production values always execute argument-vector commands (never a shell) and
// derive state paths from the signed-in user's XDG configuration directory.
var (
	linuxRoutingRunCommand    = runLinuxRoutingCommand
	linuxRoutingLookPath      = exec.LookPath
	linuxRoutingGetenv        = os.Getenv
	linuxRoutingUserConfigDir = os.UserConfigDir
	linuxRoutingUserHomeDir   = os.UserHomeDir
	linuxRoutingCABundlePath  = resolveLinuxRoutingCABundlePath
	linuxRoutingValidateTrust = validateLinuxRoutingCABundle
)

var linuxRoutingMu sync.Mutex

type linuxDesktopKind string

const (
	linuxDesktopGNOME linuxDesktopKind = "gnome"
	linuxDesktopKDE   linuxDesktopKind = "kde"
)

type linuxDesktopBackend struct {
	kind         linuxDesktopKind
	readCommand  string
	writeCommand string
}

type linuxDesktopSnapshot struct {
	mode   string
	pacURL string
}

type linuxDesktopObservation struct {
	ownedEnabled  bool
	foreignPAC    bool
	foreignManual bool
}

type linuxEnvironmentFileSnapshot struct {
	exists bool
	data   []byte
}

func systemProxySupported() bool {
	_, desktopOK := detectLinuxDesktopBackend()
	_, systemdOK := linuxRoutingLookPath("systemctl")
	return desktopOK && systemdOK == nil
}

// setSystemProxy publishes one WCF-owned PAC to the active desktop and installs
// matching process-proxy variables in both XDG environment.d (next sessions)
// and the current systemd user manager (new user services). It refuses to
// replace foreign routing. Every completed mutation has an in-memory inverse;
// a later failure rolls the earlier layers back before returning.
func setSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	linuxRoutingMu.Lock()
	defer linuxRoutingMu.Unlock()

	proxyURL, pacURL, err := validateLinuxRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if err != nil {
		return err
	}
	dashboardAddr = linuxDashboardAddressFromPAC(pacURL)
	desktop, ok := detectLinuxDesktopBackend()
	if !ok {
		return &systemProxySetupError{
			State: routingStateUnsupported, Code: "routing_unsupported",
			Message: "automatic Linux routing requires a supported GNOME or KDE user session",
		}
	}
	systemctl, err := linuxRoutingLookPath("systemctl")
	if err != nil {
		return &systemProxySetupError{
			State: routingStateUnsupported, Code: "routing_unsupported",
			Message: "automatic Linux routing requires a systemd user manager",
			Cause:   err,
		}
	}

	desktopBefore, desktopObservation, err := inspectLinuxDesktop(desktop, dashboardAddr)
	if err != nil {
		return routingOperationError("reading desktop proxy settings", err)
	}
	if desktopObservation.foreignPAC {
		return foreignPACSetupError()
	}
	if desktopObservation.foreignManual {
		return foreignManualProxySetupError()
	}

	caBundlePath := ""
	if caCertPath != "" {
		caBundlePath, err = linuxRoutingCABundlePath()
		if err != nil {
			return routingOperationError("resolving the Linux system CA bundle", err)
		}
		if err := linuxRoutingValidateTrust(caBundlePath, caCertPath); err != nil {
			return routingOperationError("verifying the Linux system CA bundle", err)
		}
	}
	desired := linuxDesiredEnvironment(proxyURL, caCertPath, caBundlePath)
	environmentPath, err := linuxEnvironmentFilePath()
	if err != nil {
		return routingOperationError("resolving the XDG environment file", err)
	}
	fileBefore, fileValues, fileOwned, err := readLinuxEnvironmentFile(environmentPath)
	if err != nil {
		return routingOperationError("reading the XDG environment file", err)
	}
	if fileBefore.exists && (!fileOwned || !validLinuxOwnedEnvironment(fileValues)) {
		return foreignEnvironmentSetupError(environmentPath)
	}

	managerBefore, err := readLinuxSystemdEnvironment(systemctl)
	if err != nil {
		return routingOperationError("reading the systemd user environment", err)
	}
	for _, name := range linuxEnvironmentNames {
		want, desiredHere := desired[name]
		current := managerBefore[name]
		ownedPrevious := fileOwned && current != "" && current == fileValues[name]
		selfIdentifying := desiredHere && linuxEnvironmentValueSelfIdentifiesWCF(name, current, want)
		if current != "" && !ownedPrevious && !selfIdentifying {
			return foreignEnvironmentSetupError(name)
		}
		inherited := linuxRoutingGetenv(name)
		ownedInherited := fileOwned && inherited != "" && inherited == fileValues[name]
		selfIdentifying = desiredHere && linuxEnvironmentValueSelfIdentifiesWCF(name, inherited, want)
		if inherited != "" && !ownedInherited && !selfIdentifying {
			return foreignEnvironmentSetupError(name)
		}
	}

	if err := writeLinuxEnvironmentFile(environmentPath, renderLinuxEnvironmentFile(desired)); err != nil {
		return routingOperationError("writing the XDG environment file", err)
	}
	if err := setLinuxSystemdEnvironment(systemctl, desired); err != nil {
		managerErr := restoreLinuxSystemdEnvironment(systemctl, managerBefore)
		rollbackErr := restoreLinuxEnvironmentFile(environmentPath, fileBefore)
		return errors.Join(
			routingOperationError("setting the systemd user environment", err),
			wrapLinuxRollbackError("restore the systemd user environment", managerErr),
			wrapLinuxRollbackError("restore the XDG environment file", rollbackErr),
		)
	}
	if err := applyLinuxDesktop(desktop, pacURL, desktopBefore); err != nil {
		managerErr := restoreLinuxSystemdEnvironment(systemctl, managerBefore)
		fileErr := restoreLinuxEnvironmentFile(environmentPath, fileBefore)
		return errors.Join(
			routingOperationError("publishing the desktop PAC", err),
			wrapLinuxRollbackError("restore the systemd user environment", managerErr),
			wrapLinuxRollbackError("restore the XDG environment file", fileErr),
		)
	}

	post := inspectLinuxSystemProxy(proxyAddr, dashboardAddr, caCertPath)
	if !post.Ready {
		desktopErr := restoreLinuxDesktop(desktop, desktopBefore)
		managerErr := restoreLinuxSystemdEnvironment(systemctl, managerBefore)
		fileErr := restoreLinuxEnvironmentFile(environmentPath, fileBefore)
		return errors.Join(
			&systemProxySetupError{
				State: routingStateError, Code: "routing_configuration_failed",
				Message: "automatic Linux routing did not satisfy its verified postcondition: " + post.Detail,
			},
			wrapLinuxRollbackError("restore desktop proxy settings", desktopErr),
			wrapLinuxRollbackError("restore the systemd user environment", managerErr),
			wrapLinuxRollbackError("restore the XDG environment file", fileErr),
		)
	}
	return nil
}

// clearSystemProxy removes only values that still identify this WCF instance.
// User changes made after setup are treated as foreign and left untouched.
func clearSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	linuxRoutingMu.Lock()
	defer linuxRoutingMu.Unlock()

	proxyURL, pacURL, validationErr := validateLinuxRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if validationErr != nil {
		return validationErr
	}
	dashboardAddr = linuxDashboardAddressFromPAC(pacURL)
	var cleanupErrs []error
	caBundlePath := ""
	if caCertPath != "" {
		caBundlePath, _ = linuxRoutingCABundlePath()
	}
	desired := linuxDesiredEnvironment(proxyURL, caCertPath, caBundlePath)

	if desktop, ok := detectLinuxDesktopBackend(); ok {
		if err := clearLinuxDesktop(desktop, dashboardAddr); err != nil {
			cleanupErrs = append(cleanupErrs, routingOperationError("clearing desktop proxy settings", err))
		}
	}

	environmentPath, pathErr := linuxEnvironmentFilePath()
	fileExact := false
	if pathErr != nil {
		cleanupErrs = append(cleanupErrs, routingOperationError("resolving the XDG environment file", pathErr))
	} else {
		fileBefore, fileValues, fileOwned, readErr := readLinuxEnvironmentFile(environmentPath)
		if readErr != nil {
			cleanupErrs = append(cleanupErrs, routingOperationError("reading the XDG environment file", readErr))
		} else {
			fileExact = fileBefore.exists && fileOwned && linuxEnvironmentValuesEqual(fileValues, desired)
		}
	}

	if systemctl, err := linuxRoutingLookPath("systemctl"); err == nil {
		manager, readErr := readLinuxSystemdEnvironment(systemctl)
		if readErr != nil {
			cleanupErrs = append(cleanupErrs, routingOperationError("reading the systemd user environment", readErr))
		} else {
			owned := linuxOwnedEnvironmentNames(manager, desired, fileExact)
			if len(owned) > 0 {
				if unsetErr := unsetLinuxSystemdEnvironment(systemctl, owned); unsetErr != nil {
					cleanupErrs = append(cleanupErrs, routingOperationError("clearing the systemd user environment", unsetErr))
				}
			}
		}
	}

	if pathErr == nil && fileExact {
		if removeErr := os.Remove(environmentPath); removeErr != nil && !os.IsNotExist(removeErr) {
			cleanupErrs = append(cleanupErrs, routingOperationError("removing the XDG environment file", removeErr))
		}
	}
	post := inspectLinuxSystemProxy(proxyAddr, dashboardAddr, caCertPath)
	if post.Ready || post.Partial {
		cleanupErrs = append(cleanupErrs, &systemProxySetupError{
			State: routingStatePartial, Code: "routing_cleanup_required",
			Message: "WCF-owned Linux routing or CA environment values remain after cleanup",
		})
	} else if post.State == routingStateError {
		cleanupErrs = append(cleanupErrs, routingOperationError(
			"verifying Linux routing cleanup", errors.New(post.Detail),
		))
	}
	return errors.Join(cleanupErrs...)
}

func inspectSystemProxy(proxyAddr, dashboardAddr string) systemProxyHealth {
	linuxRoutingMu.Lock()
	defer linuxRoutingMu.Unlock()
	return inspectLinuxSystemProxy(proxyAddr, dashboardAddr, localCACertPath())
}

func inspectLinuxSystemProxy(proxyAddr, dashboardAddr, caCertPath string) systemProxyHealth {
	proxyURL, pacURL, err := validateLinuxRoutingInputs(proxyAddr, dashboardAddr, caCertPath)
	if err != nil {
		return systemProxyHealth{
			State: routingStateError, Code: "routing_inspection_failed",
			Detail: "WCF could not validate its Linux routing addresses.",
		}
	}
	dashboardAddr = linuxDashboardAddressFromPAC(pacURL)

	observation := routingObservation{}
	desktop, desktopOK := detectLinuxDesktopBackend()
	if desktopOK {
		observation.Targets = 1
		_, desktopState, desktopErr := inspectLinuxDesktop(desktop, dashboardAddr)
		if desktopErr != nil {
			observation.InspectionError = desktopErr
		} else {
			if desktopState.ownedEnabled {
				observation.OwnedEnabled = 1
			}
			if desktopState.foreignPAC {
				observation.ForeignPACs = 1
			}
			if desktopState.foreignManual {
				observation.ForeignManualProxies = 1
			}
		}
	}

	manager := map[string]string{}
	managerReadable := false
	var managerInspectionErr error
	if systemctl, lookErr := linuxRoutingLookPath("systemctl"); lookErr == nil {
		var managerErr error
		manager, managerErr = readLinuxSystemdEnvironment(systemctl)
		if managerErr != nil {
			managerInspectionErr = managerErr
		} else {
			managerReadable = true
		}
	}

	fileExact := false
	fileOwnedExact := false
	fileWCFValues := 0
	caBundlePath := ""
	var caBundleErr error
	if caCertPath != "" {
		caBundlePath, caBundleErr = linuxRoutingCABundlePath()
	}
	desired := linuxDesiredEnvironment(proxyURL, caCertPath, caBundlePath)
	environmentPath, pathErr := linuxEnvironmentFilePath()
	if pathErr != nil {
		observation.InspectionError = errors.Join(observation.InspectionError, pathErr)
	} else {
		file, values, owned, fileErr := readLinuxEnvironmentFile(environmentPath)
		if fileErr != nil {
			observation.InspectionError = errors.Join(observation.InspectionError, fileErr)
		} else if file.exists {
			// Exact loopback proxy and local CA values remain active even if a
			// concurrent editor removed the WCF marker. Ownership controls what
			// cleanup may rewrite; it must not hide live WCF routing from health.
			fileWCFValues = countLinuxSelfIdentifyingWCFEnvironmentValues(values, desired)
			if !owned || !validLinuxOwnedEnvironment(values) {
				observation.ForeignEnvironmentValues++
			} else if caBundleErr != nil {
				observation.InspectionError = errors.Join(observation.InspectionError, caBundleErr)
			} else if caCertPath != "" {
				if trustErr := linuxRoutingValidateTrust(caBundlePath, caCertPath); trustErr != nil {
					observation.InspectionError = errors.Join(observation.InspectionError, trustErr)
				} else {
					fileExact = linuxEnvironmentValuesEqual(values, desired)
					fileOwnedExact = fileExact
					if !fileExact {
						observation.ForeignEnvironmentValues++
					}
				}
			} else {
				fileExact = linuxEnvironmentValuesEqual(values, desired)
				fileOwnedExact = fileExact
				if !fileExact {
					observation.ForeignEnvironmentValues++
				}
			}
		}
	}

	managerExact := false
	managerWCFValues := 0
	if managerReadable {
		managerExact = caBundleErr == nil
		for _, name := range linuxEnvironmentNames {
			current := manager[name]
			want, expected := desired[name]
			if expected && linuxEnvironmentValueSelfIdentifiesWCF(name, current, want) {
				managerWCFValues++
			}
			if current != "" && (!expected || current != want ||
				(!fileOwnedExact && !linuxEnvironmentValueSelfIdentifiesWCF(name, current, want))) {
				observation.ForeignEnvironmentValues++
			}
			if (expected && current != want) || (!expected && current != "") {
				managerExact = false
			}
		}
		observation.EnvironmentHTTP = fileExact && managerExact
		observation.EnvironmentHTTPS = fileExact && managerExact
	}
	if !fileExact || !managerReadable || !managerExact {
		observation.RetainedWCFEnvironmentValues = fileWCFValues + managerWCFValues
	}

	if !desktopOK && !observation.EnvironmentHTTP && !observation.EnvironmentHTTPS &&
		observation.RetainedWCFEnvironmentValues == 0 &&
		observation.ForeignEnvironmentValues == 0 && observation.InspectionError == nil {
		return systemProxyHealth{
			State: routingStateUnsupported, Code: "routing_unsupported",
			Detail: "Automatic operating system routing requires a supported GNOME or KDE user session.",
		}
	}
	// A systemctl executable inside a minimal container is not proof of a user
	// manager. With no desktop and no durable/current WCF environment values,
	// that manager error cannot conceal host routing and is conclusively
	// unsupported. Everywhere else it remains an unknown/error state so startup
	// reconciliation continues to fail closed.
	observation.InspectionError = errors.Join(observation.InspectionError, managerInspectionErr)
	health := classifyRoutingCoverage(observation)
	if health.State == routingStatePartial {
		health.Detail = fmt.Sprintf(
			"%s Desktop PAC coverage: %d/%d; systemd+environment.d HTTP: %t; HTTPS: %t.",
			health.Detail, observation.OwnedEnabled, observation.Targets,
			observation.EnvironmentHTTP, observation.EnvironmentHTTPS,
		)
	}
	return health
}

func validateLinuxRoutingInputs(proxyAddr, dashboardAddr, caCertPath string) (string, string, error) {
	if strings.TrimSpace(proxyAddr) == "" {
		proxyAddr = "127.0.0.1:8400"
	}
	if strings.TrimSpace(dashboardAddr) == "" {
		dashboardAddr = "127.0.0.1:8401"
	}
	for name, value := range map[string]string{
		"proxy address": proxyAddr, "dashboard address": dashboardAddr, "CA certificate path": caCertPath,
	} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return "", "", fmt.Errorf("%s contains control characters", name)
		}
	}
	proxyURL := "http://" + proxyAddr
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil || parsedProxy.Scheme != "http" || parsedProxy.User != nil ||
		parsedProxy.Path != "" || parsedProxy.RawQuery != "" || parsedProxy.Fragment != "" ||
		!isLoopbackHostname(parsedProxy.Hostname()) || parsedProxy.Port() == "" {
		return "", "", fmt.Errorf("proxy address must be an explicit loopback host and port")
	}
	pacURL := expectedPACURL(dashboardAddr)
	if !isOwnedPACURL(pacURL, dashboardAddr) {
		return "", "", fmt.Errorf("dashboard address must be an explicit loopback host and port")
	}
	if caCertPath != "" && !filepath.IsAbs(caCertPath) {
		return "", "", fmt.Errorf("CA certificate path must be absolute")
	}
	return proxyURL, pacURL, nil
}

func linuxDashboardAddressFromPAC(pacURL string) string {
	parsed, err := url.Parse(pacURL)
	if err != nil {
		return ""
	}
	return parsed.Host
}

func detectLinuxDesktopBackend() (linuxDesktopBackend, bool) {
	tokens := linuxDesktopTokens(
		linuxRoutingGetenv("XDG_CURRENT_DESKTOP"),
		linuxRoutingGetenv("DESKTOP_SESSION"),
	)
	gnome := tokens["gnome"] || tokens["unity"] || tokens["cinnamon"]
	kde := tokens["kde"] || tokens["plasma"]
	if gnome == kde {
		return linuxDesktopBackend{}, false
	}
	if gnome {
		command, err := linuxRoutingLookPath("gsettings")
		if err != nil {
			return linuxDesktopBackend{}, false
		}
		return linuxDesktopBackend{kind: linuxDesktopGNOME, readCommand: command, writeCommand: command}, true
	}
	if !kde {
		return linuxDesktopBackend{}, false
	}
	// Chromium uses KDE_SESSION_VERSION to select the kioslaverc generation.
	// Without an exact 5/6 value it reads legacy KDE paths while current KDE
	// tooling writes ~/.config/kioslaverc, producing a false "ready" state.
	version := strings.TrimSpace(linuxRoutingGetenv("KDE_SESSION_VERSION"))
	if version != "5" && version != "6" {
		return linuxDesktopBackend{}, false
	}
	readCommand, readErr := linuxRoutingLookPath("kreadconfig" + version)
	writeCommand, writeErr := linuxRoutingLookPath("kwriteconfig" + version)
	if readErr == nil && writeErr == nil {
		return linuxDesktopBackend{kind: linuxDesktopKDE, readCommand: readCommand, writeCommand: writeCommand}, true
	}
	return linuxDesktopBackend{}, false
}

func linuxDesktopTokens(values ...string) map[string]bool {
	tokens := make(map[string]bool)
	for _, value := range values {
		for _, token := range strings.FieldsFunc(strings.ToLower(value), func(r rune) bool {
			switch r {
			case ':', ';', ',', '/', ' ', '\t':
				return true
			default:
				return false
			}
		}) {
			tokens[token] = true
		}
	}
	return tokens
}

func inspectLinuxDesktop(backend linuxDesktopBackend, dashboardAddr string) (linuxDesktopSnapshot, linuxDesktopObservation, error) {
	var snapshot linuxDesktopSnapshot
	var err error
	switch backend.kind {
	case linuxDesktopGNOME:
		snapshot.mode, err = linuxGNOMEGet(backend.readCommand, "mode")
		if err != nil {
			return snapshot, linuxDesktopObservation{}, err
		}
		snapshot.pacURL, err = linuxGNOMEGet(backend.readCommand, "autoconfig-url")
	case linuxDesktopKDE:
		snapshot.mode, err = linuxKDEGet(backend.readCommand, linuxKDEProxyTypeKey)
		if err == nil {
			snapshot.pacURL, err = linuxKDEGet(backend.readCommand, linuxKDEPACKey)
		}
	default:
		err = fmt.Errorf("unsupported Linux desktop backend")
	}
	if err != nil {
		return snapshot, linuxDesktopObservation{}, err
	}
	observation, err := classifyLinuxDesktopSnapshot(backend.kind, snapshot, dashboardAddr)
	return snapshot, observation, err
}

func classifyLinuxDesktopSnapshot(kind linuxDesktopKind, snapshot linuxDesktopSnapshot, dashboardAddr string) (linuxDesktopObservation, error) {
	result := linuxDesktopObservation{}
	ownedExact := isOwnedPACURL(snapshot.pacURL, dashboardAddr)
	ownedAny := isOwnedPACURL(snapshot.pacURL, "")
	switch kind {
	case linuxDesktopGNOME:
		switch snapshot.mode {
		case "none", "":
			if snapshot.pacURL != "" && !ownedAny {
				result.foreignPAC = true
			}
		case "manual":
			result.foreignManual = true
		case "auto":
			if ownedExact {
				result.ownedEnabled = true
			} else {
				result.foreignPAC = true
			}
		default:
			return result, fmt.Errorf("GNOME proxy mode %q is not recognized", snapshot.mode)
		}
	case linuxDesktopKDE:
		switch snapshot.mode {
		case "", "0":
			if snapshot.pacURL != "" && !ownedAny {
				result.foreignPAC = true
			}
		case "1":
			result.foreignManual = true
		case "2":
			if ownedExact {
				result.ownedEnabled = true
			} else {
				result.foreignPAC = true
			}
		default:
			// WPAD and reversed-exception/manual variants are routing owned by
			// another source. Treat them as foreign instead of overwriting.
			result.foreignManual = true
		}
	default:
		return result, fmt.Errorf("unsupported Linux desktop backend")
	}
	return result, nil
}

func applyLinuxDesktop(backend linuxDesktopBackend, pacURL string, before linuxDesktopSnapshot) error {
	var firstErr error
	switch backend.kind {
	case linuxDesktopGNOME:
		if err := linuxGNOMESet(backend.writeCommand, "autoconfig-url", pacURL); err != nil {
			return errors.Join(err, wrapLinuxRollbackError("restore desktop proxy settings", restoreLinuxDesktop(backend, before)))
		}
		if err := linuxGNOMESet(backend.writeCommand, "mode", "auto"); err != nil {
			firstErr = err
		}
	case linuxDesktopKDE:
		if err := linuxKDESet(backend.writeCommand, linuxKDEPACKey, pacURL); err != nil {
			return errors.Join(err, wrapLinuxRollbackError("restore desktop proxy settings", restoreLinuxDesktop(backend, before)))
		}
		if err := linuxKDESet(backend.writeCommand, linuxKDEProxyTypeKey, "2"); err != nil {
			firstErr = err
		}
	default:
		return fmt.Errorf("unsupported Linux desktop backend")
	}
	if firstErr == nil {
		return nil
	}
	return errors.Join(firstErr, wrapLinuxRollbackError("restore desktop proxy settings", restoreLinuxDesktop(backend, before)))
}

func restoreLinuxDesktop(backend linuxDesktopBackend, before linuxDesktopSnapshot) error {
	var errs []error
	switch backend.kind {
	case linuxDesktopGNOME:
		if err := linuxGNOMESet(backend.writeCommand, "mode", before.mode); err != nil {
			errs = append(errs, err)
		}
		if err := linuxGNOMESet(backend.writeCommand, "autoconfig-url", before.pacURL); err != nil {
			errs = append(errs, err)
		}
	case linuxDesktopKDE:
		if err := linuxKDERestore(backend.writeCommand, linuxKDEProxyTypeKey, before.mode); err != nil {
			errs = append(errs, err)
		}
		if err := linuxKDERestore(backend.writeCommand, linuxKDEPACKey, before.pacURL); err != nil {
			errs = append(errs, err)
		}
	default:
		errs = append(errs, fmt.Errorf("unsupported Linux desktop backend"))
	}
	return errors.Join(errs...)
}

func clearLinuxDesktop(backend linuxDesktopBackend, dashboardAddr string) error {
	before, _, err := inspectLinuxDesktop(backend, dashboardAddr)
	if err != nil {
		return err
	}
	if !isOwnedPACURL(before.pacURL, dashboardAddr) {
		return nil
	}
	var errs []error
	switch backend.kind {
	case linuxDesktopGNOME:
		if before.mode == "auto" {
			if err := linuxGNOMESet(backend.writeCommand, "mode", "none"); err != nil {
				return err
			}
		}
		if err := linuxGNOMESet(backend.writeCommand, "autoconfig-url", ""); err != nil {
			errs = append(errs, err)
			if before.mode == "auto" {
				errs = append(errs, wrapLinuxRollbackError("restore GNOME proxy mode", linuxGNOMESet(backend.writeCommand, "mode", before.mode)))
			}
		}
	case linuxDesktopKDE:
		if before.mode == "2" {
			if err := linuxKDESet(backend.writeCommand, linuxKDEProxyTypeKey, "0"); err != nil {
				return err
			}
		}
		if err := linuxKDEDelete(backend.writeCommand, linuxKDEPACKey); err != nil {
			errs = append(errs, err)
			if before.mode == "2" {
				errs = append(errs, wrapLinuxRollbackError("restore KDE proxy mode", linuxKDESet(backend.writeCommand, linuxKDEProxyTypeKey, before.mode)))
			}
		}
	default:
		errs = append(errs, fmt.Errorf("unsupported Linux desktop backend"))
	}
	return errors.Join(errs...)
}

func linuxGNOMEGet(command, key string) (string, error) {
	out, err := linuxRoutingRunCommand(command, "get", linuxGNOMEProxySchema, key)
	if err != nil {
		return "", err
	}
	return parseLinuxQuotedValue(out)
}

func linuxGNOMESet(command, key, value string) error {
	_, err := linuxRoutingRunCommand(command, "set", linuxGNOMEProxySchema, key, value)
	return err
}

func linuxKDEGet(command, key string) (string, error) {
	out, err := linuxRoutingRunCommand(command,
		"--file", "kioslaverc", "--group", linuxKDEProxyGroup,
		"--key", key, "--default", "",
	)
	return strings.TrimSpace(out), err
}

func linuxKDESet(command, key, value string) error {
	_, err := linuxRoutingRunCommand(command,
		"--file", "kioslaverc", "--group", linuxKDEProxyGroup,
		"--key", key, value,
	)
	return err
}

func linuxKDEDelete(command, key string) error {
	_, err := linuxRoutingRunCommand(command,
		"--file", "kioslaverc", "--group", linuxKDEProxyGroup,
		"--key", key, "--delete",
	)
	return err
}

func linuxKDERestore(command, key, value string) error {
	if value == "" {
		return linuxKDEDelete(command, key)
	}
	return linuxKDESet(command, key, value)
}

func parseLinuxQuotedValue(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || (raw[0] != '\'' && raw[0] != '"') || raw[len(raw)-1] != raw[0] {
		return "", fmt.Errorf("desktop setting returned an invalid string value")
	}
	if raw[0] == '"' {
		value, err := strconv.Unquote(raw)
		if err != nil {
			return "", fmt.Errorf("decode desktop setting: %w", err)
		}
		return value, nil
	}
	value := raw[1 : len(raw)-1]
	value = strings.ReplaceAll(value, `\\`, "\x00")
	value = strings.ReplaceAll(value, `\'`, "'")
	value = strings.ReplaceAll(value, "\x00", `\`)
	return value, nil
}

func linuxDesiredEnvironment(proxyURL, caCertPath, caBundlePath string) map[string]string {
	values := map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
		"NO_PROXY":    linuxLoopbackNoProxy,
		"no_proxy":    linuxLoopbackNoProxy,
	}
	if caCertPath != "" {
		values["NODE_EXTRA_CA_CERTS"] = caCertPath
	}
	if caBundlePath != "" {
		values["REQUESTS_CA_BUNDLE"] = caBundlePath
		values["SSL_CERT_FILE"] = caBundlePath
	}
	return values
}

func resolveLinuxRoutingCABundlePath() (string, error) {
	backend, err := detectLinuxTrustBackend()
	if err != nil {
		return "", err
	}
	for _, rawPath := range backend.BundlePaths {
		path := linuxTrustPath(rawPath)
		info, statErr := os.Stat(path)
		if statErr == nil && info.Mode().IsRegular() && info.Size() <= maxLinuxSystemTrustBundleBytes {
			return filepath.Clean(path), nil
		}
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return "", statErr
		}
	}
	return "", fmt.Errorf("the %s Linux system CA bundle is unavailable", backend.ID)
}

func validateLinuxRoutingCABundle(bundlePath, caCertPath string) error {
	identity, err := loadCACertificateIdentity(caCertPath)
	if err != nil {
		return err
	}
	contains, exists, err := linuxTrustBundleContainsIdentity(bundlePath, identity)
	if err != nil {
		return err
	}
	if !exists || !contains {
		return errors.New("the refreshed Linux system CA bundle does not contain the exact WebCook CA")
	}
	return nil
}

func renderLinuxEnvironmentFile(values map[string]string) []byte {
	var builder strings.Builder
	builder.WriteString(linuxEnvironmentFileHeader)
	for _, name := range linuxEnvironmentNames {
		value, ok := values[name]
		if !ok {
			continue
		}
		builder.WriteString(name)
		builder.WriteByte('=')
		builder.WriteString(quoteLinuxEnvironmentValue(value))
		builder.WriteByte('\n')
	}
	return []byte(builder.String())
}

func quoteLinuxEnvironmentValue(value string) string {
	return strconv.Quote(strings.ReplaceAll(value, "$", "$$"))
}

func readLinuxEnvironmentFile(path string) (linuxEnvironmentFileSnapshot, map[string]string, bool, error) {
	snapshot := linuxEnvironmentFileSnapshot{}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, map[string]string{}, false, nil
	}
	if err != nil {
		return snapshot, nil, false, err
	}
	if !info.Mode().IsRegular() || info.Size() > linuxEnvironmentFileLimit {
		return snapshot, nil, false, fmt.Errorf("environment file is not a bounded regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return snapshot, nil, false, err
	}
	snapshot = linuxEnvironmentFileSnapshot{exists: true, data: append([]byte(nil), data...)}
	if !strings.HasPrefix(string(data), linuxEnvironmentFileHeader) {
		// A removed/changed ownership marker does not make exact WCF loopback
		// proxy or CA assignments inert. Parse a structurally valid reserved file
		// for health classification, while still refusing to mutate it as foreign.
		values, parseErr := parseLinuxEnvironmentFile(data)
		if parseErr != nil {
			return snapshot, map[string]string{}, false, nil
		}
		return snapshot, values, false, nil
	}
	values, err := parseLinuxEnvironmentFile(data[len(linuxEnvironmentFileHeader):])
	if err != nil {
		return snapshot, nil, true, err
	}
	return snapshot, values, true, nil
}

func parseLinuxEnvironmentFile(data []byte) (map[string]string, error) {
	allowed := make(map[string]bool, len(linuxEnvironmentNames))
	for _, name := range linuxEnvironmentNames {
		allowed[name] = true
	}
	values := make(map[string]string)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, encoded, ok := strings.Cut(line, "=")
		_, duplicate := values[name]
		if !ok || !allowed[name] || duplicate {
			return nil, fmt.Errorf("managed environment file contains an invalid assignment")
		}
		value, err := strconv.Unquote(encoded)
		if err != nil || strings.ContainsAny(value, "\x00\r\n") {
			return nil, fmt.Errorf("managed environment file contains an invalid value")
		}
		values[name] = strings.ReplaceAll(value, "$$", "$")
	}
	return values, nil
}

func validLinuxOwnedEnvironment(values map[string]string) bool {
	httpProxy := values["HTTP_PROXY"]
	if httpProxy == "" || values["HTTPS_PROXY"] != httpProxy {
		return false
	}
	parsed, err := url.Parse(httpProxy)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || !isLoopbackHostname(parsed.Hostname()) || parsed.Port() == "" {
		return false
	}
	for _, name := range []string{"http_proxy", "https_proxy"} {
		if value := values[name]; value != "" && value != httpProxy {
			return false
		}
	}
	upperNoProxy, lowerNoProxy := values["NO_PROXY"], values["no_proxy"]
	if (upperNoProxy != "" && upperNoProxy != linuxLoopbackNoProxy) ||
		(lowerNoProxy != "" && lowerNoProxy != linuxLoopbackNoProxy) ||
		(upperNoProxy != "" && lowerNoProxy != "" && upperNoProxy != lowerNoProxy) {
		return false
	}
	nodeCA, requestsCA, sslCA := values["NODE_EXTRA_CA_CERTS"], values["REQUESTS_CA_BUNDLE"], values["SSL_CERT_FILE"]
	if (nodeCA == "") != (requestsCA == "") || (nodeCA == "") != (sslCA == "") ||
		(requestsCA != "" && requestsCA != sslCA) {
		return false
	}
	for _, name := range []string{"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
		if value := values[name]; value != "" && (!filepath.IsAbs(value) || strings.ContainsAny(value, "\x00\r\n")) {
			return false
		}
	}
	return true
}

func linuxEnvironmentValuesEqual(values, desired map[string]string) bool {
	for _, name := range linuxEnvironmentNames {
		if values[name] != desired[name] {
			return false
		}
	}
	return len(values) == len(desired)
}

func linuxEnvironmentValueSelfIdentifiesWCF(name, current, desired string) bool {
	if current == "" || current != desired {
		return false
	}
	switch name {
	case "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NODE_EXTRA_CA_CERTS":
		return true
	default:
		// The distro aggregate and the ordinary loopback exclusion are common
		// user values. They are WCF-owned only while the exact managed file
		// supplies durable ownership evidence.
		return false
	}
}

func linuxOwnedEnvironmentNames(values, desired map[string]string, fileExact bool) []string {
	var names []string
	for _, name := range linuxEnvironmentNames {
		want, ok := desired[name]
		if ok && values[name] == want &&
			(fileExact || linuxEnvironmentValueSelfIdentifiesWCF(name, values[name], want)) {
			names = append(names, name)
		}
	}
	return names
}

func countLinuxSelfIdentifyingWCFEnvironmentValues(values, desired map[string]string) int {
	count := 0
	for _, name := range linuxEnvironmentNames {
		want, expected := desired[name]
		if expected && linuxEnvironmentValueSelfIdentifiesWCF(name, values[name], want) {
			count++
		}
	}
	return count
}

func readLinuxSystemdEnvironment(systemctl string) (map[string]string, error) {
	out, err := linuxRoutingRunCommand(systemctl, "--user", "show-environment")
	if err != nil {
		return nil, err
	}
	values := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		for _, expected := range linuxEnvironmentNames {
			if name == expected {
				values[name] = value
				break
			}
		}
	}
	return values, nil
}

func setLinuxSystemdEnvironment(systemctl string, values map[string]string) error {
	args := []string{"--user", "set-environment"}
	for _, name := range linuxEnvironmentNames {
		if value, ok := values[name]; ok {
			args = append(args, name+"="+value)
		}
	}
	_, err := linuxRoutingRunCommand(systemctl, args...)
	return err
}

func unsetLinuxSystemdEnvironment(systemctl string, names []string) error {
	if len(names) == 0 {
		return nil
	}
	args := append([]string{"--user", "unset-environment"}, names...)
	_, err := linuxRoutingRunCommand(systemctl, args...)
	return err
}

func restoreLinuxSystemdEnvironment(systemctl string, before map[string]string) error {
	toSet := make(map[string]string)
	var toUnset []string
	for _, name := range linuxEnvironmentNames {
		if value := before[name]; value != "" {
			toSet[name] = value
		} else {
			toUnset = append(toUnset, name)
		}
	}
	var errs []error
	if len(toSet) > 0 {
		errs = append(errs, setLinuxSystemdEnvironment(systemctl, toSet))
	}
	if len(toUnset) > 0 {
		errs = append(errs, unsetLinuxSystemdEnvironment(systemctl, toUnset))
	}
	return errors.Join(errs...)
}

func linuxEnvironmentFilePath() (string, error) {
	root, err := linuxRoutingUserConfigDir()
	if err != nil || strings.TrimSpace(root) == "" {
		home, homeErr := linuxRoutingUserHomeDir()
		if homeErr != nil {
			return "", errors.Join(err, homeErr)
		}
		root = filepath.Join(home, ".config")
	}
	if !filepath.IsAbs(root) {
		return "", fmt.Errorf("XDG configuration directory is not absolute")
	}
	return filepath.Join(filepath.Clean(root), "environment.d", linuxEnvironmentFileName), nil
}

func writeLinuxEnvironmentFile(path string, data []byte) error {
	if len(data) > linuxEnvironmentFileLimit {
		return fmt.Errorf("environment file is too large")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("environment file path is not a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".wcf-environment-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func restoreLinuxEnvironmentFile(path string, before linuxEnvironmentFileSnapshot) error {
	if !before.exists {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return writeLinuxEnvironmentFile(path, before.data)
}

func runLinuxRoutingCommand(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	base := filepath.Base(name)
	if strings.HasPrefix(base, "kreadconfig") || strings.HasPrefix(base, "kwriteconfig") {
		if configRoot, err := linuxRoutingUserConfigDir(); err == nil && configRoot != "" {
			cmd.Env = replaceLinuxCommandEnvironment(os.Environ(), "XDG_CONFIG_HOME", configRoot)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if len(detail) > 4096 {
			detail = detail[:4096]
		}
		if detail != "" {
			return "", fmt.Errorf("%s failed: %w: %s", filepath.Base(name), err, detail)
		}
		return "", fmt.Errorf("%s failed: %w", filepath.Base(name), err)
	}
	return string(out), nil
}

func replaceLinuxCommandEnvironment(environment []string, name, value string) []string {
	prefix := name + "="
	result := make([]string, 0, len(environment)+1)
	for _, entry := range environment {
		if !strings.HasPrefix(entry, prefix) {
			result = append(result, entry)
		}
	}
	return append(result, prefix+value)
}

func wrapLinuxRollbackError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("rollback failed while attempting to %s: %w", operation, err)
}
