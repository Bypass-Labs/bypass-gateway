//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/template"
)

const (
	systemdUnit                   = "wcf-client.service"
	linuxServiceUnitMarker        = "# Managed by WebCook Firewall. Do not edit.\n"
	linuxServiceUnitDescription   = "Description=Bypass Gateway Client — local AI traffic visibility and gateway connection\n"
	legacyLinuxServiceDescription = "Description=WebCook Client — local AI traffic visibility and gateway connection\n"
	linuxServiceInvocationIDSize  = 32
	historicalLinuxServicePrefix  = `[Unit]
Description=WebCook Client — local AI traffic visibility and gateway connection
After=network.target

[Service]
ExecStart=`
	historicalLinuxServiceSuffix = `
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`
	packagedLinuxServicePrefix = `[Unit]
Description=Bypass Gateway Client — local AI traffic visibility and gateway connection
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=`
	packagedLinuxServiceSuffix = `
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=default.target
`
)

var historicalLinuxServiceFlags = [...]string{
	"--mode",
	"--gateway-url",
	"--tenant-url",
	"--app-id",
	"--listen",
	"--dashboard",
}

var clientUnitTmpl = template.Must(template.New("unit").Option("missingkey=error").Parse(linuxServiceUnitMarker + `[Unit]
Description=Bypass Gateway Client — local AI traffic visibility and gateway connection
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart={{.Binary}}
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=default.target
`))

type linuxServiceDependencies struct {
	homeDir      func() (string, error)
	executable   func() (string, error)
	systemctl    func(...string) (string, error)
	readUnitFile func(string) ([]byte, error)
}

type linuxServiceFileSnapshot struct {
	path    string
	exists  bool
	payload []byte
	mode    os.FileMode
}

type linuxServiceStateSnapshot struct {
	loadState     string
	unitFileState string
	activeState   string
	invocationID  string
	fragmentPath  string
}

var defaultLinuxServiceDependencies = linuxServiceDependencies{
	homeDir:      os.UserHomeDir,
	executable:   os.Executable,
	systemctl:    runLinuxSystemctl,
	readUnitFile: readTrustedLinuxServiceUnitFile,
}

// InstallService registers the WCF Client as a systemd user service. Runtime
// configuration and enrollment secrets remain in ~/.wcf/client-config.json;
// the unit contains only the stable executable path.
func InstallService(cfg *Config) error {
	return installLinuxService(cfg, defaultLinuxServiceDependencies)
}

func installLinuxService(cfg *Config, deps linuxServiceDependencies) error {
	if cfg == nil {
		return errors.New("install systemd user service: client configuration is unavailable")
	}
	if err := validateLinuxServiceDependencies(deps); err != nil {
		return err
	}

	exePath, err := resolveLinuxServiceExecutable(deps)
	if err != nil {
		return fmt.Errorf("install systemd user service: %w", err)
	}

	unitPath, err := linuxClientUnitPath(deps.homeDir)
	if err != nil {
		return err
	}
	rendered, err := renderLinuxServiceUnit(exePath)
	if err != nil {
		return fmt.Errorf("install systemd user service: render unit: %w", err)
	}
	if strings.TrimSpace(cfg.path) == "" {
		return errors.New("install systemd user service: client configuration path is empty")
	}

	configBefore, err := captureLinuxServiceFile(cfg.path)
	if err != nil {
		return fmt.Errorf("install systemd user service: snapshot client configuration: %w", err)
	}
	unitBefore, err := captureLinuxServiceFile(unitPath)
	if err != nil {
		return fmt.Errorf("install systemd user service: snapshot %s: %w", unitPath, err)
	}
	if unitBefore.exists && !isManagedLinuxServiceUnit(unitBefore.payload, rendered, exePath) {
		return fmt.Errorf("install systemd user service: refuse to replace foreign reserved unit %s", unitPath)
	}
	serviceBefore, err := captureLinuxServiceState(deps)
	if err != nil {
		return fmt.Errorf("install systemd user service: snapshot %s state: %w", systemdUnit, err)
	}
	if !unitBefore.exists {
		if err := verifyNonLocalLinuxServiceUnit(deps, serviceBefore, unitPath, rendered, exePath); err != nil {
			return fmt.Errorf("install systemd user service: %w", err)
		}
	}

	configMutationAttempted := true
	unitMutationAttempted := false
	serviceMutationAttempted := false
	rollback := func(cause error) error {
		var rollbackErrs []error
		if serviceMutationAttempted {
			if _, err := deps.systemctl("disable", "--now", systemdUnit); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("stop partial service: %w", err))
			}
		}
		if unitMutationAttempted {
			if err := restoreLinuxServiceFile(unitBefore); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore systemd unit: %w", err))
			}
		}
		if configMutationAttempted {
			if err := restoreLinuxServiceFile(configBefore); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore client configuration: %w", err))
			}
		}
		if unitMutationAttempted {
			if _, err := deps.systemctl("daemon-reload"); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("reload restored user manager: %w", err))
			}
		}
		if serviceMutationAttempted {
			if err := restoreLinuxServiceState(deps, serviceBefore); err != nil {
				rollbackErrs = append(rollbackErrs, err)
			}
		}
		if rollbackErr := errors.Join(rollbackErrs...); rollbackErr != nil {
			return errors.Join(cause, fmt.Errorf("install systemd user service rollback was incomplete: %w", rollbackErr))
		}
		return cause
	}

	if err := persistServiceConfig(cfg); err != nil {
		return rollback(err)
	}
	unitMutationAttempted = true
	if err := writeLinuxServiceUnitAtomic(unitPath, rendered); err != nil {
		return rollback(fmt.Errorf("install systemd user service: %w", err))
	}

	if _, err := deps.systemctl("daemon-reload"); err != nil {
		return rollback(fmt.Errorf("install systemd user service: reload user manager after writing %s: %w", unitPath, err))
	}
	serviceMutationAttempted = true
	if _, err := deps.systemctl("enable", systemdUnit); err != nil {
		return rollback(fmt.Errorf("install systemd user service: enable %s: %w", systemdUnit, err))
	}
	startCommand := "start"
	if serviceBefore.activeState == "active" {
		// `enable --now` is a no-op for an already-active service. Restart it so
		// the process actually consumes the newly persisted config and unit.
		startCommand = "restart"
	}
	if _, err := deps.systemctl(startCommand, systemdUnit); err != nil {
		return rollback(fmt.Errorf("install systemd user service: %s %s: %w", startCommand, systemdUnit, err))
	}
	if err := verifyLinuxServiceRuntime(deps, unitPath, serviceBefore); err != nil {
		return rollback(fmt.Errorf("install systemd user service: %w; inspect with journalctl --user -u %s", err, systemdUnit))
	}

	slog.Info("service_installed", "unit", systemdUnit, "path", unitPath)
	return nil
}

func captureLinuxServiceFile(path string) (linuxServiceFileSnapshot, error) {
	snapshot := linuxServiceFileSnapshot{path: path}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if !info.Mode().IsRegular() {
		return snapshot, fmt.Errorf("refuse non-regular path %s", path)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return snapshot, err
	}
	snapshot.exists = true
	snapshot.payload = payload
	snapshot.mode = info.Mode().Perm()
	return snapshot, nil
}

func restoreLinuxServiceFile(snapshot linuxServiceFileSnapshot) error {
	if !snapshot.exists {
		if err := os.Remove(snapshot.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeLinuxFileAtomic(snapshot.path, snapshot.payload, snapshot.mode)
}

func isManagedLinuxServiceUnit(payload, currentUnit []byte, currentExecutable string) bool {
	for _, description := range []string{linuxServiceUnitDescription, legacyLinuxServiceDescription} {
		markedPrefix := linuxServiceUnitMarker + "[Unit]\n" + description
		if bytes.HasPrefix(payload, []byte(markedPrefix)) {
			return true
		}
	}

	// Recognize the exact unmarked template emitted by the immediately
	// preceding Linux client. This permits a safe one-time upgrade to the
	// ownership marker without accepting arbitrary units at the reserved path.
	for _, known := range linuxServicePresentationVariants(currentUnit) {
		legacy := bytes.TrimPrefix(known, []byte(linuxServiceUnitMarker))
		if !bytes.Equal(legacy, known) && bytes.Equal(payload, legacy) {
			return true
		}
	}

	return isHistoricalLinuxServiceUnit(payload, currentExecutable)
}

// The rebrand changes presentation only. Recognize the exact preceding unit
// bytes as well as the new template without relaxing executable or unit checks.
func linuxServicePresentationVariants(unit []byte) [][]byte {
	legacy := bytes.Replace(unit, []byte(linuxServiceUnitDescription), []byte(legacyLinuxServiceDescription), 1)
	return [][]byte{unit, legacy}
}

// isHistoricalLinuxServiceUnit recognizes only the fixed, unmarked unit
// emitted by the published v1.0.15, v1.0.16, and v1.0.17 clients. Those
// releases placed configuration on ExecStart, so ownership cannot be
// established by a marker.
// Keep this parser deliberately narrower than systemd's command grammar: the
// historical generator emitted one unquoted token for the executable and each
// flag value, separated by exactly one ASCII space.
func isHistoricalLinuxServiceUnit(payload []byte, currentExecutable string) bool {
	unit := string(payload)
	if !strings.HasPrefix(unit, historicalLinuxServicePrefix) ||
		!strings.HasSuffix(unit, historicalLinuxServiceSuffix) {
		return false
	}
	execStart := strings.TrimSuffix(
		strings.TrimPrefix(unit, historicalLinuxServicePrefix),
		historicalLinuxServiceSuffix,
	)
	tokens := strings.Split(execStart, " ")
	if len(tokens) == 0 || tokens[0] != currentExecutable || !isHistoricalLinuxServiceToken(tokens[0]) {
		return false
	}

	previousFlag := -1
	for index := 1; index < len(tokens); index += 2 {
		if index+1 >= len(tokens) || !isHistoricalLinuxServiceToken(tokens[index]) ||
			!isHistoricalLinuxServiceToken(tokens[index+1]) || strings.HasPrefix(tokens[index+1], "--") {
			return false
		}
		flagIndex := historicalLinuxServiceFlagIndex(tokens[index])
		if flagIndex <= previousFlag {
			return false
		}
		previousFlag = flagIndex
	}
	return true
}

func historicalLinuxServiceFlagIndex(flag string) int {
	for index, candidate := range historicalLinuxServiceFlags {
		if flag == candidate {
			return index
		}
	}
	return -1
}

func isHistoricalLinuxServiceToken(token string) bool {
	// A standalone semicolon is a command separator in systemd's ExecStart
	// grammar. The historical generator never escaped one, and supported WCF
	// values never require it, so do not mistake it for an ordinary flag value.
	if token == "" || token == ";" || strings.ContainsAny(token, "\t\r\n\"'\\$") {
		return false
	}
	for _, character := range token {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func captureLinuxServiceState(deps linuxServiceDependencies) (linuxServiceStateSnapshot, error) {
	out, err := deps.systemctl("show", "--property=LoadState", "--property=UnitFileState", "--property=ActiveState", "--property=MainPID", "--property=InvocationID", "--property=FragmentPath", "--no-pager", systemdUnit)
	if err != nil {
		return linuxServiceStateSnapshot{}, err
	}
	properties := parseLinuxSystemctlProperties(out)
	loadState := properties["LoadState"]
	unitFileState := properties["UnitFileState"]
	activeState := properties["ActiveState"]
	if loadState == "" || activeState == "" {
		return linuxServiceStateSnapshot{}, fmt.Errorf("systemctl show returned incomplete state %q", strings.TrimSpace(out))
	}
	switch loadState {
	case "loaded":
	case "not-found":
		unitFileState = ""
		activeState = "inactive"
		if properties["FragmentPath"] != "" {
			return linuxServiceStateSnapshot{}, fmt.Errorf("systemctl show returned a fragment for a missing unit")
		}
	default:
		return linuxServiceStateSnapshot{}, fmt.Errorf("unsupported load state %q", loadState)
	}
	switch unitFileState {
	case "", "enabled", "enabled-runtime", "disabled", "static", "indirect", "generated", "transient":
	default:
		return linuxServiceStateSnapshot{}, fmt.Errorf("unsupported unit-file state %q", unitFileState)
	}
	switch activeState {
	case "active", "inactive", "failed":
	default:
		return linuxServiceStateSnapshot{}, fmt.Errorf("refuse installation while service is in transitional state %q", activeState)
	}
	mainPID, err := parseLinuxServiceMainPID(properties["MainPID"])
	if err != nil {
		return linuxServiceStateSnapshot{}, fmt.Errorf("systemctl show returned invalid MainPID: %w", err)
	}
	invocationID := properties["InvocationID"]
	if activeState == "active" {
		if mainPID == 0 || !validLinuxServiceInvocationID(invocationID) {
			return linuxServiceStateSnapshot{}, fmt.Errorf("systemctl show returned incomplete active runtime identity")
		}
	}
	return linuxServiceStateSnapshot{
		loadState: loadState, unitFileState: unitFileState, activeState: activeState,
		invocationID: invocationID, fragmentPath: properties["FragmentPath"],
	}, nil
}

func verifyNonLocalLinuxServiceUnit(
	deps linuxServiceDependencies,
	state linuxServiceStateSnapshot,
	localUnitPath string,
	currentUnit []byte,
	currentExecutable string,
) error {
	if state.loadState == "not-found" {
		return nil
	}
	fragmentPath := filepath.Clean(state.fragmentPath)
	if state.fragmentPath == "" || !filepath.IsAbs(state.fragmentPath) {
		return fmt.Errorf("refuse loaded %s with invalid fragment path %q", systemdUnit, state.fragmentPath)
	}
	if fragmentPath == filepath.Clean(localUnitPath) {
		return fmt.Errorf("refuse loaded %s whose local fragment disappeared during inspection", systemdUnit)
	}
	if !isTrustedNonLocalLinuxServiceUnitPath(fragmentPath) {
		return fmt.Errorf("refuse loaded %s from foreign fragment path %s", systemdUnit, fragmentPath)
	}
	payload, err := deps.readUnitFile(fragmentPath)
	if err != nil {
		return fmt.Errorf("inspect loaded %s fragment %s: %w", systemdUnit, fragmentPath, err)
	}
	if !isExactKnownNonLocalLinuxServiceUnit(payload, currentUnit, currentExecutable) {
		return fmt.Errorf("refuse loaded %s with foreign fragment contents at %s", systemdUnit, fragmentPath)
	}
	return nil
}

func isTrustedNonLocalLinuxServiceUnitPath(path string) bool {
	path = filepath.Clean(path)
	for _, candidate := range [...]string{
		"/etc/systemd/user/" + systemdUnit,
		"/run/systemd/user/" + systemdUnit,
		"/usr/local/lib/systemd/user/" + systemdUnit,
		"/usr/local/share/systemd/user/" + systemdUnit,
		"/usr/lib/systemd/user/" + systemdUnit,
		"/usr/share/systemd/user/" + systemdUnit,
		"/lib/systemd/user/" + systemdUnit,
	} {
		if path == candidate {
			return true
		}
	}
	return false
}

func isExactKnownNonLocalLinuxServiceUnit(payload, currentUnit []byte, currentExecutable string) bool {
	for _, known := range linuxServicePresentationVariants(currentUnit) {
		if bytes.Equal(payload, known) {
			return true
		}
		legacyCurrent := bytes.TrimPrefix(known, []byte(linuxServiceUnitMarker))
		if !bytes.Equal(legacyCurrent, known) && bytes.Equal(payload, legacyCurrent) {
			return true
		}
	}
	if packaged, ok := renderPackagedLinuxServiceUnit(currentExecutable); ok {
		for _, known := range linuxServicePresentationVariants(packaged) {
			if bytes.Equal(payload, known) {
				return true
			}
		}
	}
	return isHistoricalLinuxServiceUnit(payload, currentExecutable)
}

func renderPackagedLinuxServiceUnit(executable string) ([]byte, bool) {
	if !filepath.IsAbs(executable) || !isHistoricalLinuxServiceToken(executable) || strings.Contains(executable, "%") {
		return nil, false
	}
	return []byte(packagedLinuxServicePrefix + executable + packagedLinuxServiceSuffix), true
}

func readTrustedLinuxServiceUnitFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refuse non-regular unit fragment %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("unit fragment ownership metadata is unavailable: %s", path)
	}
	if stat.Uid != 0 {
		return nil, fmt.Errorf("unit fragment %s is owned by UID %d, not root", path, stat.Uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("unit fragment is writable by a non-root principal: %s", path)
	}
	return os.ReadFile(path)
}

func verifyLinuxServiceRuntime(deps linuxServiceDependencies, unitPath string, before linuxServiceStateSnapshot) error {
	out, err := deps.systemctl("show", "--property=LoadState", "--property=ActiveState", "--property=MainPID", "--property=InvocationID", "--property=FragmentPath", "--no-pager", systemdUnit)
	if err != nil {
		return fmt.Errorf("verify %s runtime: %w", systemdUnit, err)
	}
	properties := parseLinuxSystemctlProperties(out)
	if properties["LoadState"] != "loaded" || properties["ActiveState"] != "active" {
		return fmt.Errorf("%s reported load state %q and active state %q after start", systemdUnit, properties["LoadState"], properties["ActiveState"])
	}
	mainPID, err := parseLinuxServiceMainPID(properties["MainPID"])
	if err != nil || mainPID == 0 {
		return errors.Join(err, fmt.Errorf("%s reported invalid MainPID %q after start", systemdUnit, properties["MainPID"]))
	}
	invocationID := properties["InvocationID"]
	if !validLinuxServiceInvocationID(invocationID) {
		return fmt.Errorf("%s reported invalid InvocationID %q after start", systemdUnit, invocationID)
	}
	fragmentPath := properties["FragmentPath"]
	if !filepath.IsAbs(fragmentPath) || filepath.Clean(fragmentPath) != filepath.Clean(unitPath) {
		return fmt.Errorf("%s loaded fragment %q instead of managed unit %q", systemdUnit, fragmentPath, unitPath)
	}
	if before.activeState == "active" && invocationID == before.invocationID {
		return fmt.Errorf("%s retained invocation %s instead of restarting the old process", systemdUnit, invocationID)
	}
	return nil
}

func parseLinuxSystemctlProperties(out string) map[string]string {
	properties := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			properties[key] = strings.TrimSpace(value)
		}
	}
	return properties
}

func parseLinuxServiceMainPID(raw string) (uint64, error) {
	if raw == "" {
		return 0, nil
	}
	return strconv.ParseUint(raw, 10, 64)
}

func validLinuxServiceInvocationID(value string) bool {
	if len(value) != linuxServiceInvocationIDSize || strings.Trim(value, "0") == "" {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789abcdefABCDEF", character) {
			return false
		}
	}
	return true
}

func restoreLinuxServiceState(deps linuxServiceDependencies, snapshot linuxServiceStateSnapshot) error {
	var restoreErrs []error
	switch snapshot.unitFileState {
	case "enabled":
		if _, err := deps.systemctl("enable", systemdUnit); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("restore enabled state: %w", err))
		}
	case "enabled-runtime":
		if _, err := deps.systemctl("enable", "--runtime", systemdUnit); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("restore runtime-enabled state: %w", err))
		}
	case "disabled":
		if _, err := deps.systemctl("disable", systemdUnit); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("restore disabled state: %w", err))
		}
	}
	if snapshot.activeState == "active" {
		if _, err := deps.systemctl("start", systemdUnit); err != nil {
			restoreErrs = append(restoreErrs, fmt.Errorf("restore active state: %w", err))
		}
	} else if _, err := deps.systemctl("stop", systemdUnit); err != nil {
		restoreErrs = append(restoreErrs, fmt.Errorf("restore stopped state: %w", err))
	}
	if err := errors.Join(restoreErrs...); err != nil {
		return fmt.Errorf("restore prior %s state: %w", systemdUnit, err)
	}
	return nil
}

// RemoveService stops, disables, and removes the per-user unit. Client state is
// deliberately retained; --uninstall-cleanup is the explicit security-state
// removal operation.
func RemoveService() error {
	return removeLinuxService(defaultLinuxServiceDependencies)
}

func removeLinuxService(deps linuxServiceDependencies) error {
	if err := validateLinuxServiceDependencies(deps); err != nil {
		return err
	}
	unitPath, err := linuxClientUnitPath(deps.homeDir)
	if err != nil {
		return err
	}
	exePath, err := resolveLinuxServiceExecutable(deps)
	if err != nil {
		return fmt.Errorf("remove systemd user service: %w", err)
	}
	currentUnit, err := renderLinuxServiceUnit(exePath)
	if err != nil {
		return fmt.Errorf("remove systemd user service: render managed unit identity: %w", err)
	}
	unitBefore, err := captureLinuxServiceFile(unitPath)
	if err != nil {
		return fmt.Errorf("remove systemd user service: inspect %s: %w", unitPath, err)
	}
	if unitBefore.exists && !isManagedLinuxServiceUnit(unitBefore.payload, currentUnit, exePath) {
		return fmt.Errorf("remove systemd user service: refuse to stop or remove foreign reserved unit %s", unitPath)
	}
	if !unitBefore.exists {
		serviceBefore, err := captureLinuxServiceState(deps)
		if err != nil {
			return fmt.Errorf("remove systemd user service: snapshot %s state: %w", systemdUnit, err)
		}
		if err := verifyNonLocalLinuxServiceUnit(deps, serviceBefore, unitPath, currentUnit, exePath); err != nil {
			return fmt.Errorf("remove systemd user service: %w", err)
		}
		if serviceBefore.loadState == "not-found" {
			slog.Info("service_removed", "unit", systemdUnit, "path", unitPath, "already_absent", true)
			return nil
		}
	}

	// Run this even when no per-user override exists: a distribution package may
	// provide the same unit under /usr/lib/systemd/user.
	if _, err := deps.systemctl("disable", "--now", systemdUnit); err != nil {
		return fmt.Errorf("remove systemd user service: stop and disable %s: %w", systemdUnit, err)
	}
	if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove systemd user service: remove %s: %w", unitPath, err)
	}
	if _, err := deps.systemctl("daemon-reload"); err != nil {
		return fmt.Errorf("remove systemd user service: reload user manager after removing %s: %w", unitPath, err)
	}

	slog.Info("service_removed", "unit", systemdUnit, "path", unitPath)
	return nil
}

func validateLinuxServiceDependencies(deps linuxServiceDependencies) error {
	if deps.homeDir == nil || deps.executable == nil || deps.systemctl == nil || deps.readUnitFile == nil {
		return errors.New("systemd user service dependencies are incomplete")
	}
	return nil
}

func resolveLinuxServiceExecutable(deps linuxServiceDependencies) (string, error) {
	exePath, err := deps.executable()
	if err != nil {
		return "", fmt.Errorf("determine executable path: %w", err)
	}
	exePath, err = filepath.Abs(exePath)
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if strings.ContainsRune(exePath, '\x00') {
		return "", errors.New("executable path contains a NUL byte")
	}
	return exePath, nil
}

func renderLinuxServiceUnit(exePath string) ([]byte, error) {
	var rendered bytes.Buffer
	if err := clientUnitTmpl.Execute(&rendered, map[string]string{
		"Binary": systemdExecArgument(exePath),
	}); err != nil {
		return nil, err
	}
	return rendered.Bytes(), nil
}

func linuxClientUnitPath(homeDir func() (string, error)) (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory for systemd user service: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("determine home directory for systemd user service: path is empty")
	}
	home, err = filepath.Abs(filepath.Clean(home))
	if err != nil {
		return "", fmt.Errorf("resolve home directory for systemd user service: %w", err)
	}
	if strings.ContainsRune(home, '\x00') {
		return "", errors.New("determine home directory for systemd user service: path contains a NUL byte")
	}
	if err := validateLinuxServiceUnitAncestors(home); err != nil {
		return "", fmt.Errorf("validate systemd user service path: %w", err)
	}
	return filepath.Join(home, ".config", "systemd", "user", systemdUnit), nil
}

// validateLinuxServiceUnitAncestors protects the complete user-controlled
// path to the service unit. Checking only the leaf directory is insufficient:
// a peer that can rename an ancestor can replace the validated leaf before or
// after the atomic unit write. Missing descendants are safe because
// writeLinuxServiceUnitAtomic creates them privately beneath the last verified
// ancestor.
func validateLinuxServiceUnitAncestors(home string) error {
	currentUID := os.Getuid()
	for index, path := range []string{
		home,
		filepath.Join(home, ".config"),
		filepath.Join(home, ".config", "systemd"),
		filepath.Join(home, ".config", "systemd", "user"),
	} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			if index == 0 {
				return fmt.Errorf("home directory does not exist: %s", path)
			}
			// A missing ancestor proves that all descendants are missing too.
			// The atomic writer will create the chain with mode 0700.
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect directory %s: %w", path, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("path is not a real directory: %s", path)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("directory ownership metadata is unavailable: %s", path)
		}
		if int(stat.Uid) != currentUID {
			return fmt.Errorf("directory %s is owned by UID %d, not UID %d", path, stat.Uid, currentUID)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("directory is writable by another user: %s", path)
		}
	}
	return nil
}

func systemdExecArgument(value string) string {
	// %% and $$ are literal percent and dollar signs in systemd unit commands.
	// strconv.Quote emits a systemd-compatible double-quoted, C-escaped token and
	// prevents whitespace in an installed path from becoming extra arguments.
	escaped := strings.NewReplacer("%", "%%", "$", "$$").Replace(value)
	return strconv.Quote(escaped)
}

func writeLinuxServiceUnitAtomic(unitPath string, payload []byte) error {
	unitDir := filepath.Dir(unitPath)
	info, err := os.Lstat(unitDir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(unitDir, 0o700); err != nil {
			return fmt.Errorf("create systemd user directory %s: %w", unitDir, err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect systemd user directory %s: %w", unitDir, err)
	} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("systemd user directory is not a real directory: %s", unitDir)
	} else if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("systemd user directory is writable by another user: %s", unitDir)
	}
	return writeLinuxFileAtomic(unitPath, payload, 0o600)
}

func writeLinuxFileAtomic(path string, payload []byte, mode os.FileMode) (retErr error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create parent directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".wcf-service-rollback.tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if retErr != nil {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode.Perm()); err != nil {
		return fmt.Errorf("secure temporary file: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("publish file %s: %w", path, err)
	}
	return nil
}

func runLinuxSystemctl(args ...string) (string, error) {
	cmdArgs := append([]string{"--user"}, args...)
	out, err := exec.Command("systemctl", cmdArgs...).CombinedOutput()
	detail := strings.TrimSpace(string(out))
	if err != nil {
		if detail == "" {
			detail = err.Error()
		}
		return detail, fmt.Errorf("systemctl %s failed: %s", strings.Join(cmdArgs, " "), detail)
	}
	return detail, nil
}

// applyRegistryConfig is a no-op on Linux (no registry).
func applyRegistryConfig(_ *Config) {}

// RunAsService is Windows-only; on Linux the binary runs in the foreground
// under systemd, so this is a no-op.
func RunAsService() bool { return false }
