//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/template"
	"time"
)

const (
	launchAgentLabel               = "ai.webcook.wcf-client"
	darwinLaunchAgentManagedMarker = "<!-- Managed by WebCook Firewall. Do not edit. -->"
	darwinLaunchctlTimeout         = 15 * time.Second
	darwinLaunchStartAttempts      = 150
	darwinLaunchStartRetryDelay    = 100 * time.Millisecond
	darwinLaunchStopTimeout        = 5*time.Second + darwinRoutingLifecycleTimeout
	darwinLaunchStopErrorGrace     = 2 * time.Second
	darwinLaunchStopRetryDelay     = 100 * time.Millisecond
	darwinServiceLockAttempts      = 50
	darwinServiceLockRetryDelay    = 100 * time.Millisecond
	darwinPackagedCommandLink      = "/Library/Application Support/WebCook/WCF Client/bin/wcf-client"
	darwinPackagedExecutable       = "/Library/Application Support/WebCook/WCF Client/wcf-client"
)

var historicalDarwinServiceFlags = [...]string{
	"--tenant-url",
	"--app-id",
	"--mode",
	"--gateway-url",
	"--listen",
	"--dashboard",
}

type darwinServiceDependencies struct {
	homeDir      func() (string, error)
	executable   func() (string, error)
	uid          func() int
	launchctl    func(context.Context, ...string) (string, error)
	instanceLock func(string) (func(), error)
}

var defaultDarwinServiceDependencies = darwinServiceDependencies{
	homeDir:      os.UserHomeDir,
	executable:   os.Executable,
	uid:          os.Getuid,
	launchctl:    runDarwinLaunchctl,
	instanceLock: acquireClientInstanceLock,
}

type darwinServiceFileSnapshot struct {
	path    string
	exists  bool
	payload []byte
	mode    os.FileMode
}

type darwinLaunchAgentState struct {
	loaded  bool
	path    string
	program string
	state   string
	pid     int
}

// xmlEscape escapes a value for safe inclusion in plist XML <string> elements.
// text/template does no escaping, so a path containing &, <, or > would
// otherwise produce an unparseable plist.
func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

var clientPlistTmpl = template.Must(template.New("plist").Option("missingkey=error").Funcs(template.FuncMap{
	"x": xmlEscape,
}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!-- Managed by WebCook Firewall. Do not edit. -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>             <string>{{x .Label}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{x .Binary}}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>WCF_BACKGROUND_SERVICE</key><string>1</string>
  </dict>
  <key>ProcessType</key>       <string>Background</string>
  <key>RunAtLoad</key>         <true/>
  <key>KeepAlive</key>         <true/>
  <key>ThrottleInterval</key>  <integer>30</integer>
  <key>Umask</key>             <integer>63</integer>
  <key>StandardOutPath</key>   <string>{{x .LogDir}}/wcf-client.log</string>
  <key>StandardErrorPath</key> <string>{{x .LogDir}}/wcf-client.err</string>
</dict>
</plist>
`))

// InstallService registers the WCF Client as a per-user macOS LaunchAgent.
// Runtime configuration and enrollment credentials remain solely in the
// private client configuration; launchd receives only the executable path and
// a background-process marker.
func InstallService(cfg *Config) error {
	return installDarwinService(cfg, defaultDarwinServiceDependencies)
}

func installDarwinService(cfg *Config, deps darwinServiceDependencies) error {
	if cfg == nil {
		return errors.New("install macOS LaunchAgent: client configuration is unavailable")
	}
	if err := validateDarwinServiceDependencies(deps); err != nil {
		return err
	}

	home, err := resolveDarwinServiceHome(deps.homeDir)
	if err != nil {
		return fmt.Errorf("install macOS LaunchAgent: %w", err)
	}
	uid := deps.uid()
	if uid < 0 {
		return errors.New("install macOS LaunchAgent: invalid user ID")
	}
	if err := prepareDarwinServiceDirectories(home, uid); err != nil {
		return fmt.Errorf("install macOS LaunchAgent: %w", err)
	}
	if filepath.Clean(cfg.path) != filepath.Join(home, ".wcf", "client-config.json") {
		return fmt.Errorf("install macOS LaunchAgent: client configuration path %q is outside the expected user profile", cfg.path)
	}

	exePath, err := resolveDarwinServiceExecutable(deps.executable, uid)
	if err != nil {
		return fmt.Errorf("install macOS LaunchAgent: %w", err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	logDir := filepath.Join(home, ".wcf", "logs")
	rendered, err := renderDarwinLaunchAgent(exePath, logDir)
	if err != nil {
		return fmt.Errorf("install macOS LaunchAgent: render plist: %w", err)
	}

	plistBefore, err := captureDarwinServiceFile(plistPath, uid)
	if err != nil {
		return fmt.Errorf("install macOS LaunchAgent: inspect %s: %w", plistPath, err)
	}
	oldProgram := ""
	if plistBefore.exists {
		var owned bool
		oldProgram, owned = ownedDarwinLaunchAgent(plistBefore.payload, logDir)
		if !owned {
			return fmt.Errorf("install macOS LaunchAgent: refuse to replace foreign reserved plist %s", plistPath)
		}
	}

	domainTarget, serviceTarget := darwinLaunchctlTargets(uid)
	serviceBefore, err := inspectDarwinLaunchAgent(context.Background(), deps, serviceTarget)
	if err != nil {
		return fmt.Errorf("install macOS LaunchAgent: inspect existing service: %w", err)
	}
	if serviceBefore.loaded {
		if !plistBefore.exists {
			return fmt.Errorf("install macOS LaunchAgent: refuse loaded %s without an owned plist at %s", serviceTarget, plistPath)
		}
		if err := verifyDarwinLaunchAgentIdentity(serviceBefore, plistPath, oldProgram); err != nil {
			return fmt.Errorf("install macOS LaunchAgent: refuse loaded foreign service: %w", err)
		}
	}

	serviceStopped := false
	if serviceBefore.loaded {
		if err := stopDarwinLaunchAgent(context.Background(), deps, serviceTarget, plistPath); err != nil {
			return fmt.Errorf("install macOS LaunchAgent: stop existing service before reading configuration: %w", err)
		}
		serviceStopped = true
	}
	instanceRelease, err := acquireDarwinServiceInstanceLock(deps, filepath.Dir(cfg.path))
	if err != nil {
		if serviceStopped {
			restartErr := startDarwinLaunchAgent(deps, domainTarget, serviceTarget, plistPath, oldProgram)
			return errors.Join(fmt.Errorf("install macOS LaunchAgent: acquire exclusive profile lock: %w", err),
				wrapDarwinServiceRestartError(restartErr))
		}
		return fmt.Errorf("install macOS LaunchAgent: acquire exclusive profile lock: %w", err)
	}
	releaseInstanceLock := func() {
		if instanceRelease != nil {
			instanceRelease()
			instanceRelease = nil
		}
	}
	defer releaseInstanceLock()

	// Capture only after the old process has stopped and released its profile
	// lock. Existing configuration is never rewritten by service repair; this
	// preserves a token refresh that completed after the helper originally loaded.
	configBefore, err := captureDarwinServiceFile(cfg.path, uid)
	if err != nil {
		if serviceStopped {
			// The restored client must be able to claim the profile lock during
			// startup. Holding it here makes launchd wait on the installer.
			releaseInstanceLock()
			restartErr := startDarwinLaunchAgent(deps, domainTarget, serviceTarget, plistPath, oldProgram)
			return errors.Join(fmt.Errorf("install macOS LaunchAgent: snapshot current client configuration: %w", err),
				wrapDarwinServiceRestartError(restartErr))
		}
		return fmt.Errorf("install macOS LaunchAgent: snapshot current client configuration: %w", err)
	}

	configMutationAttempted := false
	plistMutationAttempted := false
	serviceMutationAttempted := false
	rollback := func(cause error) error {
		if serviceMutationAttempted {
			if err := stopDarwinLaunchAgent(context.Background(), deps, serviceTarget, plistPath); err != nil {
				return errors.Join(cause, fmt.Errorf("install macOS LaunchAgent rollback could not stop the partial service; preserved current files for recovery: %w", err))
			}
		}
		if instanceRelease == nil {
			reacquired, err := acquireDarwinServiceInstanceLock(deps, filepath.Dir(cfg.path))
			if err != nil {
				return errors.Join(cause, fmt.Errorf("install macOS LaunchAgent rollback could not reacquire the profile lock; preserved current files for recovery: %w", err))
			}
			instanceRelease = reacquired
		}
		var rollbackErrs []error
		if plistMutationAttempted {
			if err := restoreDarwinServiceFile(plistBefore, uid); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore LaunchAgent plist: %w", err))
			}
		}
		if configMutationAttempted {
			if err := restoreDarwinServiceFile(configBefore, uid); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore client configuration: %w", err))
			}
		}
		if serviceBefore.loaded && serviceStopped && len(rollbackErrs) == 0 {
			releaseInstanceLock()
			if err := startDarwinLaunchAgent(deps, domainTarget, serviceTarget, plistPath, oldProgram); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore prior LaunchAgent runtime: %w", err))
			}
		}
		if rollbackErr := errors.Join(rollbackErrs...); rollbackErr != nil {
			return errors.Join(cause, fmt.Errorf("install macOS LaunchAgent rollback was incomplete: %w", rollbackErr))
		}
		return cause
	}

	if !configBefore.exists {
		configMutationAttempted = true
		if err := persistServiceConfig(cfg); err != nil {
			return rollback(err)
		}
	}
	plistMutationAttempted = true
	if err := writeDarwinFileAtomic(plistPath, rendered, 0o600, uid); err != nil {
		return rollback(fmt.Errorf("install macOS LaunchAgent: write plist: %w", err))
	}

	// A RunAtLoad service can start before bootstrap returns. Release the
	// installer transaction's lock first so the new process can claim it.
	releaseInstanceLock()
	serviceMutationAttempted = true
	if err := startDarwinLaunchAgent(deps, domainTarget, serviceTarget, plistPath, exePath); err != nil {
		return rollback(fmt.Errorf("install macOS LaunchAgent: start service: %w", err))
	}

	slog.Info("service_installed", "label", launchAgentLabel, "plist", plistPath)
	return nil
}

// RemoveService stops and removes only an owned WCF LaunchAgent. Client state
// is deliberately retained; --uninstall-cleanup is the explicit security-state
// removal operation.
func RemoveService() error {
	return removeDarwinService(defaultDarwinServiceDependencies)
}

func removeDarwinService(deps darwinServiceDependencies) error {
	if err := validateDarwinServiceDependencies(deps); err != nil {
		return err
	}
	home, err := resolveDarwinServiceHome(deps.homeDir)
	if err != nil {
		return fmt.Errorf("remove macOS LaunchAgent: %w", err)
	}
	uid := deps.uid()
	if uid < 0 {
		return errors.New("remove macOS LaunchAgent: invalid user ID")
	}
	if err := validateDarwinServicePath(home, uid); err != nil {
		return fmt.Errorf("remove macOS LaunchAgent: %w", err)
	}

	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	logDir := filepath.Join(home, ".wcf", "logs")
	plistBefore, err := captureDarwinServiceFile(plistPath, uid)
	if err != nil {
		return fmt.Errorf("remove macOS LaunchAgent: inspect %s: %w", plistPath, err)
	}
	program := ""
	if plistBefore.exists {
		var owned bool
		program, owned = ownedDarwinLaunchAgent(plistBefore.payload, logDir)
		if !owned {
			return fmt.Errorf("remove macOS LaunchAgent: refuse to stop or remove foreign reserved plist %s", plistPath)
		}
	}

	_, serviceTarget := darwinLaunchctlTargets(uid)
	state, err := inspectDarwinLaunchAgent(context.Background(), deps, serviceTarget)
	if err != nil {
		return fmt.Errorf("remove macOS LaunchAgent: inspect service: %w", err)
	}
	if state.loaded {
		if !plistBefore.exists {
			return fmt.Errorf("remove macOS LaunchAgent: refuse loaded %s without an owned plist at %s", serviceTarget, plistPath)
		}
		if err := verifyDarwinLaunchAgentIdentity(state, plistPath, program); err != nil {
			return fmt.Errorf("remove macOS LaunchAgent: refuse loaded foreign service: %w", err)
		}
		if err := stopDarwinLaunchAgent(context.Background(), deps, serviceTarget, plistPath); err != nil {
			return fmt.Errorf("remove macOS LaunchAgent: stop service: %w", err)
		}
	}
	if err := removeDarwinRegularFile(plistPath, uid); err != nil {
		return fmt.Errorf("remove macOS LaunchAgent: remove plist: %w", err)
	}

	slog.Info("service_removed", "label", launchAgentLabel, "plist", plistPath, "already_absent", !plistBefore.exists && !state.loaded)
	return nil
}

func validateDarwinServiceDependencies(deps darwinServiceDependencies) error {
	if deps.homeDir == nil || deps.executable == nil || deps.uid == nil || deps.launchctl == nil || deps.instanceLock == nil {
		return errors.New("macOS LaunchAgent dependencies are incomplete")
	}
	return nil
}

func acquireDarwinServiceInstanceLock(deps darwinServiceDependencies, configRoot string) (func(), error) {
	var lastErr error
	for attempt := 0; attempt < darwinServiceLockAttempts; attempt++ {
		release, err := deps.instanceLock(configRoot)
		if err == nil {
			return release, nil
		}
		lastErr = err
		if !errors.Is(err, errClientInstanceRunning) || attempt+1 == darwinServiceLockAttempts {
			break
		}
		time.Sleep(darwinServiceLockRetryDelay)
	}
	return nil, lastErr
}

func wrapDarwinServiceRestartError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("restore prior LaunchAgent runtime: %w", err)
}

func resolveDarwinServiceHome(homeDir func() (string, error)) (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", fmt.Errorf("determine home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("determine home directory: path is empty")
	}
	home, err = filepath.Abs(filepath.Clean(home))
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.ContainsRune(home, '\x00') {
		return "", errors.New("determine home directory: path contains a NUL byte")
	}
	return home, nil
}

func resolveDarwinServiceExecutable(executable func() (string, error), uid int) (string, error) {
	path, err := executable()
	if err != nil {
		return "", fmt.Errorf("determine executable path: %w", err)
	}
	path, err = filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	if strings.ContainsRune(path, '\x00') {
		return "", errors.New("executable path contains a NUL byte")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect executable %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return "", fmt.Errorf("executable symlink ownership metadata is unavailable: %s", path)
		}
		target, readErr := os.Readlink(path)
		if readErr != nil || !validDarwinPackagedCommandSymlink(path, target, int(stat.Uid)) {
			return "", fmt.Errorf("executable symlink is not the root-owned packaged command: %s", path)
		}
		path = darwinPackagedExecutable
		info, err = os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("inspect packaged executable %s: %w", path, err)
		}
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("executable is not a regular non-symlink file: %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("executable ownership metadata is unavailable: %s", path)
	}
	if int(stat.Uid) != 0 && int(stat.Uid) != uid {
		return "", fmt.Errorf("executable %s is owned by UID %d, not root or UID %d", path, stat.Uid, uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("executable is writable by another user: %s", path)
	}
	return path, nil
}

func validDarwinPackagedCommandSymlink(path, target string, ownerUID int) bool {
	return path == darwinPackagedCommandLink && target == darwinPackagedExecutable && ownerUID == 0
}

func prepareDarwinServiceDirectories(home string, uid int) error {
	for _, path := range []string{
		home,
		filepath.Join(home, "Library"),
		filepath.Join(home, "Library", "LaunchAgents"),
		filepath.Join(home, ".wcf"),
		filepath.Join(home, ".wcf", "logs"),
	} {
		if err := ensureDarwinServiceDirectory(path, uid); err != nil {
			return err
		}
	}
	return nil
}

func validateDarwinServicePath(home string, uid int) error {
	for index, path := range []string{
		home,
		filepath.Join(home, "Library"),
		filepath.Join(home, "Library", "LaunchAgents"),
	} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) && index > 0 {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect service directory %s: %w", path, err)
		}
		if err := validateDarwinServiceDirectory(path, info, uid); err != nil {
			return err
		}
	}
	return nil
}

func ensureDarwinServiceDirectory(path string, uid int) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return fmt.Errorf("create private service directory %s: %w", path, err)
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return fmt.Errorf("inspect service directory %s: %w", path, err)
	}
	return validateDarwinServiceDirectory(path, info, uid)
}

func validateDarwinServiceDirectory(path string, info os.FileInfo, uid int) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("service path is not a real directory: %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("service directory ownership metadata is unavailable: %s", path)
	}
	if int(stat.Uid) != uid {
		return fmt.Errorf("service directory %s is owned by UID %d, not UID %d", path, stat.Uid, uid)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("service directory is writable by another user: %s", path)
	}
	return nil
}

func renderDarwinLaunchAgent(executable, logDir string) ([]byte, error) {
	var rendered bytes.Buffer
	if err := clientPlistTmpl.Execute(&rendered, map[string]string{
		"Label":  launchAgentLabel,
		"Binary": executable,
		"LogDir": logDir,
	}); err != nil {
		return nil, err
	}
	return rendered.Bytes(), nil
}

func captureDarwinServiceFile(path string, uid int) (darwinServiceFileSnapshot, error) {
	snapshot := darwinServiceFileSnapshot{path: path}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return snapshot, fmt.Errorf("refuse non-regular or symlink file %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != uid {
		return snapshot, fmt.Errorf("file %s is not owned by UID %d", path, uid)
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

func restoreDarwinServiceFile(snapshot darwinServiceFileSnapshot, uid int) error {
	if !snapshot.exists {
		return removeDarwinRegularFile(snapshot.path, uid)
	}
	return writeDarwinFileAtomic(snapshot.path, snapshot.payload, snapshot.mode, uid)
}

func writeDarwinFileAtomic(path string, payload []byte, mode os.FileMode, uid int) (retErr error) {
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect destination directory %s: %w", dir, err)
	}
	if err := validateDarwinServiceDirectory(dir, info, uid); err != nil {
		return err
	}
	if current, err := os.Lstat(path); err == nil {
		if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() {
			return fmt.Errorf("refuse to replace non-regular or symlink file %s", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect destination %s: %w", path, err)
	}

	tmp, err := os.CreateTemp(dir, ".wcf-launchagent.tmp-*")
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
	if err := syncDarwinServiceDirectory(dir); err != nil {
		return err
	}
	return nil
}

func removeDarwinRegularFile(path string, uid int) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("refuse to remove non-regular or symlink file %s", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != uid {
		return fmt.Errorf("refuse to remove file %s not owned by UID %d", path, uid)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDarwinServiceDirectory(filepath.Dir(path))
}

func syncDarwinServiceDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open directory %s for sync: %w", path, err)
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("sync directory %s: %w", path, err)
	}
	return nil
}

func darwinLaunchctlTargets(uid int) (string, string) {
	domain := fmt.Sprintf("gui/%d", uid)
	return domain, domain + "/" + launchAgentLabel
}

func inspectDarwinLaunchAgent(ctx context.Context, deps darwinServiceDependencies, serviceTarget string) (darwinLaunchAgentState, error) {
	out, err := deps.launchctl(ctx, "print", serviceTarget)
	if err != nil {
		if darwinLaunchAgentAbsent(out, err) {
			return darwinLaunchAgentState{}, nil
		}
		return darwinLaunchAgentState{}, err
	}
	pid, _ := strconv.Atoi(darwinLaunchctlScalar(out, "pid"))
	return darwinLaunchAgentState{
		loaded:  true,
		path:    darwinLaunchctlScalar(out, "path"),
		program: darwinLaunchctlScalar(out, "program"),
		state:   darwinLaunchctlScalar(out, "state"),
		pid:     pid,
	}, nil
}

func verifyDarwinLaunchAgentIdentity(state darwinLaunchAgentState, plistPath, program string) error {
	if !state.loaded {
		return errors.New("service is not loaded")
	}
	if state.path == "" || filepath.Clean(state.path) != filepath.Clean(plistPath) {
		return fmt.Errorf("loaded plist path %q does not match %q", state.path, plistPath)
	}
	if program != "" && (state.program == "" || filepath.Clean(state.program) != filepath.Clean(program)) {
		return fmt.Errorf("loaded program %q does not match owned program %q", state.program, program)
	}
	return nil
}

func startDarwinLaunchAgent(deps darwinServiceDependencies, domainTarget, serviceTarget, plistPath, program string) error {
	if _, err := deps.launchctl(context.Background(), "bootstrap", domainTarget, plistPath); err != nil {
		return fmt.Errorf("launchctl bootstrap failed: %w", err)
	}
	// The owned plist is RunAtLoad, so bootstrap already requests its initial
	// process. A subsequent `kickstart -k` can kill that fresh process while it
	// is initializing and wait on its shutdown until launchctl times out.
	var state darwinLaunchAgentState
	for attempt := 0; attempt < darwinLaunchStartAttempts; attempt++ {
		var err error
		state, err = inspectDarwinLaunchAgent(context.Background(), deps, serviceTarget)
		if err != nil {
			return fmt.Errorf("verify launchd service: %w", err)
		}
		if err := verifyDarwinLaunchAgentIdentity(state, plistPath, program); err != nil {
			return err
		}
		if state.state == "running" && state.pid > 0 {
			return nil
		}
		if attempt+1 < darwinLaunchStartAttempts {
			time.Sleep(darwinLaunchStartRetryDelay)
		}
	}
	return fmt.Errorf("service did not reach running state (state=%q pid=%d)", state.state, state.pid)
}

func stopDarwinLaunchAgent(parent context.Context, deps darwinServiceDependencies, serviceTarget, plistPath string) error {
	// Allow the five-second listener shutdown plus one existing routing recovery
	// operation. This is an observation cap, not a worst-case bound on sequential
	// recovery work; timeout must leave the owned files available for retry.
	ctx, cancel := context.WithTimeout(parent, darwinLaunchStopTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("inspect launchd service before stopping: %w", err)
	}
	state, err := inspectDarwinLaunchAgent(ctx, deps, serviceTarget)
	if err != nil {
		return err
	}
	if !state.loaded {
		return nil
	}
	if err := verifyDarwinLaunchAgentIdentity(state, plistPath, ""); err != nil {
		return err
	}
	out, bootoutErr := deps.launchctl(ctx, "bootout", serviceTarget)
	waitCtx := ctx
	if bootoutErr != nil {
		// Retain the former approximately two-second observation grace after a
		// command error: launchd may already be removing the owned service.
		var cancelGrace context.CancelFunc
		waitCtx, cancelGrace = context.WithTimeout(ctx, darwinLaunchStopErrorGrace)
		defer cancelGrace()
	}
	for waitCtx.Err() == nil {
		after, inspectErr := inspectDarwinLaunchAgent(waitCtx, deps, serviceTarget)
		if waitCtx.Err() != nil {
			break
		}
		if inspectErr != nil {
			return fmt.Errorf("verify launchd service stopped: %w", inspectErr)
		}
		if !after.loaded {
			return nil
		}
		// Do not stop a replacement job, even if it reuses the owned plist path.
		if identityErr := verifyDarwinLaunchAgentIdentity(after, plistPath, state.program); identityErr != nil {
			return fmt.Errorf("verify launchd service while stopping: %w", identityErr)
		}
		timer := time.NewTimer(darwinLaunchStopRetryDelay)
		select {
		case <-waitCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	deadlineErr := fmt.Errorf("launchd still reports the service loaded after bootout; stop observation deadline reached: %w", waitCtx.Err())
	if bootoutErr != nil && !darwinLaunchAgentAbsent(out, bootoutErr) {
		return errors.Join(fmt.Errorf("launchctl bootout failed and the service remained loaded: %w", bootoutErr), deadlineErr)
	}
	return deadlineErr
}

func runDarwinLaunchctl(parent context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, darwinLaunchctlTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, darwinLaunchctlCommand, args...).CombinedOutput()
	detail := strings.TrimSpace(string(out))
	if err != nil {
		if ctx.Err() != nil {
			return detail, fmt.Errorf("launchctl %s interrupted: %w", strings.Join(args, " "), ctx.Err())
		}
		if detail == "" {
			detail = err.Error()
		}
		return detail, fmt.Errorf("launchctl %s failed: %s: %w", strings.Join(args, " "), detail, err)
	}
	return detail, nil
}

func darwinLaunchAgentAbsent(output string, err error) bool {
	if err == nil {
		return false
	}
	var exitError interface{ ExitCode() int }
	if !errors.As(err, &exitError) || exitError.ExitCode() != 113 {
		return false
	}
	lower := strings.ToLower(output)
	return strings.Contains(lower, "could not find service") && !strings.Contains(lower, "could not find domain")
}

func darwinLaunchctlScalar(output, key string) string {
	prefix := key + " ="
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			if unquoted, err := strconv.Unquote(value); err == nil {
				return unquoted
			}
		}
		return value
	}
	return ""
}

type darwinPlistValue struct {
	kind  string
	text  string
	array []darwinPlistValue
	dict  map[string]darwinPlistValue
}

func ownedDarwinLaunchAgent(payload []byte, logDir string) (string, bool) {
	root, err := decodeDarwinPlist(payload)
	if err != nil || root.kind != "dict" {
		return "", false
	}
	values := root.dict
	program, ok := validateDarwinLaunchAgentCommon(values, logDir)
	if !ok {
		return "", false
	}
	arguments := values["ProgramArguments"].array
	if bytes.Contains(payload, []byte(darwinLaunchAgentManagedMarker)) {
		if len(values) != 10 || len(arguments) != 1 ||
			!darwinPlistDictEquals(values["EnvironmentVariables"], map[string]string{darwinBackgroundServiceEnvironment: "1"}) ||
			!darwinPlistTextEquals(values["ProcessType"], "string", "Background") ||
			!darwinPlistTextEquals(values["Umask"], "integer", "63") {
			return "", false
		}
		return program, true
	}

	// Recognize only the exact unmarked schema emitted by earlier WCF macOS
	// clients so an upgrade can securely remove stale enrollment arguments.
	if len(values) != 7 || len(arguments) == 0 || len(arguments)%2 == 0 {
		return "", false
	}
	previousFlag := -1
	for index := 1; index < len(arguments); index += 2 {
		if arguments[index].kind != "string" || arguments[index+1].kind != "string" || arguments[index+1].text == "" {
			return "", false
		}
		flagIndex := historicalDarwinServiceFlagIndex(arguments[index].text)
		if flagIndex <= previousFlag {
			return "", false
		}
		previousFlag = flagIndex
	}
	return program, true
}

func validateDarwinLaunchAgentCommon(values map[string]darwinPlistValue, logDir string) (string, bool) {
	arguments, ok := values["ProgramArguments"]
	if !ok || arguments.kind != "array" || len(arguments.array) == 0 || arguments.array[0].kind != "string" {
		return "", false
	}
	program := arguments.array[0].text
	if program == "" || !filepath.IsAbs(program) || strings.ContainsRune(program, '\x00') || filepath.Clean(program) != program {
		return "", false
	}
	checks := []bool{
		darwinPlistTextEquals(values["Label"], "string", launchAgentLabel),
		darwinPlistTextEquals(values["RunAtLoad"], "true", ""),
		darwinPlistTextEquals(values["KeepAlive"], "true", ""),
		darwinPlistTextEquals(values["ThrottleInterval"], "integer", "30"),
		darwinPlistTextEquals(values["StandardOutPath"], "string", filepath.Join(logDir, "wcf-client.log")),
		darwinPlistTextEquals(values["StandardErrorPath"], "string", filepath.Join(logDir, "wcf-client.err")),
	}
	for _, valid := range checks {
		if !valid {
			return "", false
		}
	}
	return program, true
}

func historicalDarwinServiceFlagIndex(flag string) int {
	for index, candidate := range historicalDarwinServiceFlags {
		if flag == candidate {
			return index
		}
	}
	return -1
}

func darwinPlistTextEquals(value darwinPlistValue, kind, text string) bool {
	return value.kind == kind && value.text == text
}

func darwinPlistDictEquals(value darwinPlistValue, expected map[string]string) bool {
	if value.kind != "dict" || len(value.dict) != len(expected) {
		return false
	}
	for key, text := range expected {
		if !darwinPlistTextEquals(value.dict[key], "string", text) {
			return false
		}
	}
	return true
}

func decodeDarwinPlist(payload []byte) (darwinPlistValue, error) {
	decoder := xml.NewDecoder(bytes.NewReader(payload))
	for {
		token, err := decoder.Token()
		if err != nil {
			return darwinPlistValue{}, err
		}
		switch token := token.(type) {
		case xml.CharData:
			if strings.TrimSpace(string(token)) != "" {
				return darwinPlistValue{}, errors.New("plist contains character data before its root")
			}
			continue
		case xml.StartElement:
			if token.Name.Local != "plist" {
				return darwinPlistValue{}, fmt.Errorf("unexpected root element %s", token.Name.Local)
			}
		default:
			continue
		}

		var root darwinPlistValue
		rootFound := false
		for {
			token, err = decoder.Token()
			if err != nil {
				return darwinPlistValue{}, err
			}
			switch token := token.(type) {
			case xml.CharData:
				if strings.TrimSpace(string(token)) != "" {
					return darwinPlistValue{}, errors.New("plist contains unexpected character data")
				}
			case xml.StartElement:
				if rootFound {
					return darwinPlistValue{}, errors.New("plist contains more than one root value")
				}
				root, err = decodeDarwinPlistElement(decoder, token)
				if err != nil {
					return darwinPlistValue{}, err
				}
				rootFound = true
			case xml.EndElement:
				if token.Name.Local != "plist" {
					return darwinPlistValue{}, fmt.Errorf("unexpected closing element %s", token.Name.Local)
				}
				if !rootFound {
					return darwinPlistValue{}, errors.New("plist has no root value")
				}
				for {
					tail, tailErr := decoder.Token()
					if errors.Is(tailErr, io.EOF) {
						return root, nil
					}
					if tailErr != nil {
						return darwinPlistValue{}, tailErr
					}
					if chars, ok := tail.(xml.CharData); ok && strings.TrimSpace(string(chars)) == "" {
						continue
					}
					if _, ok := tail.(xml.Comment); ok {
						continue
					}
					return darwinPlistValue{}, errors.New("plist contains trailing content")
				}
			}
		}
	}
}

func decodeDarwinPlistElement(decoder *xml.Decoder, start xml.StartElement) (darwinPlistValue, error) {
	switch start.Name.Local {
	case "string", "integer", "key":
		var text string
		if err := decoder.DecodeElement(&text, &start); err != nil {
			return darwinPlistValue{}, err
		}
		return darwinPlistValue{kind: start.Name.Local, text: text}, nil
	case "true", "false":
		if err := decoder.Skip(); err != nil {
			return darwinPlistValue{}, err
		}
		return darwinPlistValue{kind: start.Name.Local}, nil
	case "array":
		var values []darwinPlistValue
		for {
			token, err := decoder.Token()
			if err != nil {
				return darwinPlistValue{}, err
			}
			switch token := token.(type) {
			case xml.StartElement:
				value, err := decodeDarwinPlistElement(decoder, token)
				if err != nil {
					return darwinPlistValue{}, err
				}
				values = append(values, value)
			case xml.EndElement:
				if token.Name.Local == start.Name.Local {
					return darwinPlistValue{kind: "array", array: values}, nil
				}
			}
		}
	case "dict":
		values := make(map[string]darwinPlistValue)
		for {
			token, err := decoder.Token()
			if err != nil {
				return darwinPlistValue{}, err
			}
			switch token := token.(type) {
			case xml.EndElement:
				if token.Name.Local == start.Name.Local {
					return darwinPlistValue{kind: "dict", dict: values}, nil
				}
			case xml.StartElement:
				if token.Name.Local != "key" {
					return darwinPlistValue{}, fmt.Errorf("plist dictionary contains %s without a key", token.Name.Local)
				}
				keyValue, err := decodeDarwinPlistElement(decoder, token)
				if err != nil {
					return darwinPlistValue{}, err
				}
				if _, duplicate := values[keyValue.text]; duplicate {
					return darwinPlistValue{}, fmt.Errorf("plist dictionary repeats key %q", keyValue.text)
				}
				valueStart, err := nextDarwinPlistStart(decoder)
				if err != nil {
					return darwinPlistValue{}, err
				}
				value, err := decodeDarwinPlistElement(decoder, valueStart)
				if err != nil {
					return darwinPlistValue{}, err
				}
				values[keyValue.text] = value
			}
		}
	default:
		return darwinPlistValue{}, fmt.Errorf("unsupported plist element %s", start.Name.Local)
	}
}

func nextDarwinPlistStart(decoder *xml.Decoder) (xml.StartElement, error) {
	for {
		token, err := decoder.Token()
		if err != nil {
			return xml.StartElement{}, err
		}
		if start, ok := token.(xml.StartElement); ok {
			return start, nil
		}
		if end, ok := token.(xml.EndElement); ok {
			return xml.StartElement{}, fmt.Errorf("plist dictionary key has no value before %s", end.Name.Local)
		}
		if chars, ok := token.(xml.CharData); ok && strings.TrimSpace(string(chars)) != "" {
			return xml.StartElement{}, errors.New("plist dictionary contains unexpected character data")
		}
	}
}

// RunAsService is Windows-only; on macOS the binary runs in the foreground
// under launchd, so this is a no-op.
func RunAsService() bool { return false }
