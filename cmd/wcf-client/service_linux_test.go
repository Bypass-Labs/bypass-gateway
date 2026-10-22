//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Golden bytes emitted by the published v1.0.15, v1.0.16, and v1.0.17 Linux
// clients. Keep this independent of the production parser constants so a
// transcription error cannot make the parser and its compatibility fixture
// agree with each other while disagreeing with an installed historical unit.
const publishedV1015ToV1017LinuxServiceUnitGolden = `[Unit]
Description=WebCook Client — local AI traffic visibility and gateway connection
After=network.target

[Service]
ExecStart=/usr/bin/wcf-client --mode org --gateway-url https://gateway.webcook.app --tenant-url http://127.0.0.1:18431 --app-id smoke-new-app --listen localhost:8400 --dashboard 127.0.0.1:8401
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`

// Golden package unit installed by the pre-rebrand Debian and RPM packages.
// Keep these issued bytes independent of the new presentation constants.
const packagedLinuxServiceUnitGolden = `[Unit]
Description=WebCook Client — local AI traffic visibility and gateway connection
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/wcf-client
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=default.target
`

type recordedSystemctl struct {
	calls                [][]string
	failCommand          string
	initialLoadState     string
	initialUnitFileState string
	initialActiveState   string
	initialMainPID       string
	initialInvocationID  string
	initialFragmentPath  string
	fragmentPayload      []byte
	fragmentReadErr      error
	fragmentReads        []string
	verificationLoad     string
	verificationState    string
	verificationMainPID  string
	verificationID       string
	verificationFragment string
}

func (r *recordedSystemctl) run(args ...string) (string, error) {
	copyArgs := append([]string(nil), args...)
	r.calls = append(r.calls, copyArgs)
	command := strings.Join(args, " ")
	if command == r.failCommand {
		return "Failed to connect to bus", errors.New("systemctl --user " + command + " failed: Failed to connect to bus")
	}
	if len(args) > 0 && args[0] == "show" {
		if includesLinuxServiceTestArgument(args, "--property=UnitFileState") {
			loadState := r.initialLoadState
			activeState := r.initialActiveState
			mainPID := r.initialMainPID
			invocationID := r.initialInvocationID
			if loadState == "" {
				loadState = "not-found"
			}
			if activeState == "" {
				activeState = "inactive"
			}
			if activeState == "active" {
				if mainPID == "" {
					mainPID = "101"
				}
				if invocationID == "" {
					invocationID = strings.Repeat("1", linuxServiceInvocationIDSize)
				}
			}
			return "LoadState=" + loadState + "\nUnitFileState=" + r.initialUnitFileState +
				"\nActiveState=" + activeState + "\nMainPID=" + mainPID + "\nInvocationID=" + invocationID +
				"\nFragmentPath=" + r.initialFragmentPath, nil
		}
		loadState := r.verificationLoad
		activeState := r.verificationState
		mainPID := r.verificationMainPID
		invocationID := r.verificationID
		if loadState == "" {
			loadState = "loaded"
		}
		if activeState == "" {
			activeState = "active"
		}
		if mainPID == "" {
			mainPID = "202"
		}
		if invocationID == "" {
			invocationID = strings.Repeat("2", linuxServiceInvocationIDSize)
		}
		return "LoadState=" + loadState + "\nActiveState=" + activeState + "\nMainPID=" + mainPID +
			"\nInvocationID=" + invocationID + "\nFragmentPath=" + r.verificationFragment, nil
	}
	return "", nil
}

func includesLinuxServiceTestArgument(args []string, wanted string) bool {
	for _, arg := range args {
		if arg == wanted {
			return true
		}
	}
	return false
}

func linuxServiceTestDependencies(home, executable string, runner *recordedSystemctl) linuxServiceDependencies {
	if runner.verificationFragment == "" {
		runner.verificationFragment = filepath.Join(home, ".config", "systemd", "user", systemdUnit)
	}
	return linuxServiceDependencies{
		homeDir:    func() (string, error) { return home, nil },
		executable: func() (string, error) { return executable, nil },
		systemctl:  runner.run,
		readUnitFile: func(path string) ([]byte, error) {
			runner.fragmentReads = append(runner.fragmentReads, path)
			if runner.fragmentReadErr != nil {
				return nil, runner.fragmentReadErr
			}
			if path != runner.initialFragmentPath || runner.fragmentPayload == nil {
				return nil, os.ErrNotExist
			}
			return append([]byte(nil), runner.fragmentPayload...), nil
		},
	}
}

func linuxServiceStateShowTestCall() []string {
	return []string{
		"show", "--property=LoadState", "--property=UnitFileState", "--property=ActiveState",
		"--property=MainPID", "--property=InvocationID", "--property=FragmentPath", "--no-pager", systemdUnit,
	}
}

func renderLinuxServiceTestUnit(t *testing.T, executable string) []byte {
	t.Helper()
	rendered, err := renderLinuxServiceUnit(executable)
	if err != nil {
		t.Fatal(err)
	}
	return rendered
}

func renderHistoricalLinuxServiceTestUnit(executable string, arguments ...string) []byte {
	command := executable
	if len(arguments) > 0 {
		command += " " + strings.Join(arguments, " ")
	}
	return []byte(historicalLinuxServicePrefix + command + historicalLinuxServiceSuffix)
}

func linuxServiceTestHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestInstallLinuxServiceWritesPrivateConfigOnlyUnitAndStartsIt(t *testing.T) {
	home := linuxServiceTestHome(t)
	executable := filepath.Join(home, "WCF Client % stable", "wcf-client")
	runner := &recordedSystemctl{}
	cfg := &Config{
		Mode:          "org",
		TenantURL:     "https://gateway.example.test",
		AppID:         "secret-app-id",
		AuthToken:     "secret-auth-token",
		ProxyAddr:     "127.0.0.1:18440",
		DashboardAddr: "127.0.0.1:18441",
		path:          filepath.Join(home, ".wcf", "client-config.json"),
	}

	if err := installLinuxService(cfg, linuxServiceTestDependencies(home, executable, runner)); err != nil {
		t.Fatalf("installLinuxService: %v", err)
	}

	unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	unit := string(raw)
	if !strings.HasPrefix(unit, linuxServiceUnitMarker) {
		t.Fatalf("unit is missing the WCF ownership marker:\n%s", unit)
	}
	wantExec := "ExecStart=" + systemdExecArgument(executable)
	if !strings.Contains(unit, wantExec) {
		t.Fatalf("unit missing escaped executable %q:\n%s", wantExec, unit)
	}
	for _, forbidden := range []string{
		"--mode", "--tenant-url", "--app-id", "--listen", "--dashboard",
		cfg.TenantURL, cfg.AppID, cfg.AuthToken,
	} {
		if strings.Contains(unit, forbidden) {
			t.Errorf("unit exposed runtime configuration %q:\n%s", forbidden, unit)
		}
	}
	for _, hardening := range []string{
		"Wants=network-online.target", "After=network-online.target",
		"UMask=0077",
	} {
		if !strings.Contains(unit, hardening) {
			t.Errorf("unit missing %q", hardening)
		}
	}

	info, err := os.Stat(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("unit mode = %#o, want 0600", got)
	}
	dirInfo, err := os.Stat(filepath.Dir(unitPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("unit directory mode = %#o, want 0700", got)
	}

	configRaw, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatalf("persisted config: %v", err)
	}
	if !strings.Contains(string(configRaw), cfg.AppID) || !strings.Contains(string(configRaw), cfg.AuthToken) {
		t.Fatal("persisted config did not retain enrollment state")
	}
	wantCalls := [][]string{
		linuxServiceStateShowTestCall(),
		{"daemon-reload"},
		{"enable", systemdUnit},
		{"start", systemdUnit},
		{"show", "--property=LoadState", "--property=ActiveState", "--property=MainPID", "--property=InvocationID", "--property=FragmentPath", "--no-pager", systemdUnit},
	}
	if !reflect.DeepEqual(runner.calls, wantCalls) {
		t.Fatalf("systemctl calls = %#v, want %#v", runner.calls, wantCalls)
	}

	matches, err := filepath.Glob(filepath.Join(filepath.Dir(unitPath), ".wcf-service-rollback.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary units remain after publish: %v", matches)
	}
}

func TestInstallLinuxServiceReportsSystemctlFailureAndInactivePostcondition(t *testing.T) {
	for _, test := range []struct {
		name        string
		failCommand string
		activeState string
		mainPID     string
		invocation  string
		fragment    string
		want        string
	}{
		{name: "reload", failCommand: "daemon-reload", want: "Failed to connect to bus"},
		{name: "enable", failCommand: "enable " + systemdUnit, want: "enable"},
		{name: "start", failCommand: "start " + systemdUnit, want: "start"},
		{name: "inactive", activeState: "failed", want: `active state "failed"`},
		{name: "zero pid", mainPID: "0", want: "invalid MainPID"},
		{name: "invalid invocation", invocation: "not-an-invocation", want: "invalid InvocationID"},
		{name: "wrong fragment", fragment: "/usr/lib/systemd/user/wcf-client.service", want: "loaded fragment"},
	} {
		t.Run(test.name, func(t *testing.T) {
			home := linuxServiceTestHome(t)
			runner := &recordedSystemctl{
				failCommand: test.failCommand, verificationState: test.activeState,
				verificationMainPID: test.mainPID, verificationID: test.invocation,
				verificationFragment: test.fragment,
			}
			cfg := &Config{path: filepath.Join(home, ".wcf", "client-config.json")}
			err := installLinuxService(cfg, linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("install error = %v, want diagnostic containing %q", err, test.want)
			}
			unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
			for _, path := range []string{cfg.path, unitPath} {
				if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("failed install retained %s: %v", path, statErr)
				}
			}
		})
	}
}

func TestInstallLinuxServiceRestartsAnAlreadyActiveInvocation(t *testing.T) {
	home := linuxServiceTestHome(t)
	runner := &recordedSystemctl{
		initialLoadState:     "loaded",
		initialUnitFileState: "enabled",
		initialActiveState:   "active",
		initialFragmentPath:  "/usr/lib/systemd/user/" + systemdUnit,
		fragmentPayload:      []byte(packagedLinuxServiceUnitGolden),
	}
	cfg := &Config{AppID: "replacement", path: filepath.Join(home, ".wcf", "client-config.json")}
	if err := installLinuxService(cfg, linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner)); err != nil {
		t.Fatalf("installLinuxService: %v", err)
	}

	wantSequence := [][]string{{"enable", systemdUnit}, {"restart", systemdUnit}}
	for _, wanted := range wantSequence {
		found := false
		for _, call := range runner.calls {
			if reflect.DeepEqual(call, wanted) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("systemctl calls %#v do not include %#v", runner.calls, wanted)
		}
	}
	for _, call := range runner.calls {
		if reflect.DeepEqual(call, []string{"start", systemdUnit}) {
			t.Fatalf("active service was merely started instead of restarted: %#v", runner.calls)
		}
	}
}

func TestInstallLinuxServiceRejectsAStaleActiveInvocation(t *testing.T) {
	home := linuxServiceTestHome(t)
	oldInvocation := strings.Repeat("1", linuxServiceInvocationIDSize)
	runner := &recordedSystemctl{
		initialLoadState:     "loaded",
		initialUnitFileState: "enabled",
		initialActiveState:   "active",
		initialInvocationID:  oldInvocation,
		initialFragmentPath:  "/usr/lib/systemd/user/" + systemdUnit,
		fragmentPayload:      []byte(packagedLinuxServiceUnitGolden),
		verificationID:       oldInvocation,
	}
	cfg := &Config{path: filepath.Join(home, ".wcf", "client-config.json")}
	err := installLinuxService(cfg, linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner))
	if err == nil || !strings.Contains(err.Error(), "retained invocation") {
		t.Fatalf("install error = %v, want stale-invocation failure", err)
	}
	for _, path := range []string{cfg.path, filepath.Join(home, ".config", "systemd", "user", systemdUnit)} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("failed install retained %s: %v", path, statErr)
		}
	}
}

func TestInstallLinuxServiceRejectsUnsafeAncestorBeforeMutation(t *testing.T) {
	for _, testCase := range []struct {
		name      string
		prepare   func(t *testing.T, home string)
		wantError string
	}{
		{
			name: "group writable",
			prepare: func(t *testing.T, home string) {
				t.Helper()
				systemdDir := filepath.Join(home, ".config", "systemd")
				if err := os.MkdirAll(filepath.Join(systemdDir, "user"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(systemdDir, 0o770); err != nil {
					t.Fatal(err)
				}
			},
			wantError: "writable by another user",
		},
		{
			name: "symlink",
			prepare: func(t *testing.T, home string) {
				t.Helper()
				target := t.TempDir()
				if err := os.Symlink(target, filepath.Join(home, ".config")); err != nil {
					t.Fatal(err)
				}
			},
			wantError: "not a real directory",
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			home := linuxServiceTestHome(t)
			testCase.prepare(t, home)
			runner := &recordedSystemctl{}
			configPath := filepath.Join(home, ".wcf", "client-config.json")
			unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
			err := installLinuxService(
				&Config{AppID: "must-not-persist", path: configPath},
				linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner),
			)
			if err == nil || !strings.Contains(err.Error(), testCase.wantError) {
				t.Fatalf("install error = %v, want %q", err, testCase.wantError)
			}
			if len(runner.calls) != 0 {
				t.Fatalf("unsafe path reached systemctl: %#v", runner.calls)
			}
			for _, path := range []string{configPath, unitPath} {
				if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("unsafe path install mutated %s: %v", path, statErr)
				}
			}
		})
	}
}

func TestRemoveLinuxServiceRejectsUnsafeAncestorBeforeSystemctl(t *testing.T) {
	home := linuxServiceTestHome(t)
	unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
		t.Fatal(err)
	}
	managed := renderLinuxServiceTestUnit(t, "/usr/bin/wcf-client")
	if err := os.WriteFile(unitPath, managed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(home, ".config", "systemd"), 0o770); err != nil {
		t.Fatal(err)
	}
	runner := &recordedSystemctl{}
	err := removeLinuxService(linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner))
	if err == nil || !strings.Contains(err.Error(), "writable by another user") {
		t.Fatalf("remove error = %v, want unsafe-ancestor refusal", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("unsafe remove reached systemctl: %#v", runner.calls)
	}
	got, readErr := os.ReadFile(unitPath)
	if readErr != nil || !bytes.Equal(got, managed) {
		t.Fatalf("managed unit changed after unsafe remove: %q, %v", got, readErr)
	}
}

func TestLinuxClientUnitPathRejectsMissingHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "missing-home")
	_, err := linuxClientUnitPath(func() (string, error) { return home, nil })
	if err == nil || !strings.Contains(err.Error(), "home directory does not exist") {
		t.Fatalf("unit path error = %v, want missing-home refusal", err)
	}
	if _, statErr := os.Lstat(home); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unit-path validation created missing home: %v", statErr)
	}
}

func TestLinuxServiceLifecycleRefusesForeignReservedUnit(t *testing.T) {
	for _, operation := range []string{"install", "remove"} {
		t.Run(operation, func(t *testing.T) {
			home := linuxServiceTestHome(t)
			unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
			configPath := filepath.Join(home, ".wcf", "client-config.json")
			if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
				t.Fatal(err)
			}
			foreignUnit := []byte("[Unit]\nDescription=Foreign reserved service\n[Service]\nExecStart=/bin/false\n")
			if err := os.WriteFile(unitPath, foreignUnit, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
				t.Fatal(err)
			}
			oldConfig := []byte(`{"app_id":"preserve"}`)
			if err := os.WriteFile(configPath, oldConfig, 0o600); err != nil {
				t.Fatal(err)
			}
			runner := &recordedSystemctl{}
			deps := linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner)
			var err error
			if operation == "install" {
				err = installLinuxService(&Config{AppID: "replacement", path: configPath}, deps)
			} else {
				err = removeLinuxService(deps)
			}
			if err == nil || !strings.Contains(err.Error(), "foreign reserved unit") {
				t.Fatalf("%s error = %v, want foreign-unit refusal", operation, err)
			}
			if len(runner.calls) != 0 {
				t.Fatalf("%s mutated systemd before refusing foreign unit: %#v", operation, runner.calls)
			}
			gotUnit, readErr := os.ReadFile(unitPath)
			if readErr != nil || !bytes.Equal(gotUnit, foreignUnit) {
				t.Fatalf("foreign unit changed: %q, %v", gotUnit, readErr)
			}
			gotConfig, readErr := os.ReadFile(configPath)
			if readErr != nil || !bytes.Equal(gotConfig, oldConfig) {
				t.Fatalf("config changed before foreign-unit refusal: %q, %v", gotConfig, readErr)
			}
		})
	}
}

func TestLinuxServiceLifecycleRecognizesLegacyUnmarkedUnit(t *testing.T) {
	for _, operation := range []string{"install", "remove"} {
		t.Run(operation, func(t *testing.T) {
			home := linuxServiceTestHome(t)
			unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
			if err := os.MkdirAll(filepath.Dir(unitPath), 0o750); err != nil {
				t.Fatal(err)
			}
			managed := renderLinuxServiceTestUnit(t, "/usr/bin/wcf-client")
			legacy := bytes.TrimPrefix(managed, []byte(linuxServiceUnitMarker))
			if bytes.Equal(legacy, managed) {
				t.Fatal("test unit did not contain ownership marker")
			}
			if err := os.WriteFile(unitPath, legacy, 0o600); err != nil {
				t.Fatal(err)
			}
			runner := &recordedSystemctl{}
			deps := linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner)
			if operation == "install" {
				cfg := &Config{path: filepath.Join(home, ".wcf", "client-config.json")}
				if err := installLinuxService(cfg, deps); err != nil {
					t.Fatalf("install legacy unit: %v", err)
				}
				upgraded, err := os.ReadFile(unitPath)
				if err != nil || !bytes.HasPrefix(upgraded, []byte(linuxServiceUnitMarker)) {
					t.Fatalf("legacy unit was not upgraded to marker: %q, %v", upgraded, err)
				}
			} else {
				if err := removeLinuxService(deps); err != nil {
					t.Fatalf("remove legacy unit: %v", err)
				}
				if _, err := os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("legacy unit remains after removal: %v", err)
				}
			}
		})
	}
}

func TestLinuxServiceLifecycleRecognizesPublishedV1015V1016V1017GoldenUnit(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	for _, operation := range []string{"install", "remove"} {
		t.Run(operation, func(t *testing.T) {
			home := linuxServiceTestHome(t)
			unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
			if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
				t.Fatal(err)
			}
			historical := []byte(publishedV1015ToV1017LinuxServiceUnitGolden)
			if err := os.WriteFile(unitPath, historical, 0o600); err != nil {
				t.Fatal(err)
			}

			runner := &recordedSystemctl{}
			deps := linuxServiceTestDependencies(home, executable, runner)
			if operation == "install" {
				cfg := &Config{path: filepath.Join(home, ".wcf", "client-config.json")}
				if err := installLinuxService(cfg, deps); err != nil {
					t.Fatalf("install published historical unit: %v", err)
				}
				upgraded, err := os.ReadFile(unitPath)
				if err != nil || !bytes.HasPrefix(upgraded, []byte(linuxServiceUnitMarker)) {
					t.Fatalf("historical unit was not migrated to marked template: %q, %v", upgraded, err)
				}
				if bytes.Contains(upgraded, []byte("--tenant-url")) {
					t.Fatalf("migrated unit retained historical inline configuration: %q", upgraded)
				}
				return
			}

			if err := removeLinuxService(deps); err != nil {
				t.Fatalf("remove published historical unit: %v", err)
			}
			if _, err := os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("published historical unit remains after removal: %v", err)
			}
		})
	}
}

func TestPublishedHistoricalLinuxServiceUnitAllowsOptionalFlagsInOrder(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	current := renderLinuxServiceTestUnit(t, executable)
	for _, test := range []struct {
		name      string
		arguments []string
	}{
		{name: "none"},
		{name: "mode", arguments: []string{"--mode", "org"}},
		{name: "sparse ordered", arguments: []string{
			"--gateway-url", "https://gateway.example.test",
			"--app-id", "app-one",
			"--dashboard", "127.0.0.1:8401",
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			unit := renderHistoricalLinuxServiceTestUnit(executable, test.arguments...)
			if !isManagedLinuxServiceUnit(unit, current, executable) {
				t.Fatalf("valid historical unit was not recognized:\n%s", unit)
			}
		})
	}
}

func TestLinuxServiceLifecycleRejectsMaliciousPublishedHistoricalVariants(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	tests := []struct {
		name string
		unit []byte
	}{
		{name: "different executable", unit: renderHistoricalLinuxServiceTestUnit(
			"/opt/foreign/wcf-client", "--mode", "org")},
		{name: "arbitrary command", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--mode", "org", ";", "/bin/false")},
		{name: "standalone systemd separator as value", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--mode", ";", "--gateway-url", "/bin/false")},
		{name: "unknown flag", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--unknown", "value")},
		{name: "reordered flags", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--tenant-url", "https://tenant.example", "--mode", "org")},
		{name: "duplicate flag", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--mode", "org", "--mode", "org")},
		{name: "missing value", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--mode")},
		{name: "extra value", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--mode", "org", "extra")},
		{name: "flag used as value", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--mode", "--tenant-url")},
		{name: "newline directive injection", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--app-id", "safe\nExecStart=/bin/false")},
		{name: "environment expansion", unit: renderHistoricalLinuxServiceTestUnit(
			executable, "--app-id", "$UNTRUSTED")},
		{name: "multiple spaces", unit: []byte(historicalLinuxServicePrefix + executable +
			"  --mode org" + historicalLinuxServiceSuffix)},
		{name: "changed suffix", unit: []byte(historicalLinuxServicePrefix + executable +
			" --mode org" + historicalLinuxServiceSuffix + "Environment=OWNED=1\n")},
	}

	for _, test := range tests {
		for _, operation := range []string{"install", "remove"} {
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				home := linuxServiceTestHome(t)
				unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
				configPath := filepath.Join(home, ".wcf", "client-config.json")
				if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(unitPath, test.unit, 0o600); err != nil {
					t.Fatal(err)
				}
				oldConfig := []byte(`{"app_id":"preserve"}`)
				if err := os.WriteFile(configPath, oldConfig, 0o600); err != nil {
					t.Fatal(err)
				}

				runner := &recordedSystemctl{}
				deps := linuxServiceTestDependencies(home, executable, runner)
				var err error
				if operation == "install" {
					err = installLinuxService(&Config{AppID: "replacement", path: configPath}, deps)
				} else {
					err = removeLinuxService(deps)
				}
				if err == nil || !strings.Contains(err.Error(), "foreign reserved unit") {
					t.Fatalf("%s error = %v, want foreign-unit refusal", operation, err)
				}
				if len(runner.calls) != 0 {
					t.Fatalf("%s reached systemctl for malicious unit: %#v", operation, runner.calls)
				}
				gotUnit, readErr := os.ReadFile(unitPath)
				if readErr != nil || !bytes.Equal(gotUnit, test.unit) {
					t.Fatalf("malicious unit changed: %q, %v", gotUnit, readErr)
				}
				gotConfig, readErr := os.ReadFile(configPath)
				if readErr != nil || !bytes.Equal(gotConfig, oldConfig) {
					t.Fatalf("config changed before malicious-unit refusal: %q, %v", gotConfig, readErr)
				}
			})
		}
	}
}

func TestManagedLinuxServiceUnitRecognitionIsExactForLegacyUnits(t *testing.T) {
	current := renderLinuxServiceTestUnit(t, "/usr/bin/wcf-client")
	legacyCurrent := bytes.TrimPrefix(current, []byte(linuxServiceUnitMarker))
	legacyOther := bytes.TrimPrefix(
		renderLinuxServiceTestUnit(t, "/opt/foreign/wcf-client"),
		[]byte(linuxServiceUnitMarker),
	)
	markedOther := renderLinuxServiceTestUnit(t, "/opt/previous/wcf-client")

	if !isManagedLinuxServiceUnit(legacyCurrent, current, "/usr/bin/wcf-client") {
		t.Fatal("exact preceding unmarked unit was not recognized")
	}
	if isManagedLinuxServiceUnit(legacyOther, current, "/usr/bin/wcf-client") {
		t.Fatal("unmarked unit for a different executable was accepted as owned")
	}
	if !isManagedLinuxServiceUnit(markedOther, current, "/usr/bin/wcf-client") {
		t.Fatal("explicitly marked unit from a previous executable was not recognized")
	}
}

func TestExactKnownNonLocalLinuxServiceUnitRecognition(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	current := renderLinuxServiceTestUnit(t, executable)
	legacyCurrent := bytes.TrimPrefix(current, []byte(linuxServiceUnitMarker))

	for _, test := range []struct {
		name    string
		payload []byte
		want    bool
	}{
		{name: "exact current marked", payload: current, want: true},
		{name: "exact current unmarked", payload: legacyCurrent, want: true},
		{name: "exact packaged", payload: []byte(packagedLinuxServiceUnitGolden), want: true},
		{name: "published v1.0.15 through v1.0.17", payload: []byte(publishedV1015ToV1017LinuxServiceUnitGolden), want: true},
		{name: "marked prefix with foreign tail", payload: append(append([]byte(nil), current...), []byte("Environment=FOREIGN=1\n")...)},
		{name: "packaged different executable", payload: bytes.ReplaceAll(
			[]byte(packagedLinuxServiceUnitGolden), []byte(executable), []byte("/bin/false"))},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := isExactKnownNonLocalLinuxServiceUnit(test.payload, current, executable); got != test.want {
				t.Fatalf("recognition = %v, want %v for payload:\n%s", got, test.want, test.payload)
			}
		})
	}
}

func TestLinuxServiceLifecycleRecognizesExactPackagedNonLocalUnit(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	const fragmentPath = "/usr/lib/systemd/user/wcf-client.service"
	for _, operation := range []string{"install", "remove"} {
		t.Run(operation, func(t *testing.T) {
			home := linuxServiceTestHome(t)
			runner := &recordedSystemctl{
				initialLoadState:     "loaded",
				initialUnitFileState: "disabled",
				initialActiveState:   "inactive",
				initialFragmentPath:  fragmentPath,
				fragmentPayload:      []byte(packagedLinuxServiceUnitGolden),
			}
			deps := linuxServiceTestDependencies(home, executable, runner)
			unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)

			if operation == "install" {
				cfg := &Config{path: filepath.Join(home, ".wcf", "client-config.json")}
				if err := installLinuxService(cfg, deps); err != nil {
					t.Fatalf("install over exact packaged unit: %v", err)
				}
				upgraded, err := os.ReadFile(unitPath)
				if err != nil || !bytes.HasPrefix(upgraded, []byte(linuxServiceUnitMarker)) {
					t.Fatalf("packaged unit was not shadowed by managed user unit: %q, %v", upgraded, err)
				}
			} else {
				if err := removeLinuxService(deps); err != nil {
					t.Fatalf("remove exact packaged unit: %v", err)
				}
				if _, err := os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("remove created or retained a user unit: %v", err)
				}
			}
			if !reflect.DeepEqual(runner.fragmentReads, []string{fragmentPath}) {
				t.Fatalf("fragment reads = %#v, want only %s", runner.fragmentReads, fragmentPath)
			}
		})
	}
}

func TestLinuxServiceLifecycleRejectsForeignNonLocalUnitBeforeMutation(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	const trustedPath = "/usr/lib/systemd/user/wcf-client.service"
	for _, test := range []struct {
		name      string
		fragment  string
		payload   []byte
		wantError string
		wantReads []string
	}{
		{
			name: "foreign path", fragment: "/opt/foreign/wcf-client.service",
			payload: []byte(packagedLinuxServiceUnitGolden), wantError: "foreign fragment path",
		},
		{
			name: "foreign contents", fragment: trustedPath,
			payload:   bytes.ReplaceAll([]byte(packagedLinuxServiceUnitGolden), []byte(executable), []byte("/bin/false")),
			wantError: "foreign fragment contents", wantReads: []string{trustedPath},
		},
	} {
		for _, operation := range []string{"install", "remove"} {
			t.Run(test.name+"/"+operation, func(t *testing.T) {
				home := linuxServiceTestHome(t)
				runner := &recordedSystemctl{
					initialLoadState:     "loaded",
					initialUnitFileState: "disabled",
					initialActiveState:   "inactive",
					initialFragmentPath:  test.fragment,
					fragmentPayload:      test.payload,
				}
				deps := linuxServiceTestDependencies(home, executable, runner)
				configPath := filepath.Join(home, ".wcf", "client-config.json")
				unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
				var err error
				if operation == "install" {
					err = installLinuxService(&Config{AppID: "must-not-persist", path: configPath}, deps)
				} else {
					err = removeLinuxService(deps)
				}
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("%s error = %v, want %q", operation, err, test.wantError)
				}
				if !reflect.DeepEqual(runner.calls, [][]string{linuxServiceStateShowTestCall()}) {
					t.Fatalf("%s systemctl calls = %#v; foreign unit reached mutation", operation, runner.calls)
				}
				if !reflect.DeepEqual(runner.fragmentReads, test.wantReads) {
					t.Fatalf("fragment reads = %#v, want %#v", runner.fragmentReads, test.wantReads)
				}
				for _, path := range []string{configPath, unitPath} {
					if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
						t.Fatalf("%s mutated %s before refusal: %v", operation, path, statErr)
					}
				}
			})
		}
	}
}

func TestInstallLinuxServiceRollbackRestoresExistingFilesAndServiceState(t *testing.T) {
	home := linuxServiceTestHome(t)
	configPath := filepath.Join(home, ".wcf", "client-config.json")
	unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o750); err != nil {
		t.Fatal(err)
	}
	// Creation modes are filtered by umask; establish the exact fixture modes.
	if err := os.Chmod(filepath.Dir(unitPath), 0o750); err != nil {
		t.Fatal(err)
	}
	oldConfig := []byte(`{"app_id":"previous"}`)
	oldUnit := renderLinuxServiceTestUnit(t, "/opt/wcf-client-previous")
	if err := os.WriteFile(configPath, oldConfig, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(configPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath, oldUnit, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unitPath, 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &recordedSystemctl{
		initialLoadState:     "loaded",
		initialUnitFileState: "enabled",
		initialActiveState:   "active",
		verificationState:    "failed",
	}
	cfg := &Config{AppID: "replacement", path: configPath}
	err := installLinuxService(cfg, linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner))
	if err == nil || !strings.Contains(err.Error(), `active state "failed"`) {
		t.Fatalf("install error = %v", err)
	}
	for path, want := range map[string][]byte{configPath: oldConfig, unitPath: oldUnit} {
		got, readErr := os.ReadFile(path)
		if readErr != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("restored %s = %q, %v; want %q", path, got, readErr, want)
		}
	}
	for path, wantMode := range map[string]os.FileMode{configPath: 0o640, unitPath: 0o644} {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatalf("stat restored %s: %v", path, statErr)
		}
		if info.Mode().Perm() != wantMode {
			t.Fatalf("restored %s mode = %#o, want %#o", path, info.Mode().Perm(), wantMode)
		}
	}
	unitDirInfo, err := os.Stat(filepath.Dir(unitPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := unitDirInfo.Mode().Perm(); got != 0o750 {
		t.Fatalf("restored unit directory mode = %#o, want 0750", got)
	}
	wantTail := [][]string{
		{"disable", "--now", systemdUnit},
		{"daemon-reload"},
		{"enable", systemdUnit},
		{"start", systemdUnit},
	}
	if len(runner.calls) < len(wantTail) || !reflect.DeepEqual(runner.calls[len(runner.calls)-len(wantTail):], wantTail) {
		t.Fatalf("rollback systemctl calls = %#v, want tail %#v", runner.calls, wantTail)
	}
}

func TestRemoveLinuxServiceStopsBeforeDeletingAndIsIdempotent(t *testing.T) {
	home := linuxServiceTestHome(t)
	unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath, renderLinuxServiceTestUnit(t, "/usr/bin/wcf-client"), 0o600); err != nil {
		t.Fatal(err)
	}

	failing := &recordedSystemctl{failCommand: "disable --now " + systemdUnit}
	err := removeLinuxService(linuxServiceTestDependencies(home, "/usr/bin/wcf-client", failing))
	if err == nil || !strings.Contains(err.Error(), "stop and disable") {
		t.Fatalf("remove error = %v", err)
	}
	if _, err := os.Stat(unitPath); err != nil {
		t.Fatalf("unit was deleted after failed stop: %v", err)
	}

	runner := &recordedSystemctl{}
	deps := linuxServiceTestDependencies(home, "/usr/bin/wcf-client", runner)
	if err := removeLinuxService(deps); err != nil {
		t.Fatalf("removeLinuxService: %v", err)
	}
	if _, err := os.Stat(unitPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unit still exists after removal: %v", err)
	}
	if err := removeLinuxService(deps); err != nil {
		t.Fatalf("idempotent removeLinuxService: %v", err)
	}
	wantCalls := [][]string{
		{"disable", "--now", systemdUnit}, {"daemon-reload"},
		linuxServiceStateShowTestCall(),
	}
	if !reflect.DeepEqual(runner.calls, wantCalls) {
		t.Fatalf("systemctl calls = %#v, want %#v", runner.calls, wantCalls)
	}
}

func TestSystemdExecArgumentEscapesSpecifierWhitespaceAndControlCharacters(t *testing.T) {
	got := systemdExecArgument("/opt/WCF $Client/%i/wcf-client\n")
	want := `"/opt/WCF $$Client/%%i/wcf-client\n"`
	if got != want {
		t.Fatalf("systemdExecArgument = %q, want %q", got, want)
	}
}

func TestWriteLinuxServiceUnitAtomicReplacesMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(dir, systemdUnit)
	if err := os.WriteFile(unitPath, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeLinuxServiceUnitAtomic(unitPath, []byte("new")); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "new" {
		t.Fatalf("unit contents = %q", raw)
	}
	info, err := os.Stat(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("unit mode = %#o, want 0600", got)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o750 {
		t.Fatalf("unit directory mode = %#o, want preserved 0750", got)
	}
}

func TestWriteLinuxServiceUnitAtomicRejectsWritableUnitDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(dir, systemdUnit)
	oldUnit := []byte("foreign")
	if err := os.WriteFile(unitPath, oldUnit, 0o600); err != nil {
		t.Fatal(err)
	}
	err := writeLinuxServiceUnitAtomic(unitPath, []byte("replacement"))
	if err == nil || !strings.Contains(err.Error(), "writable by another user") {
		t.Fatalf("write error = %v, want unsafe-directory refusal", err)
	}
	got, readErr := os.ReadFile(unitPath)
	if readErr != nil || !bytes.Equal(got, oldUnit) {
		t.Fatalf("unit changed after unsafe-directory refusal: %q, %v", got, readErr)
	}
}

// Exact user-unit template issued immediately before the rebrand. Unlike the
// package unit, the user-unit generator always quoted the executable argument.
const preRebrandLinuxUserServiceGolden = `[Unit]
Description=WebCook Client — local AI traffic visibility and gateway connection
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart="/usr/bin/wcf-client"
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=default.target
`

func TestLinuxServiceRebrandMigratesAndRemovesIssuedUnits(t *testing.T) {
	for _, presentation := range []string{"old marked", "old unmarked"} {
		for _, operation := range []string{"install", "remove"} {
			t.Run(presentation+"/"+operation, func(t *testing.T) {
				home := linuxServiceTestHome(t)
				unitPath := filepath.Join(home, ".config", "systemd", "user", systemdUnit)
				if err := os.MkdirAll(filepath.Dir(unitPath), 0o750); err != nil {
					t.Fatal(err)
				}
				payload := []byte(preRebrandLinuxUserServiceGolden)
				if presentation == "old marked" {
					payload = append([]byte(linuxServiceUnitMarker), payload...)
				}
				if err := os.WriteFile(unitPath, payload, 0o600); err != nil {
					t.Fatal(err)
				}
				deps := linuxServiceTestDependencies(home, "/usr/bin/wcf-client", &recordedSystemctl{})
				if operation == "install" {
					cfg := &Config{path: filepath.Join(home, ".wcf", "client-config.json")}
					if err := installLinuxService(cfg, deps); err != nil {
						t.Fatal(err)
					}
					got, err := os.ReadFile(unitPath)
					if err != nil || !bytes.Equal(got, renderLinuxServiceTestUnit(t, "/usr/bin/wcf-client")) {
						t.Fatalf("issued unit was not upgraded to the current exact template: %q, %v", got, err)
					}
				} else {
					if err := removeLinuxService(deps); err != nil {
						t.Fatal(err)
					}
					if _, err := os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("issued unit remains: %v", err)
					}
				}
			})
		}
	}
}

func TestLinuxServiceRebrandNonLocalVariantsRemainExact(t *testing.T) {
	const executable = "/usr/bin/wcf-client"
	current := renderLinuxServiceTestUnit(t, executable)
	for _, payload := range [][]byte{
		[]byte(packagedLinuxServiceUnitGolden),
		[]byte(preRebrandLinuxUserServiceGolden),
		append([]byte(linuxServiceUnitMarker), []byte(preRebrandLinuxUserServiceGolden)...),
		bytes.TrimPrefix(current, []byte(linuxServiceUnitMarker)), current,
	} {
		if !isExactKnownNonLocalLinuxServiceUnit(payload, current, executable) {
			t.Fatalf("issued unit was refused: %s", payload)
		}
		for _, foreign := range [][]byte{
			bytes.ReplaceAll(payload, []byte(executable), []byte("/bin/false")),
			append(append([]byte(nil), payload...), []byte("Environment=FOREIGN=1\n")...),
		} {
			if isExactKnownNonLocalLinuxServiceUnit(foreign, current, executable) {
				t.Fatalf("foreign unit was accepted: %s", foreign)
			}
		}
	}
}
