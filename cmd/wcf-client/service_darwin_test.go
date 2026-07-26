//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeDarwinLaunchctlExitError struct {
	code int
	text string
}

func (e fakeDarwinLaunchctlExitError) Error() string { return e.text }
func (e fakeDarwinLaunchctlExitError) ExitCode() int { return e.code }

type fakeDarwinLaunchctl struct {
	loaded                      bool
	running                     bool
	path                        string
	program                     string
	pid                         int
	calls                       []string
	failOnce                    map[string]error
	profileLockHeld             func() bool
	bootstrapWhileProfileLocked bool
	kickstartInvoked            bool
	startupPrintsRemaining      int
	shutdownPrintsRemaining     int
	shutdownStarted             bool
	bootoutErrorUnloads         bool
}

func (f *fakeDarwinLaunchctl) run(args ...string) (string, error) {
	call := strings.Join(args, " ")
	f.calls = append(f.calls, call)
	if err := f.failOnce[args[0]]; err != nil {
		delete(f.failOnce, args[0])
		if args[0] == "bootout" && f.bootoutErrorUnloads {
			f.loaded = false
			f.running = false
			f.path = ""
			f.program = ""
		}
		return "injected " + args[0] + " failure", err
	}
	switch args[0] {
	case "print":
		if !f.loaded {
			return "Bad request.\nCould not find service \"" + launchAgentLabel + "\" in domain for user gui: 501", fakeDarwinLaunchctlExitError{code: 113, text: "not found"}
		}
		if !f.running && f.startupPrintsRemaining > 0 {
			f.startupPrintsRemaining--
			if f.startupPrintsRemaining == 0 {
				f.running = true
				f.pid++
			}
		}
		if f.shutdownStarted && f.shutdownPrintsRemaining > 0 {
			f.shutdownPrintsRemaining--
			if f.shutdownPrintsRemaining == 0 {
				f.loaded = false
				f.running = false
				f.path = ""
				f.program = ""
				return "Could not find service \"" + launchAgentLabel + "\"", fakeDarwinLaunchctlExitError{code: 113, text: "not found"}
			}
		}
		state := "waiting"
		pid := 0
		if f.running {
			state = "running"
			pid = f.pid
		}
		return fmt.Sprintf("path = %s\nstate = %s\nprogram = %s\npid = %d\n", f.path, state, f.program, pid), nil
	case "bootstrap":
		if f.loaded {
			return "service already loaded", fakeDarwinLaunchctlExitError{code: 5, text: "already loaded"}
		}
		if f.profileLockHeld != nil && f.profileLockHeld() {
			f.bootstrapWhileProfileLocked = true
			return "profile lock is still held", fakeDarwinLaunchctlExitError{code: 1, text: "profile lock is still held"}
		}
		payload, err := os.ReadFile(args[2])
		if err != nil {
			return "", err
		}
		root, err := decodeDarwinPlist(payload)
		if err != nil {
			return "", err
		}
		arguments := root.dict["ProgramArguments"].array
		if len(arguments) == 0 {
			return "", errors.New("plist has no program")
		}
		f.loaded = true
		f.running = false
		f.path = args[2]
		f.program = arguments[0].text
		if f.startupPrintsRemaining == 0 {
			f.running = true
			f.pid++
		}
		return "", nil
	case "kickstart":
		f.kickstartInvoked = true
		return "", errors.New("RunAtLoad service must not be forcibly restarted")
	case "bootout":
		if !f.loaded {
			return "Could not find service \"" + launchAgentLabel + "\"", fakeDarwinLaunchctlExitError{code: 113, text: "not found"}
		}
		if f.shutdownPrintsRemaining > 0 {
			f.running = false
			f.shutdownStarted = true
			return "", nil
		}
		f.loaded = false
		f.running = false
		f.path = ""
		f.program = ""
		return "", nil
	default:
		return "", fmt.Errorf("unexpected launchctl command %q", call)
	}
}

func newDarwinServiceTestFixture(t *testing.T) (string, string, *Config, darwinServiceDependencies, *fakeDarwinLaunchctl) {
	t.Helper()
	home := t.TempDir()
	executable := filepath.Join(home, "wcf-client")
	if err := os.WriteFile(executable, []byte("test executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Mode: "org", TenantURL: "https://tenant.example", AppID: "app-secret-id",
		AuthToken: "secret-auth-token", RefreshToken: "secret-refresh-token", Email: "qa@example.com",
		ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401",
		path: filepath.Join(home, ".wcf", "client-config.json"),
	}
	profileLocked := false
	fake := &fakeDarwinLaunchctl{
		pid:             1000,
		failOnce:        make(map[string]error),
		profileLockHeld: func() bool { return profileLocked },
	}
	deps := darwinServiceDependencies{
		homeDir:    func() (string, error) { return home, nil },
		executable: func() (string, error) { return executable, nil },
		uid:        os.Getuid,
		launchctl:  fake.run,
		instanceLock: func(string) (func(), error) {
			if profileLocked {
				return nil, errClientInstanceRunning
			}
			profileLocked = true
			return func() { profileLocked = false }, nil
		},
	}
	return home, executable, cfg, deps, fake
}

func TestDarwinInstallReleasesProfileLockBeforeLaunchingAgent(t *testing.T) {
	_, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	if fake.bootstrapWhileProfileLocked {
		t.Fatal("installer held the client profile lock while launchd bootstrapped the client")
	}
}

func TestDarwinInstallWaitsForRunAtLoadLaunchAgentWithoutKickstart(t *testing.T) {
	_, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	fake.startupPrintsRemaining = 25
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	if fake.kickstartInvoked {
		t.Fatal("installer forcibly restarted the RunAtLoad LaunchAgent")
	}
	prints := 0
	for _, call := range fake.calls {
		if strings.HasPrefix(call, "print ") {
			prints++
		}
	}
	if prints != 26 {
		t.Fatalf("launchctl print calls = %d, want 26 including the initial absent-service inspection", prints)
	}
}

func TestDarwinLaunchAgentContainsNoRuntimeConfiguration(t *testing.T) {
	home, executable, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}

	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	payload, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		cfg.TenantURL, cfg.AppID, cfg.AuthToken, cfg.RefreshToken,
		"--tenant-url", "--app-id", "--mode", "--gateway-url", "--listen", "--dashboard",
	} {
		if strings.Contains(string(payload), forbidden) {
			t.Errorf("LaunchAgent plist contains forbidden runtime configuration %q", forbidden)
		}
	}
	if !strings.Contains(string(payload), darwinLaunchAgentManagedMarker) ||
		!strings.Contains(string(payload), "<key>WCF_BACKGROUND_SERVICE</key><string>1</string>") ||
		!strings.Contains(string(payload), "<key>Umask</key>") {
		t.Fatalf("LaunchAgent is missing ownership, background, or private-umask metadata:\n%s", payload)
	}
	info, err := os.Lstat(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("plist mode = %o, want 600", info.Mode().Perm())
	}
	program, owned := ownedDarwinLaunchAgent(payload, filepath.Join(home, ".wcf", "logs"))
	if !owned || program != executable {
		t.Fatalf("rendered plist ownership = (%q, %v), want (%q, true)", program, owned, executable)
	}

	configPayload, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted ConfigSnapshot
	if err := json.Unmarshal(configPayload, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.TenantURL != cfg.TenantURL || persisted.AppID != cfg.AppID ||
		persisted.AuthToken != cfg.AuthToken || persisted.RefreshToken != cfg.RefreshToken {
		t.Fatalf("service installation did not preserve complete private configuration: %+v", persisted)
	}

	domain, target := darwinLaunchctlTargets(os.Getuid())
	wantCalls := []string{
		"print " + target,
		"bootstrap " + domain + " " + plistPath,
		"print " + target,
	}
	if !reflect.DeepEqual(fake.calls, wantCalls) {
		t.Fatalf("launchctl calls = %#v, want %#v", fake.calls, wantCalls)
	}
	for _, call := range fake.calls {
		if strings.Contains(call, " load") || strings.Contains(call, " unload") {
			t.Fatalf("legacy launchctl command used: %q", call)
		}
	}
}

func TestDarwinLaunchAgentOwnershipRejectsExtendedOrDuplicatePlists(t *testing.T) {
	home, executable, _, _, _ := newDarwinServiceTestFixture(t)
	logDir := filepath.Join(home, ".wcf", "logs")
	payload, err := renderDarwinLaunchAgent(executable, logDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, mutation := range []struct {
		name    string
		payload []byte
	}{
		{name: "trailing root", payload: append(append([]byte{}, payload...), []byte("<dict></dict>")...)},
		{name: "duplicate label", payload: []byte(strings.Replace(string(payload), "<key>Label</key>", "<key>Label</key><string>foreign</string><key>Label</key>", 1))},
		{name: "extra argument", payload: []byte(strings.Replace(string(payload), "</array>", "<string>--tenant-url</string></array>", 1))},
	} {
		t.Run(mutation.name, func(t *testing.T) {
			if _, owned := ownedDarwinLaunchAgent(mutation.payload, logDir); owned {
				t.Fatal("malformed or extended plist was accepted as WCF-owned")
			}
		})
	}
}

func TestDarwinInstallMigratesLegacyArgumentsAndRestartsLoadedAgent(t *testing.T) {
	home, executable, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := prepareDarwinServiceDirectories(home, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	logDir := filepath.Join(home, ".wcf", "logs")
	legacy := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array>
<string>%s</string><string>--tenant-url</string><string>https://stale.example</string>
<string>--app-id</string><string>stale-app-secret</string>
<string>--mode</string><string>org</string>
<string>--listen</string><string>127.0.0.1:8400</string>
<string>--dashboard</string><string>127.0.0.1:8401</string>
</array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>StandardOutPath</key><string>%s</string>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>`, launchAgentLabel, executable,
		filepath.Join(logDir, "wcf-client.log"), filepath.Join(logDir, "wcf-client.err"))
	if err := os.WriteFile(plistPath, []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, owned := ownedDarwinLaunchAgent([]byte(legacy), logDir); !owned {
		t.Fatal("test fixture does not match the historical WCF LaunchAgent schema")
	}
	fake.loaded = true
	fake.running = true
	fake.path = plistPath
	fake.program = executable

	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "stale.example") || strings.Contains(string(payload), "stale-app-secret") || strings.Contains(string(payload), "--tenant-url") {
		t.Fatalf("legacy enrollment arguments survived migration:\n%s", payload)
	}
	if !fake.loaded || !fake.running || fake.program != executable {
		t.Fatalf("replacement LaunchAgent state = loaded:%v running:%v program:%q", fake.loaded, fake.running, fake.program)
	}

	_, target := darwinLaunchctlTargets(os.Getuid())
	wantSequence := []string{"print " + target, "print " + target, "bootout " + target, "print " + target}
	if len(fake.calls) < len(wantSequence) || !reflect.DeepEqual(fake.calls[:len(wantSequence)], wantSequence) {
		t.Fatalf("replacement did not inspect and conclusively boot out the old agent: %#v", fake.calls)
	}
}

func TestDarwinInstallPreservesTokenRotatedAfterHelperLoad(t *testing.T) {
	_, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	// The package helper loaded A while the old LaunchAgent was still alive.
	// Its final refresh commits B as it releases the instance lock after bootout.
	stale := cfg.Snapshot()
	stale.AuthToken = "spent-token-a"
	stale.RefreshToken = "spent-refresh-a"
	cfg.Restore(stale)
	deps.instanceLock = func(string) (func(), error) {
		latest, err := loadConfigFromPathForDarwinTest(cfg.path)
		if err != nil {
			return nil, err
		}
		latest.SetAuth("rotated-token-b", "rotated-refresh-b", "qa@example.com")
		if err := latest.Save(); err != nil {
			return nil, err
		}
		return func() {}, nil
	}
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted ConfigSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if persisted.AuthToken != "rotated-token-b" || persisted.RefreshToken != "rotated-refresh-b" {
		t.Fatalf("service repair overwrote the final rotated credentials: %+v", persisted)
	}
	if !fake.loaded || !fake.running {
		t.Fatal("service repair did not restart the authenticated LaunchAgent")
	}
}

func loadConfigFromPathForDarwinTest(path string) (*Config, error) {
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{path: path}
	if err := json.Unmarshal(payload, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func TestDarwinInstallLockFailureRestartsPriorServiceWithoutFileMutation(t *testing.T) {
	home, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	configBefore, _ := os.ReadFile(cfg.path)
	plistBefore, _ := os.ReadFile(plistPath)
	deps.instanceLock = func(string) (func(), error) {
		return nil, errors.New("injected profile lock failure")
	}
	if err := installDarwinService(cfg, deps); err == nil || !strings.Contains(err.Error(), "profile lock") {
		t.Fatalf("lock failure = %v", err)
	}
	configAfter, _ := os.ReadFile(cfg.path)
	plistAfter, _ := os.ReadFile(plistPath)
	if !reflect.DeepEqual(configAfter, configBefore) || !reflect.DeepEqual(plistAfter, plistBefore) {
		t.Fatal("profile-lock failure mutated current config or plist")
	}
	if !fake.loaded || !fake.running {
		t.Fatal("profile-lock failure did not restore the prior LaunchAgent")
	}
}

func TestDarwinPackagedCommandSymlinkContract(t *testing.T) {
	if !validDarwinPackagedCommandSymlink(darwinPackagedCommandLink, darwinPackagedExecutable, 0) {
		t.Fatal("documented packaged command symlink was rejected")
	}
	for _, invalid := range []struct {
		path, target string
		uid          int
	}{
		{path: "/tmp/wcf-client", target: darwinPackagedExecutable, uid: 0},
		{path: darwinPackagedCommandLink, target: "/tmp/wcf-client", uid: 0},
		{path: darwinPackagedCommandLink, target: darwinPackagedExecutable, uid: os.Getuid()},
	} {
		if invalid.uid == 0 && os.Getuid() == 0 {
			continue
		}
		if validDarwinPackagedCommandSymlink(invalid.path, invalid.target, invalid.uid) {
			t.Fatalf("unsafe packaged command symlink accepted: %+v", invalid)
		}
	}
}

func TestDarwinInstallRollsBackConfigPlistAndRuntimeOnBootstrapFailure(t *testing.T) {
	home, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	configBefore, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	plistBefore, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg.SetTenantURL("https://replacement.example")
	cfg.SetAppID("replacement-app")
	cfg.SetAuth("replacement-token", "replacement-refresh", "new@example.com")
	fake.failOnce["bootstrap"] = fakeDarwinLaunchctlExitError{code: 1, text: "injected bootstrap failure"}
	if err := installDarwinService(cfg, deps); err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Fatalf("install error = %v, want checked bootstrap failure", err)
	}

	configAfter, err := os.ReadFile(cfg.path)
	if err != nil {
		t.Fatal(err)
	}
	plistAfter, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(configAfter, configBefore) {
		t.Fatalf("configuration was not rolled back\nbefore: %s\nafter: %s", configBefore, configAfter)
	}
	if !reflect.DeepEqual(plistAfter, plistBefore) {
		t.Fatalf("plist was not rolled back\nbefore: %s\nafter: %s", plistBefore, plistAfter)
	}
	if !fake.loaded || !fake.running {
		t.Fatalf("prior LaunchAgent runtime was not restored: %+v", fake)
	}
}

func TestDarwinInstallRefusesForeignAndSymlinkPlists(t *testing.T) {
	for _, test := range []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{
			name: "foreign",
			setup: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("foreign plist"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, path string) {
				t.Helper()
				target := filepath.Join(filepath.Dir(path), "foreign-target")
				if err := os.WriteFile(target, []byte("do not replace"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			home, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
			launchAgents := filepath.Join(home, "Library", "LaunchAgents")
			if err := os.MkdirAll(launchAgents, 0o700); err != nil {
				t.Fatal(err)
			}
			plistPath := filepath.Join(launchAgents, launchAgentLabel+".plist")
			test.setup(t, plistPath)
			if err := installDarwinService(cfg, deps); err == nil {
				t.Fatal("install unexpectedly replaced an unowned plist")
			}
			if len(fake.calls) != 0 {
				t.Fatalf("launchctl was invoked before plist ownership was established: %#v", fake.calls)
			}
		})
	}
}

func TestDarwinRemovePreservesPlistWhenBootoutFailsAndIsIdempotent(t *testing.T) {
	home, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	fake.failOnce["bootout"] = fakeDarwinLaunchctlExitError{code: 1, text: "injected bootout failure"}
	if err := removeDarwinService(deps); err == nil || !strings.Contains(err.Error(), "bootout") {
		t.Fatalf("remove error = %v, want checked bootout failure", err)
	}
	if _, err := os.Lstat(plistPath); err != nil {
		t.Fatalf("plist was removed while the service may still be running: %v", err)
	}
	if !fake.loaded {
		t.Fatal("fake service unexpectedly stopped after failed bootout")
	}

	if err := removeDarwinService(deps); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(plistPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist still exists after successful removal: %v", err)
	}
	if err := removeDarwinService(deps); err != nil {
		t.Fatalf("idempotent removal failed: %v", err)
	}
}

func TestDarwinRemoveAcceptsBootoutErrorAfterOwnedServiceDisappears(t *testing.T) {
	home, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	fake.bootoutErrorUnloads = true
	fake.failOnce["bootout"] = fakeDarwinLaunchctlExitError{code: 5, text: "transient bootout result"}
	if err := removeDarwinService(deps); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(plistPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist still exists after conclusively stopped service: %v", err)
	}
}

func TestDarwinRemoveWaitsForOwnedServiceToDisappearAfterBootout(t *testing.T) {
	home, _, cfg, deps, fake := newDarwinServiceTestFixture(t)
	if err := installDarwinService(cfg, deps); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	fake.shutdownPrintsRemaining = 5
	if err := removeDarwinService(deps); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(plistPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plist still exists after delayed launchd removal: %v", err)
	}
}

func TestDarwinBackgroundMarkerDisablesAllBrowserAutolaunch(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	if !runningAsBackgroundService() {
		t.Fatal("LaunchAgent marker was not detected")
	}
	if browserAutolaunchAllowed() {
		t.Fatal("background LaunchAgent was allowed to open the setup or existing-instance dashboard")
	}

	t.Setenv(darwinBackgroundServiceEnvironment, "")
	if runningAsBackgroundService() {
		t.Fatal("interactive process was misidentified as a LaunchAgent")
	}
	if !browserAutolaunchAllowed() {
		t.Fatal("interactive process unexpectedly lost browser autolaunch")
	}
}

func TestDarwinBackgroundMarkerSuppressesInstanceLockCollisionUI(t *testing.T) {
	t.Setenv(darwinBackgroundServiceEnvironment, "1")
	opened := false
	openedDashboard := openExistingDashboardIfAllowed("127.0.0.1:8401", func(string) error {
		opened = true
		return nil
	})
	if openedDashboard || opened {
		t.Fatal("instance-lock collision attempted to open UI from a LaunchAgent process")
	}
}
