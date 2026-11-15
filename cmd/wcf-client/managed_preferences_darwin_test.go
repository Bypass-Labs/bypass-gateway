//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func darwinManagedTestXML(entries string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>` + entries + `</dict></plist>`)
}

func writeDarwinManagedTestFile(t *testing.T, payload []byte, mode os.FileMode) darwinManagedPreferencesDependencies {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "Managed Preferences")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "ai.webcook.wcf-client.plist")
	if err := os.WriteFile(path, payload, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(directory, 0o700) })
	return darwinManagedPreferencesDependencies{
		path:          path,
		expectedUID:   uint32(os.Getuid()),
		probeACL:      func(context.Context, string) (bool, error) { return false, nil },
		probeWritable: func(string, unix.Stat_t) (bool, error) { return false, nil },
		runCommand:    runDarwinManagedCommand,
		timeout:       darwinManagedPlistTimeout,
	}
}

func TestDarwinManagedPreferencesApplyValidXML(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example/</string>`+
			`<key>AppID</key><string>managed-app</string>`+
			`<key>UpdateCheck</key><false/>`,
	), 0o640)
	cfg := &Config{DeviceID: "preserved-device"}

	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		t.Fatal(err)
	}
	snapshot := cfg.Snapshot()
	if snapshot.TenantURL != "https://managed.example" || snapshot.AppID != "managed-app" {
		t.Fatal("valid managed enrollment identifiers were not applied")
	}
	if !snapshot.UpdateCheckDisabled {
		t.Fatal("managed UpdateCheck=false did not disable update checks")
	}
	if snapshot.DeviceID != "preserved-device" || snapshot.Mode != "" {
		t.Fatal("managed defaults changed unrelated client state")
	}
}

func TestDarwinManagedPreferencesClientDefaultsUseOnlyAuthenticatedBroker(t *testing.T) {
	deps := defaultDarwinManagedPreferencesDependencies
	if deps.fetch == nil || deps.timeout != darwinManagedDefaultsClientIOTimeout {
		t.Fatal("default managed-preferences client is not configured for the bounded broker")
	}
	if deps.path != "" || deps.probeACL != nil || deps.probeWritable != nil ||
		deps.runCommand != nil || deps.requireExactRootProtection {
		t.Fatal("default unprivileged client retained a direct managed-plist read path")
	}

	provider, ok := newDarwinManagedPreferencesDiskProvider().(*darwinManagedPreferencesDiskProvider)
	if !ok || provider == nil {
		t.Fatal("root broker did not construct its managed-preferences disk provider")
	}
	rootDeps := provider.dependencies
	if rootDeps.fetch != nil || rootDeps.path != darwinManagedPreferencesPath ||
		rootDeps.expectedUID != 0 || rootDeps.expectedGID != 0 ||
		!rootDeps.requireExactRootProtection || rootDeps.probeACL == nil ||
		rootDeps.probeWritable != nil || rootDeps.runCommand == nil || rootDeps.timeout <= 0 {
		t.Fatalf("root managed-preferences provider is not fail-closed: %+v", rootDeps)
	}
}

func TestDarwinManagedPreferencesFetchedDefaultsApplyAtomically(t *testing.T) {
	called := false
	deps := darwinManagedPreferencesDependencies{
		timeout: time.Second,
		fetch: func(ctx context.Context) (darwinManagedPreferences, bool, error) {
			called = true
			if _, ok := ctx.Deadline(); !ok {
				t.Fatal("managed-preferences fetch did not receive a deadline")
			}
			return darwinManagedPreferences{
				tenantURL: "https://managed.example", appID: "managed-app",
				updateCheck: darwinManagedUpdateCheckDisable,
			}, true, nil
		},
	}
	cfg := &Config{DeviceID: "preserved-device"}
	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		t.Fatal(err)
	}
	snapshot := cfg.Snapshot()
	if !called || snapshot.TenantURL != "https://managed.example" ||
		snapshot.AppID != "managed-app" || !snapshot.UpdateCheckDisabled ||
		snapshot.DeviceID != "preserved-device" {
		t.Fatalf("broker-fetched defaults were not applied atomically: %+v", snapshot)
	}
}

func TestDarwinManagedPreferencesFetchedInvalidValuesDoNotMutate(t *testing.T) {
	secret := "managed-app-secret-do-not-log"
	deps := darwinManagedPreferencesDependencies{
		timeout: time.Second,
		fetch: func(context.Context) (darwinManagedPreferences, bool, error) {
			return darwinManagedPreferences{
				tenantURL: "https://managed.example", appID: secret,
				updateCheck: "invalid",
			}, true, nil
		},
	}
	cfg := &Config{TenantURL: "https://local.example", AppID: "local-app"}
	before := cfg.Snapshot()
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("invalid broker-fetched defaults were accepted")
	} else if strings.Contains(err.Error(), secret) {
		t.Fatal("managed-preferences validation error disclosed a managed value")
	}
	if cfg.Snapshot() != before {
		t.Fatal("invalid broker-fetched defaults mutated configuration")
	}
}

func TestDarwinManagedPreferencesRootProviderRequiresExactPrivateFile(t *testing.T) {
	valid := darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>` +
			`<key>AppID</key><string>managed-app</string>` +
			`<key>UpdateCheck</key><true/>`,
	)
	newDependencies := func(t *testing.T, mode os.FileMode) darwinManagedPreferencesDependencies {
		t.Helper()
		deps := writeDarwinManagedTestFile(t, valid, mode)
		if err := os.Chmod(filepath.Dir(deps.path), 0o755); err != nil {
			t.Fatal(err)
		}
		deps.expectedGID = uint32(os.Getgid())
		deps.requireExactRootProtection = true
		deps.probeWritable = func(string, unix.Stat_t) (bool, error) {
			t.Fatal("root broker must rely on exact identity and mode, not a root writability probe")
			return false, nil
		}
		return deps
	}

	t.Run("exact 0600", func(t *testing.T) {
		deps := newDependencies(t, 0o600)
		provider := &darwinManagedPreferencesDiskProvider{dependencies: deps}
		managed, exists, err := provider.Load(context.Background())
		if err != nil || !exists {
			t.Fatalf("exact private managed plist rejected: exists=%t err=%v", exists, err)
		}
		if managed.tenantURL != "https://managed.example" || managed.appID != "managed-app" ||
			managed.updateCheck != darwinManagedUpdateCheckAllow {
			t.Fatalf("exact private managed plist decoded incorrectly: %+v", managed)
		}
	})

	for _, test := range []struct {
		name   string
		mode   os.FileMode
		mutate func(*darwinManagedPreferencesDependencies)
	}{
		{name: "world readable", mode: 0o644},
		{name: "group readable", mode: 0o640},
		{name: "wrong owner", mode: 0o600, mutate: func(deps *darwinManagedPreferencesDependencies) {
			deps.expectedUID++
		}},
		{name: "wrong group", mode: 0o600, mutate: func(deps *darwinManagedPreferencesDependencies) {
			deps.expectedGID++
		}},
		{name: "extended ACL", mode: 0o600, mutate: func(deps *darwinManagedPreferencesDependencies) {
			deps.probeACL = func(context.Context, string) (bool, error) { return true, nil }
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			deps := newDependencies(t, test.mode)
			if test.mutate != nil {
				test.mutate(&deps)
			}
			provider := &darwinManagedPreferencesDiskProvider{dependencies: deps}
			if _, _, err := provider.Load(context.Background()); err == nil {
				t.Fatal("unsafe root-broker managed plist was accepted")
			}
		})
	}
}

func TestDarwinManagedPreferencesOnlyNormalStartupReadsManagedDefaults(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if count := bytes.Count(source, []byte("applyRegistryConfig(cfg)")); count != 1 {
		t.Fatalf("main has %d managed-default reads; removal and recovery paths must have none", count)
	}
	guard := []byte("if !*remove {\n\t\tapplyRegistryConfig(cfg)\n\t}")
	if !bytes.Contains(source, guard) {
		t.Fatal("the sole managed-default read is not guarded from service removal")
	}
}

func TestDarwinManagedPreferencesApplyValidBinaryPlist(t *testing.T) {
	xmlPayload := darwinManagedTestXML(
		`<key>TenantURL</key><string>https://binary.example</string>` +
			`<key>AppID</key><string>binary-app</string>` +
			`<key>UpdateCheck</key><integer>0</integer>`,
	)
	command := exec.Command(darwinManagedPlistConverter, "-convert", "binary1", "-o", "-", "--", "-")
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}
	command.Stdin = bytes.NewReader(xmlPayload)
	binaryPayload, err := command.Output()
	if err != nil {
		t.Fatalf("create binary plist fixture with the pinned system converter: %v", err)
	}
	if !bytes.HasPrefix(binaryPayload, []byte("bplist00")) {
		t.Fatal("system converter did not produce a binary plist fixture")
	}
	deps := writeDarwinManagedTestFile(t, binaryPayload, 0o600)
	cfg := &Config{}

	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		t.Fatal(err)
	}
	snapshot := cfg.Snapshot()
	if snapshot.TenantURL != "https://binary.example" || snapshot.AppID != "binary-app" || !snapshot.UpdateCheckDisabled {
		t.Fatal("valid binary managed preferences were not applied")
	}
}

func TestDarwinManagedPreferencesBinaryConversionUsesPinnedBoundedStdinCommand(t *testing.T) {
	binaryPayload := []byte("bplist00synthetic-binary-fixture")
	deps := writeDarwinManagedTestFile(t, binaryPayload, 0o600)
	called := false
	deps.runCommand = func(ctx context.Context, executable string, args []string, stdin []byte, maxOutput int64) ([]byte, error) {
		called = true
		if executable != darwinManagedPlistConverter {
			t.Fatal("binary plist conversion did not use the pinned system executable")
		}
		wantArgs := []string{"-convert", "xml1", "-o", "-", "--", "-"}
		if !reflect.DeepEqual(args, wantArgs) {
			t.Fatalf("converter arguments = %#v, want %#v", args, wantArgs)
		}
		if !bytes.Equal(stdin, binaryPayload) {
			t.Fatal("converter did not receive the verified descriptor snapshot on stdin")
		}
		if maxOutput != darwinManagedPlistMaxOutputBytes {
			t.Fatalf("converter output bound = %d, want %d", maxOutput, darwinManagedPlistMaxOutputBytes)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("converter context has no deadline")
		}
		return darwinManagedTestXML(`<key>UpdateCheck</key><false/>`), nil
	}
	cfg := &Config{}

	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		t.Fatal(err)
	}
	if !called || !cfg.UpdateChecksDisabled() {
		t.Fatal("verified binary plist converter result was not applied")
	}
}

func TestDarwinManagedPreferencesPreserveExistingEnrollment(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`+
			`<key>UpdateCheck</key><integer>0</integer>`,
	), 0o600)
	cfg := &Config{
		Mode:      "org",
		TenantURL: "https://local.example",
		TenantID:  "local-tenant",
		AppID:     "local-app",
		AuthToken: "preserved-token",
	}

	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		t.Fatal(err)
	}
	snapshot := cfg.Snapshot()
	if snapshot.TenantURL != "https://local.example" || snapshot.AppID != "local-app" || snapshot.TenantID != "local-tenant" {
		t.Fatal("managed defaults replaced an existing local enrollment")
	}
	if snapshot.AuthToken != "preserved-token" || !snapshot.UpdateCheckDisabled {
		t.Fatal("managed defaults did not preserve credentials or apply the update opt-out")
	}
}

func TestDarwinManagedPreferencesDoNotMixEnrollmentIdentifierProvenance(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`,
	), 0o600)
	tests := []struct {
		name       string
		cfg        *Config
		wantTenant string
		wantApp    string
	}{
		{
			name:       "foreign local tenant does not receive managed app",
			cfg:        &Config{TenantURL: "https://local.example", AppID: ""},
			wantTenant: "https://local.example",
			wantApp:    "",
		},
		{
			name:       "foreign local app is not sent to managed tenant",
			cfg:        &Config{TenantURL: "", AppID: "local-app"},
			wantTenant: "",
			wantApp:    "local-app",
		},
		{
			name:       "matching managed tenant can complete tuple",
			cfg:        &Config{TenantURL: "https://managed.example", AppID: ""},
			wantTenant: "https://managed.example",
			wantApp:    "managed-app",
		},
		{
			name:       "matching managed app can complete tuple",
			cfg:        &Config{TenantURL: "", AppID: "managed-app"},
			wantTenant: "https://managed.example",
			wantApp:    "managed-app",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := applyDarwinManagedPreferences(test.cfg, deps); err != nil {
				t.Fatal(err)
			}
			snapshot := test.cfg.Snapshot()
			if snapshot.TenantURL != test.wantTenant || snapshot.AppID != test.wantApp {
				t.Fatal("managed defaults violated enrollment-identifier provenance")
			}
		})
	}
}

func TestDarwinManagedPreferencesDoNotRebindPartialCredentialIdentity(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`+
			`<key>UpdateCheck</key><false/>`,
	), 0o600)
	tests := []struct {
		name string
		cfg  *Config
	}{
		{name: "tenant identity", cfg: &Config{AppID: "local-app", TenantID: "tenant-local"}},
		{name: "access token", cfg: &Config{TenantURL: "https://local.example", AuthToken: "token-local"}},
		{name: "refresh token", cfg: &Config{AppID: "local-app", RefreshToken: "refresh-local"}},
		{name: "account email", cfg: &Config{TenantURL: "https://local.example", Email: "local@example.com"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			before := test.cfg.Snapshot()
			if err := applyDarwinManagedPreferences(test.cfg, deps); err != nil {
				t.Fatal(err)
			}
			after := test.cfg.Snapshot()
			before.UpdateCheckDisabled = true
			if after != before {
				t.Fatalf("managed preferences rebound a partial credential identity: before=%+v after=%+v", before, after)
			}
		})
	}
}

func TestDarwinManagedPreferencesUpdateCheckBehavior(t *testing.T) {
	tests := []struct {
		name              string
		value             string
		initiallyDisabled bool
		wantDisabled      bool
	}{
		{name: "boolean false disables", value: `<false/>`, wantDisabled: true},
		{name: "integer zero disables", value: `<integer>0</integer>`, wantDisabled: true},
		{name: "boolean true permits", value: `<true/>`, wantDisabled: false},
		{name: "integer one permits", value: `<integer>1</integer>`, wantDisabled: false},
		{name: "boolean true does not clear another opt out", value: `<true/>`, initiallyDisabled: true, wantDisabled: true},
		{name: "integer one does not clear another opt out", value: `<integer>1</integer>`, initiallyDisabled: true, wantDisabled: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
				`<key>UpdateCheck</key>`+test.value,
			), 0o600)
			cfg := &Config{UpdateCheckDisabled: test.initiallyDisabled}
			if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
				t.Fatal(err)
			}
			if got := cfg.UpdateChecksDisabled(); got != test.wantDisabled {
				t.Fatalf("UpdateChecksDisabled = %v, want %v", got, test.wantDisabled)
			}
		})
	}
}

func TestDarwinManagedPreferencesRejectUnsafeFilesWithoutMutation(t *testing.T) {
	valid := darwinManagedTestXML(`<key>UpdateCheck</key><false/>`)
	tests := []struct {
		name  string
		setup func(*testing.T) darwinManagedPreferencesDependencies
	}{
		{
			name: "foreign owner",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				deps := writeDarwinManagedTestFile(t, valid, 0o600)
				deps.expectedUID++
				return deps
			},
		},
		{
			name: "group writable",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				return writeDarwinManagedTestFile(t, valid, 0o620)
			},
		},
		{
			name: "world writable",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				return writeDarwinManagedTestFile(t, valid, 0o602)
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				directory := t.TempDir()
				target := filepath.Join(directory, "target.plist")
				if err := os.WriteFile(target, valid, 0o600); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(directory, "managed.plist")
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
				return darwinManagedPreferencesDependencies{path: path, expectedUID: uint32(os.Getuid()), runCommand: runDarwinManagedCommand, timeout: time.Second}
			},
		},
		{
			name: "directory",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				return darwinManagedPreferencesDependencies{
					path:        t.TempDir(),
					expectedUID: uint32(os.Getuid()),
					runCommand:  runDarwinManagedCommand,
					timeout:     time.Second,
				}
			},
		},
		{
			name: "hard link",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				deps := writeDarwinManagedTestFile(t, valid, 0o600)
				if err := os.Chmod(filepath.Dir(deps.path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Link(deps.path, deps.path+".alias"); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(filepath.Dir(deps.path), 0o555); err != nil {
					t.Fatal(err)
				}
				return deps
			},
		},
		{
			name: "oversize",
			setup: func(t *testing.T) darwinManagedPreferencesDependencies {
				return writeDarwinManagedTestFile(t, bytes.Repeat([]byte("x"), darwinManagedPreferencesMaxBytes+1), 0o600)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := &Config{TenantURL: "https://local.example", TenantID: "local-tenant", AppID: "local-app"}
			before := cfg.Snapshot()
			if err := applyDarwinManagedPreferences(cfg, test.setup(t)); err == nil {
				t.Fatal("unsafe managed preferences file was accepted")
			}
			if cfg.Snapshot() != before {
				t.Fatal("unsafe managed preferences mutated the client configuration")
			}
		})
	}
}

func TestDarwinManagedPreferencesRejectClientWritableACLWithoutMutation(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`+
			`<key>UpdateCheck</key><false/>`,
	), 0o644)
	probeCalled := false
	deps.probeWritable = func(_ string, identity unix.Stat_t) (bool, error) {
		probeCalled = true
		if identity.Uid != uint32(os.Getuid()) || identity.Mode&unix.S_IFMT != unix.S_IFREG {
			t.Fatal("writability probe did not receive the verified file identity")
		}
		return true, nil
	}
	cfg := &Config{Mode: "guest"}
	before := cfg.Snapshot()
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("client-writable managed preference ACL was accepted")
	}
	if !probeCalled || cfg.Snapshot() != before {
		t.Fatal("client-writable managed preference mutated configuration")
	}
}

func TestDarwinManagedPreferencesRejectAnyExtendedACLWithoutMutation(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`,
	), 0o644)
	deps.probeACL = func(_ context.Context, path string) (bool, error) {
		return path == deps.path, nil
	}
	deps.probeWritable = func(string, unix.Stat_t) (bool, error) {
		t.Fatal("extended ACL reached the effective-user writability probe")
		return false, nil
	}
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("managed preference with an extended ACL was accepted")
	}
	if cfg.Snapshot() != (ConfigSnapshot{}) {
		t.Fatal("extended-ACL managed preference mutated configuration")
	}
}

func TestDarwinManagedPreferencesRejectUnsafeParentDirectoryWithoutMutation(t *testing.T) {
	valid := darwinManagedTestXML(`<key>UpdateCheck</key><false/>`)
	tests := []struct {
		name  string
		setup func(*testing.T, *darwinManagedPreferencesDependencies)
	}{
		{
			name: "owner writable mode",
			setup: func(t *testing.T, deps *darwinManagedPreferencesDependencies) {
				if err := os.Chmod(filepath.Dir(deps.path), 0o700); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "group writable mode",
			setup: func(t *testing.T, deps *darwinManagedPreferencesDependencies) {
				if err := os.Chmod(filepath.Dir(deps.path), 0o575); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "extended ACL",
			setup: func(_ *testing.T, deps *darwinManagedPreferencesDependencies) {
				parent := filepath.Dir(deps.path)
				deps.probeACL = func(_ context.Context, path string) (bool, error) {
					return path == parent, nil
				}
			},
		},
		{
			name: "ACL probe failure",
			setup: func(_ *testing.T, deps *darwinManagedPreferencesDependencies) {
				parent := filepath.Dir(deps.path)
				deps.probeACL = func(_ context.Context, path string) (bool, error) {
					if path == parent {
						return false, errors.New("injected parent ACL failure")
					}
					return false, nil
				}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deps := writeDarwinManagedTestFile(t, valid, 0o644)
			test.setup(t, &deps)
			cfg := &Config{Mode: "guest"}
			before := cfg.Snapshot()
			if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
				t.Fatal("unsafe managed-preferences parent was accepted")
			}
			if cfg.Snapshot() != before {
				t.Fatal("unsafe managed-preferences parent mutated configuration")
			}
		})
	}
}

func TestDarwinManagedPreferencesRejectParentReplacementAcrossSecurityProbe(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`,
	), 0o644)
	parent := filepath.Dir(deps.path)
	backup := parent + ".previous"
	renameAttempted := false
	deps.probeACL = func(_ context.Context, path string) (bool, error) {
		if path != parent {
			return false, nil
		}
		renameAttempted = true
		if err := os.Rename(parent, backup); err != nil {
			// Darwin currently pins the opened directory against rename. Treat
			// that kernel refusal as a failed security probe; if a future
			// implementation permits rename, the identity bookend below must
			// still reject the replacement.
			return false, err
		}
		if err := os.Mkdir(parent, 0o555); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o555); err != nil {
			t.Fatal(err)
		}
		return false, nil
	}
	t.Cleanup(func() {
		_ = os.Chmod(parent, 0o700)
		_ = os.Chmod(backup, 0o700)
	})
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("managed-preferences parent replacement was accepted")
	}
	if !renameAttempted {
		t.Fatal("managed-preferences parent replacement probe was not reached")
	}
	if cfg.Snapshot() != (ConfigSnapshot{}) {
		t.Fatal("managed-preferences parent replacement mutated configuration")
	}
}

func TestDarwinManagedPreferencesRejectNativeACLWritableParent(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>UpdateCheck</key><false/>`,
	), 0o644)
	parent := filepath.Dir(deps.path)
	usernameOutput, err := exec.Command("/usr/bin/id", "-un").Output()
	if err != nil {
		t.Fatal(err)
	}
	aclEntry := strings.TrimSpace(string(usernameOutput)) + " allow write"
	if output, err := exec.Command("/bin/chmod", "+a", aclEntry, parent).CombinedOutput(); err != nil {
		t.Fatalf("apply writable parent ACL: %v: %s", err, output)
	}
	t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", parent).Run() })
	deps.probeACL = probeDarwinManagedPreferencesACL
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("effective-user-writable managed-preferences parent was accepted")
	}
	if cfg.UpdateChecksDisabled() {
		t.Fatal("writable managed-preferences parent partially applied UpdateCheck")
	}
}

func TestDarwinManagedPreferencesRejectSymlinkParent(t *testing.T) {
	base := t.TempDir()
	actual := filepath.Join(base, "actual")
	if err := os.Mkdir(actual, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(actual, "ai.webcook.wcf-client.plist")
	if err := os.WriteFile(file, darwinManagedTestXML(`<key>UpdateCheck</key><false/>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(actual, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(actual, 0o700) })
	linkedParent := filepath.Join(base, "Managed Preferences")
	if err := os.Symlink(actual, linkedParent); err != nil {
		t.Fatal(err)
	}
	deps := darwinManagedPreferencesDependencies{
		path: filepath.Join(linkedParent, filepath.Base(file)), expectedUID: uint32(os.Getuid()),
		probeACL:      func(context.Context, string) (bool, error) { return false, nil },
		probeWritable: func(string, unix.Stat_t) (bool, error) { return false, nil },
		runCommand:    runDarwinManagedCommand, timeout: time.Second,
	}
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("symlinked managed-preferences parent was accepted")
	}
	if cfg.UpdateChecksDisabled() {
		t.Fatal("symlinked parent partially applied UpdateCheck")
	}
}

func TestDarwinManagedPreferencesACLProbeReadsNativeACLState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "managed.plist")
	if err := os.WriteFile(path, []byte("fixture"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	hasACL, err := probeDarwinManagedPreferencesACL(ctx, path)
	cancel()
	if err != nil || hasACL {
		t.Fatalf("plain native file ACL = %t, err=%v", hasACL, err)
	}
	usernameOutput, err := exec.Command("/usr/bin/id", "-un").Output()
	if err != nil {
		t.Fatalf("resolve native test user: %v", err)
	}
	aclEntry := strings.TrimSpace(string(usernameOutput)) + " allow write"
	if output, err := exec.Command("/bin/chmod", "+a", aclEntry, path).CombinedOutput(); err != nil {
		t.Fatalf("apply native ACL fixture: %v: %s", err, output)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	hasACL, err = probeDarwinManagedPreferencesACL(ctx, path)
	cancel()
	if err != nil || !hasACL {
		t.Fatalf("extended native file ACL = %t, err=%v", hasACL, err)
	}
}

func TestDarwinManagedPreferencesACLProbeReadsNativeDirectoryACLState(t *testing.T) {
	directory := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	hasACL, err := probeDarwinManagedPreferencesACL(ctx, directory)
	cancel()
	if err != nil || hasACL {
		t.Fatalf("plain native directory ACL = %t, err=%v", hasACL, err)
	}
	usernameOutput, err := exec.Command("/usr/bin/id", "-un").Output()
	if err != nil {
		t.Fatalf("resolve native test user: %v", err)
	}
	aclEntry := strings.TrimSpace(string(usernameOutput)) + " allow write"
	if output, err := exec.Command("/bin/chmod", "+a", aclEntry, directory).CombinedOutput(); err != nil {
		t.Fatalf("apply native directory ACL fixture: %v: %s", err, output)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	hasACL, err = probeDarwinManagedPreferencesACL(ctx, directory)
	cancel()
	if err != nil || !hasACL {
		t.Fatalf("extended native directory ACL = %t, err=%v", hasACL, err)
	}
}

func TestDarwinManagedPreferencesACLProbeFailureIsFailClosed(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>UpdateCheck</key><false/>`,
	), 0o644)
	deps.probeACL = func(_ context.Context, path string) (bool, error) {
		if path == deps.path {
			return false, errors.New("injected leaf ACL inspection failure")
		}
		return false, nil
	}
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("managed preference ACL inspection failure was accepted")
	}
	if cfg.UpdateChecksDisabled() {
		t.Fatal("ACL inspection failure partially applied UpdateCheck")
	}
}

func TestDarwinManagedPreferencesACLProbeWithExtendedAttributes(t *testing.T) {
	username, err := exec.Command("/usr/bin/id", "-un").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, directory := range []bool{false, true} {
		t.Run(fmt.Sprintf("directory=%t", directory), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "managed")
			var err error
			if directory {
				err = os.Mkdir(path, 0o700)
			} else {
				err = os.WriteFile(path, []byte("fixture"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.Setxattr(path, "com.webcook.managed-preferences-test", []byte("fixture"), 0); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if hasACL, err := probeDarwinManagedPreferencesACL(ctx, path); err != nil || hasACL {
				t.Fatalf("extended attributes alone: ACL=%t err=%v", hasACL, err)
			}
			entry := strings.TrimSpace(string(username)) + " allow write"
			if output, err := exec.Command("/bin/chmod", "+a", entry, path).CombinedOutput(); err != nil {
				t.Fatalf("apply native ACL: %v: %s", err, output)
			}
			listing, err := exec.Command("/bin/ls", "-lde", "--", path).Output()
			fields := strings.Fields(string(listing))
			if err != nil || len(fields) == 0 || !strings.Contains(fields[0], "@") {
				t.Fatalf("fixture did not exercise the extended-attribute marker: %q err=%v", listing, err)
			}
			if hasACL, err := probeDarwinManagedPreferencesACL(ctx, path); err != nil || !hasACL {
				t.Fatalf("ACL hidden by extended-attribute marker: ACL=%t err=%v", hasACL, err)
			}
		})
	}
}

func TestDarwinManagedPreferencesRejectPathReplacementAcrossSecurityProbes(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>TenantURL</key><string>https://managed.example</string>`+
			`<key>AppID</key><string>managed-app</string>`+
			`<key>UpdateCheck</key><false/>`,
	), 0o600)
	originalPath := deps.path
	backupPath := originalPath + ".previous"
	deps.probeACL = func(_ context.Context, probePath string) (bool, error) {
		if probePath != originalPath {
			return false, nil
		}
		if err := os.Chmod(filepath.Dir(originalPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(originalPath, backupPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(originalPath, darwinManagedTestXML(
			`<key>TenantURL</key><string>https://replacement.example</string>`+
				`<key>AppID</key><string>replacement-app</string>`,
		), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Dir(originalPath), 0o555); err != nil {
			t.Fatal(err)
		}
		return false, nil
	}
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("managed preference path replacement was accepted")
	}
	if cfg.Snapshot() != (ConfigSnapshot{}) {
		t.Fatal("managed preference path replacement mutated configuration")
	}
}

func TestDarwinManagedPreferencesWritabilityProbeFailureIsFailClosed(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>UpdateCheck</key><false/>`,
	), 0o644)
	deps.probeWritable = func(string, unix.Stat_t) (bool, error) {
		return false, errors.New("injected ACL inspection failure")
	}
	cfg := &Config{}
	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("managed preference writability probe failure was accepted")
	}
	if cfg.UpdateChecksDisabled() {
		t.Fatal("writability probe failure partially applied UpdateCheck")
	}
}

func TestDarwinManagedPreferencesRejectInvalidSchemaWithoutMutation(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
	}{
		{name: "duplicate", payload: darwinManagedTestXML(`<key>UpdateCheck</key><false/><key>UpdateCheck</key><true/>`)},
		{name: "unknown", payload: darwinManagedTestXML(`<key>Unexpected</key><string>value</string>`)},
		{name: "malformed", payload: []byte(`<?xml version="1.0"?><plist><dict><key>TenantURL</key>`)},
		{name: "non dictionary root", payload: []byte(`<?xml version="1.0"?><plist><array/></plist>`)},
		{name: "tenant type confusion", payload: darwinManagedTestXML(`<key>TenantURL</key><integer>0</integer>`)},
		{name: "app type confusion", payload: darwinManagedTestXML(`<key>AppID</key><false/>`)},
		{name: "update type confusion", payload: darwinManagedTestXML(`<key>UpdateCheck</key><string>false</string>`)},
		{name: "update integer out of range", payload: darwinManagedTestXML(`<key>UpdateCheck</key><integer>2</integer>`)},
		{name: "insecure tenant URL", payload: darwinManagedTestXML(`<key>TenantURL</key><string>http://managed.example</string>`)},
		{name: "invalid app identifier", payload: darwinManagedTestXML(`<key>AppID</key><string>-invalid</string>`)},
		{name: "tenant without app identifier", payload: darwinManagedTestXML(`<key>TenantURL</key><string>https://managed.example</string>`)},
		{name: "app identifier without tenant", payload: darwinManagedTestXML(`<key>AppID</key><string>managed-app</string>`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			deps := writeDarwinManagedTestFile(t, test.payload, 0o600)
			cfg := &Config{TenantURL: "https://local.example", TenantID: "local-tenant", AppID: "local-app"}
			before := cfg.Snapshot()
			if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
				t.Fatal("invalid managed preferences schema was accepted")
			}
			if cfg.Snapshot() != before {
				t.Fatal("invalid managed preferences mutated the client configuration")
			}
		})
	}
}

func TestDarwinManagedPreferencesConverterFailureDoesNotMutateConfig(t *testing.T) {
	deps := writeDarwinManagedTestFile(t, []byte("bplist00invalid"), 0o600)
	deps.runCommand = func(context.Context, string, []string, []byte, int64) ([]byte, error) {
		return nil, errors.New("injected converter failure")
	}
	cfg := &Config{TenantURL: "https://local.example", TenantID: "local-tenant", AppID: "local-app"}
	before := cfg.Snapshot()

	if err := applyDarwinManagedPreferences(cfg, deps); err == nil {
		t.Fatal("binary converter failure was accepted")
	}
	if cfg.Snapshot() != before {
		t.Fatal("binary converter failure mutated the client configuration")
	}
}

func TestDarwinManagedPreferencesMissingFileIsNoOp(t *testing.T) {
	deps := darwinManagedPreferencesDependencies{
		path:        filepath.Join(t.TempDir(), "absent.plist"),
		expectedUID: uint32(os.Getuid()),
		runCommand:  runDarwinManagedCommand,
		timeout:     time.Second,
	}
	cfg := &Config{TenantURL: "https://local.example", TenantID: "local-tenant", AppID: "local-app"}
	before := cfg.Snapshot()
	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		t.Fatal(err)
	}
	if cfg.Snapshot() != before {
		t.Fatal("an absent managed preferences file mutated the client configuration")
	}
}

func TestDarwinManagedPreferencesWrapperWarnsWithoutLeakingValues(t *testing.T) {
	secret := "restricted-managed-app-do-not-log"
	deps := writeDarwinManagedTestFile(t, darwinManagedTestXML(
		`<key>AppID</key><string>`+secret+`</string>`,
	), 0o600)
	cfg := &Config{}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))

	applyDarwinManagedPreferencesObserved(cfg, deps, logger)

	logEntry := output.String()
	if !strings.Contains(logEntry, `"msg":"managed_preferences_ignored"`) ||
		!strings.Contains(logEntry, `"reason":"invalid_or_unsafe_domain"`) {
		t.Fatalf("managed preference rejection warning is missing: %s", logEntry)
	}
	if strings.Contains(logEntry, secret) || strings.Contains(logEntry, deps.path) {
		t.Fatalf("managed preference warning leaked a value or path: %s", logEntry)
	}
	if cfg.Snapshot() != (ConfigSnapshot{}) {
		t.Fatal("invalid managed preferences mutated configuration through the observed wrapper")
	}
}

func TestDarwinManagedPreferencesWrapperDoesNotWarnWhenDomainIsAbsent(t *testing.T) {
	deps := darwinManagedPreferencesDependencies{
		path:        filepath.Join(t.TempDir(), "absent.plist"),
		expectedUID: uint32(os.Getuid()),
		runCommand:  runDarwinManagedCommand,
		timeout:     time.Second,
	}
	var output bytes.Buffer
	applyDarwinManagedPreferencesObserved(
		&Config{}, deps, slog.New(slog.NewJSONHandler(&output, nil)),
	)
	if output.Len() != 0 {
		t.Fatalf("absent managed preference domain emitted a warning: %s", output.String())
	}
}

func TestDarwinManagedBoundedOutputDiscardsExcessBytes(t *testing.T) {
	output := &darwinManagedBoundedOutput{max: 8}
	payload := []byte(strings.Repeat("x", 64))
	written, err := output.Write(payload)
	if err != nil || written != len(payload) {
		t.Fatalf("bounded writer returned (%d, %v), want (%d, nil)", written, err, len(payload))
	}
	if output.payload.Len() != 8 || !output.exceeded {
		t.Fatal("bounded writer did not cap retained output and record overflow")
	}
}
