//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDarwinRoutingEnvironmentWatchdogActionIsClosed(t *testing.T) {
	for name, test := range map[string]struct {
		payload  []byte
		disarmed bool
		wantErr  bool
	}{
		"parent crash": {payload: nil},
		"disarm":       {payload: []byte{darwinRoutingEnvironmentWatchdogDisarm}, disarmed: true},
		"unknown":      {payload: []byte{'X'}, wantErr: true},
		"trailing":     {payload: []byte{darwinRoutingEnvironmentWatchdogDisarm, 'X'}, wantErr: true},
	} {
		name, test := name, test
		t.Run(name, func(t *testing.T) {
			disarmed, err := darwinRoutingEnvironmentWatchdogWasDisarmed(bytes.NewReader(test.payload))
			if disarmed != test.disarmed || (err != nil) != test.wantErr {
				t.Fatalf("disarmed=%t err=%v", disarmed, err)
			}
		})
	}
}

func TestDarwinRoutingEnvironmentWatchdogStatusDoesNotWaitForProcessExit(t *testing.T) {
	watchdog := &darwinRoutingEnvironmentWatchdog{done: make(chan struct{})}
	waitStarted := make(chan struct{})
	releaseWait := make(chan struct{})
	waitErr := errors.New("watchdog process exited")
	go watchdog.waitForExit(func() error {
		close(waitStarted)
		<-releaseWait
		return waitErr
	})
	<-waitStarted

	status := make(chan error, 1)
	go func() { status <- watchdog.Err() }()
	select {
	case err := <-status:
		if err != nil {
			t.Fatalf("running watchdog status = %v, want nil", err)
		}
	case <-time.After(250 * time.Millisecond):
		close(releaseWait)
		<-watchdog.done
		t.Fatal("watchdog status waited for the child process to exit")
	}

	close(releaseWait)
	<-watchdog.done
	if err := watchdog.Err(); !errors.Is(err, waitErr) {
		t.Fatalf("exited watchdog status = %v, want %v", err, waitErr)
	}
}

func TestDarwinRoutingEnvironmentWatchdogClearsOnlyExactOwnedValues(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	identity := darwinEnvironmentIdentity(darwinRoutingInputs{
		proxyURL: "http://127.0.0.1:8400", caPath: filepath.Join(home, ".wcf", "ca-cert.pem"),
		processProxy: true,
	})
	record := darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema, OwnerUID: os.Getuid(),
		Phase: darwinRoutingOwnershipActive, Owned: []darwinRoutingEnvironmentIdentity{identity}, Desired: identity,
	}
	if err := persistDarwinRoutingOwnership(record); err != nil {
		t.Fatal(err)
	}
	values := identity.values()
	values["ALL_PROXY"] = "http://foreign.example:9000"
	originalRunner := darwinRoutingRunCommand
	darwinRoutingRunCommand = func(command string, arguments ...string) (string, error) {
		if command != darwinLaunchctlCommand || len(arguments) < 2 {
			return "", errors.New("unexpected watchdog command")
		}
		switch arguments[0] {
		case "getenv":
			return values[arguments[1]], nil
		case "unsetenv":
			delete(values, arguments[1])
			return "", nil
		default:
			return "", errors.New("unexpected launchctl operation")
		}
	}
	t.Cleanup(func() { darwinRoutingRunCommand = originalRunner })
	if err := cleanupDarwinRoutingEnvironmentAfterLeaseLoss(); err != nil {
		t.Fatal(err)
	}
	for name, value := range identity.values() {
		if value != "" && values[name] != "" {
			t.Fatalf("owned value %s remains: %q", name, values[name])
		}
	}
	if values["ALL_PROXY"] != "http://foreign.example:9000" {
		t.Fatalf("foreign environment was changed: %+v", values)
	}
	if _, err := os.Lstat(localDarwinRoutingOwnershipPath()); !os.IsNotExist(err) {
		t.Fatalf("ownership remains after exact cleanup: %v", err)
	}
}

func TestDarwinRoutingEnvironmentWatchdogFailureRetainsOwnershipForRetry(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(configDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	identity := darwinEnvironmentIdentity(darwinRoutingInputs{
		proxyURL: "http://127.0.0.1:8400", processProxy: true,
	})
	record := darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema, OwnerUID: os.Getuid(),
		Phase: darwinRoutingOwnershipActive, Owned: []darwinRoutingEnvironmentIdentity{identity}, Desired: identity,
	}
	if err := persistDarwinRoutingOwnership(record); err != nil {
		t.Fatal(err)
	}
	originalRunner := darwinRoutingRunCommand
	darwinRoutingRunCommand = func(_ string, arguments ...string) (string, error) {
		if arguments[0] == "getenv" {
			return identity.HTTPProxy, nil
		}
		return "", errors.New("injected unset failure")
	}
	t.Cleanup(func() { darwinRoutingRunCommand = originalRunner })
	if err := cleanupDarwinRoutingEnvironmentAfterLeaseLoss(); err == nil {
		t.Fatal("watchdog cleanup failure was hidden")
	}
	if _, err := os.Lstat(localDarwinRoutingOwnershipPath()); err != nil {
		t.Fatalf("ownership retry record was removed: %v", err)
	}
}

func TestDarwinRoutingEnvironmentWatchdogOwnershipHasNoCredentials(t *testing.T) {
	identity := darwinEnvironmentIdentity(darwinRoutingInputs{
		proxyURL: "http://127.0.0.1:8400", processProxy: true,
	})
	record := darwinRoutingEnvironmentOwnership{
		SchemaVersion: 1, OwnerUID: os.Getuid(), Phase: darwinRoutingOwnershipActive,
		Owned: []darwinRoutingEnvironmentIdentity{identity}, Desired: identity,
	}
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"auth", "token", "password", "secret", "tenant"} {
		if strings.Contains(strings.ToLower(string(payload)), forbidden) {
			t.Fatalf("environment watchdog state contains credential field %q: %s", forbidden, payload)
		}
	}
}
