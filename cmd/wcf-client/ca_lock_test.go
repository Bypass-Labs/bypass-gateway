package main

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestCAStartupLockSerializesAndReleases(t *testing.T) {
	root := t.TempDir()
	releaseFirst, err := acquireCAStartupLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if releaseFirst != nil {
			releaseFirst()
		}
	}()

	type lockResult struct {
		release func()
		err     error
	}
	result := make(chan lockResult, 1)
	go func() {
		release, err := acquireCAStartupLock(root)
		result <- lockResult{release: release, err: err}
	}()
	select {
	case early := <-result:
		if early.release != nil {
			early.release()
		}
		t.Fatalf("second CA startup lock did not wait: %v", early.err)
	case <-time.After(100 * time.Millisecond):
	}

	releaseFirst()
	releaseFirst = nil
	select {
	case acquired := <-result:
		if acquired.err != nil {
			t.Fatal(acquired.err)
		}
		if acquired.release == nil {
			t.Fatal("second CA startup lock returned no release function")
		}
		acquired.release()
	case <-time.After(2 * time.Second):
		t.Fatal("second CA startup lock did not acquire after release")
	}
}

func TestClientInstanceLockIsExclusiveAndReleased(t *testing.T) {
	root := t.TempDir()
	release, err := acquireClientInstanceLock(root)
	if err != nil {
		t.Fatal(err)
	}
	if secondRelease, err := acquireClientInstanceLock(root); !errors.Is(err, errClientInstanceRunning) {
		if secondRelease != nil {
			secondRelease()
		}
		t.Fatalf("second instance lock error = %v", err)
	}
	release()
	release, err = acquireClientInstanceLock(root)
	if err != nil {
		t.Fatalf("instance lock did not release: %v", err)
	}
	release()
}

func TestOneShotEnrollmentDoesNotSilentlySucceedOnInstanceContention(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	busy := strings.Index(text, "if *enrollOnly && instanceErr != nil")
	enroll := strings.Index(text, "if *enrollOnly {")
	if busy < 0 || enroll < 0 || busy > enroll {
		t.Fatal("one-shot enrollment does not fail before reporting success when the instance lock is busy")
	}
	if exit := strings.Index(text[busy:enroll], "os.Exit(1)"); exit < 0 {
		t.Fatal("one-shot enrollment contention does not exit unsuccessfully")
	}
}

func TestPreviousRoutingAddressesAreClearedBeforeConfigSave(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	cleanup := strings.Index(text, "previous_routing_address_cleanup_failed")
	if cleanup < 0 {
		t.Fatal("startup does not reconcile routing owned by previous listen addresses")
	}
	save := strings.Index(text, "cfg.Save()")
	if save < 0 || cleanup > save {
		t.Fatal("previous routing address cleanup is not completed before new addresses are persisted")
	}
	saveBlockEnd := strings.Index(text[save:], "// Load or generate the TLS inspection CA")
	if saveBlockEnd < 0 || !strings.Contains(text[save:save+saveBlockEnd], "return") {
		t.Fatal("startup continues after routing ownership configuration cannot be persisted")
	}
}
