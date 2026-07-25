//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeDarwinSecurity struct {
	t        *testing.T
	identity caCertificateIdentity
	login    string
	present  map[string]bool
	trusted  map[string]bool
	calls    [][]string
	before   func([]string) (darwinSecurityCommandResult, bool)
}

func (fake *fakeDarwinSecurity) run(ctx context.Context, args ...string) darwinSecurityCommandResult {
	fake.t.Helper()
	if _, ok := ctx.Deadline(); !ok {
		fake.t.Fatal("security command was not given a deadline")
	}
	call := append([]string(nil), args...)
	fake.calls = append(fake.calls, call)
	if fake.before != nil {
		if result, handled := fake.before(call); handled {
			return result
		}
	}
	if len(args) == 0 {
		return darwinSecurityCommandResult{ExitCode: -1, Err: errors.New("missing security command")}
	}
	switch args[0] {
	case "default-keychain":
		return darwinSecurityCommandResult{Output: fmt.Sprintf("%q\n", fake.login)}
	case "find-certificate":
		keychain := args[len(args)-1]
		if fake.present[keychain] {
			return darwinSecurityCommandResult{Output: "SHA-256 hash: " + fake.identity.SHA256 + "\n"}
		}
		return darwinSecurityCommandResult{}
	case "verify-cert":
		for index := 0; index+1 < len(args); index++ {
			if args[index] == "-k" && fake.trusted[args[index+1]] {
				return darwinSecurityCommandResult{}
			}
		}
		return darwinSecurityCommandResult{ExitCode: 1, Output: "certificate verification failed"}
	case "add-trusted-cert":
		keychain := argumentAfter(args, "-k")
		fake.present[keychain] = true
		fake.trusted[keychain] = true
		return darwinSecurityCommandResult{}
	case "remove-trusted-cert":
		if containsArgument(args, "-d") {
			fake.trusted[darwinSystemKeychainPath] = false
		} else {
			for keychain := range fake.trusted {
				if keychain != darwinSystemKeychainPath {
					fake.trusted[keychain] = false
				}
			}
		}
		return darwinSecurityCommandResult{}
	case "delete-certificate":
		fake.present[args[len(args)-1]] = false
		return darwinSecurityCommandResult{}
	default:
		return darwinSecurityCommandResult{ExitCode: -1, Err: fmt.Errorf("unexpected security command %q", args[0])}
	}
}

func argumentAfter(args []string, flag string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == flag {
			return args[index+1]
		}
	}
	return ""
}

func containsArgument(args []string, target string) bool {
	for _, argument := range args {
		if argument == target {
			return true
		}
	}
	return false
}

func TestDarwinSecurityCommandsUseOperationSpecificDeadlines(t *testing.T) {
	original := darwinRunSecurityCommand
	t.Cleanup(func() { darwinRunSecurityCommand = original })

	tests := []struct {
		name string
		args []string
		want time.Duration
	}{
		{name: "inspection", args: []string{"find-certificate", "-a", "certificate.pem"}, want: darwinSecurityInspectionTimeout},
		{name: "trust install", args: []string{"add-trusted-cert", "-k", "login.keychain-db", "certificate.pem"}, want: darwinSecurityMutationTimeout},
		{name: "trust removal", args: []string{"remove-trusted-cert", "-d", "certificate.pem"}, want: darwinSecurityMutationTimeout},
		{name: "certificate deletion", args: []string{"delete-certificate", "identity", "login.keychain-db"}, want: darwinSecurityMutationTimeout},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var observed time.Duration
			darwinRunSecurityCommand = func(ctx context.Context, _ ...string) darwinSecurityCommandResult {
				deadline, ok := ctx.Deadline()
				if !ok {
					t.Fatal("security command context has no deadline")
				}
				observed = time.Until(deadline)
				return darwinSecurityCommandResult{}
			}
			executeDarwinSecurityCommand(test.args...)
			if observed < test.want-time.Second || observed > test.want {
				t.Fatalf("deadline = %s, want approximately %s", observed, test.want)
			}
		})
	}
}

func TestDarwinSecurityTimeoutDiagnosticMatchesMutationWindow(t *testing.T) {
	err := darwinSecurityFailure("add-trusted-cert", darwinSecurityCommandResult{
		ExitCode: -1, TimedOut: true, Err: context.DeadlineExceeded,
	})
	if caTrustOperationErrorCode(err) != caTrustHelperTimeoutCode ||
		!strings.Contains(err.Error(), darwinSecurityMutationTimeout.String()) {
		t.Fatalf("mutation timeout error = %v", err)
	}
}

func commandCount(calls [][]string, command string) int {
	count := 0
	for _, call := range calls {
		if len(call) != 0 && call[0] == command {
			count++
		}
	}
	return count
}

func firstCommandIndex(calls [][]string, command string) int {
	for index, call := range calls {
		if len(call) != 0 && call[0] == command {
			return index
		}
	}
	return -1
}

type darwinTrustTestEnvironment struct {
	ca       *WFCA
	identity caCertificateIdentity
	fake     *fakeDarwinSecurity
}

func newDarwinTrustTestEnvironment(t *testing.T) darwinTrustTestEnvironment {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	login := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	if err := os.MkdirAll(filepath.Dir(login), 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreateCA(filepath.Join(home, "source-ca"))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := loadCACertificateIdentity(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeDarwinSecurity{
		t:        t,
		identity: identity,
		login:    login,
		present:  make(map[string]bool),
		trusted:  make(map[string]bool),
	}
	original := darwinRunSecurityCommand
	darwinRunSecurityCommand = fake.run
	t.Cleanup(func() { darwinRunSecurityCommand = original })
	return darwinTrustTestEnvironment{ca: ca, identity: identity, fake: fake}
}

func (environment darwinTrustTestEnvironment) persistOwnedTrust(t *testing.T, store darwinCATrustStore) darwinCATrustOwnership {
	t.Helper()
	certificate, err := loadCACertificate(environment.ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	keychain := darwinSystemKeychainPath
	if store == darwinCATrustLoginStore {
		keychain = environment.fake.login
	}
	record := newDarwinCATrustOwnership(darwinCATrustActive, store, keychain, certificate)
	if err := persistCATrustIdentity(localCATrustIdentityPath(), environment.identity); err != nil {
		t.Fatal(err)
	}
	if err := persistDarwinCATrustOwnership(record); err != nil {
		t.Fatal(err)
	}
	environment.fake.present[keychain] = true
	environment.fake.trusted[keychain] = true
	return record
}

func TestDarwinCATrustAutomaticTargetsOnlyCurrentUser(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)

	targets, err := darwinCATrustTargets()
	if err != nil {
		t.Fatal(err)
	}
	wantTargets := []darwinCATrustStoreTarget{{
		Store: darwinCATrustLoginStore, Keychain: environment.fake.login,
	}}
	if !reflect.DeepEqual(targets, wantTargets) {
		t.Fatalf("automatic trust targets = %+v, want %+v", targets, wantTargets)
	}

	inspectionTargets, err := darwinCATrustInspectionTargets()
	if err != nil {
		t.Fatal(err)
	}
	wantInspectionTargets := []darwinCATrustStoreTarget{
		{Store: darwinCATrustLoginStore, Keychain: environment.fake.login},
		{Store: darwinCATrustSystemStore, Keychain: darwinSystemKeychainPath},
	}
	if !reflect.DeepEqual(inspectionTargets, wantInspectionTargets) {
		t.Fatalf("trust inspection targets = %+v, want %+v", inspectionTargets, wantInspectionTargets)
	}
}

func TestDarwinCATrustPresenceWithoutNativeTrustIsNotTrusted(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustSystemStore)
	environment.fake.trusted[darwinSystemKeychainPath] = false

	if isCATrusted(environment.ca.CertPath()) {
		t.Fatal("keychain presence without native trust evaluation was reported trusted")
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("broken active trust did not leave durable cleanup-required evidence")
	}
	if commandCount(environment.fake.calls, "verify-cert") == 0 {
		t.Fatal("trust status did not invoke native verify-cert")
	}
}

func TestDarwinCATrustLockedLoginKeychainDoesNotRequireCleanup(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustLoginStore)
	environment.fake.present[environment.fake.login] = false

	if !isCATrusted(environment.ca.CertPath()) {
		t.Fatal("native verified trust was rejected when the locked login keychain hid certificate presence")
	}
	if isCATrustCleanupRequired() {
		t.Fatal("locked login keychain created durable cleanup-required evidence")
	}
	if err := installCATrust(environment.ca.CertPath()); err != nil {
		t.Fatalf("active native trust was not idempotent with hidden keychain presence: %v", err)
	}
	if commandCount(environment.fake.calls, "add-trusted-cert") != 0 {
		t.Fatal("hidden active trust attempted a duplicate certificate installation")
	}
}

func TestDarwinCATrustNativeVerificationTimeoutMarksCleanupRequired(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustSystemStore)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "verify-cert" {
			return darwinSecurityCommandResult{
				ExitCode: -1, TimedOut: true, Err: context.DeadlineExceeded,
			}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	if isCATrusted(environment.ca.CertPath()) {
		t.Fatal("timed-out native trust evaluation was reported trusted")
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("timed-out native trust evaluation did not persist cleanup-required state")
	}
}

func TestDarwinCATrustRefusesPreexistingExactCertificateWithoutOwnership(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.fake.present[darwinSystemKeychainPath] = true
	environment.fake.trusted[darwinSystemKeychainPath] = true

	err := installCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("pre-existing exact certificate error = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if commandCount(environment.fake.calls, "add-trusted-cert") != 0 ||
		commandCount(environment.fake.calls, "delete-certificate") != 0 {
		t.Fatal("pre-existing exact certificate was mutated")
	}
	if _, exists, loadErr := loadDarwinCATrustOwnership(); loadErr != nil || exists {
		t.Fatalf("foreign certificate gained ownership: exists=%t err=%v", exists, loadErr)
	}
	for _, path := range []string{localCATrustIdentityPath(), localCATrustCleanupMarkerPath()} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("foreign certificate left local evidence at %s: %v", path, statErr)
		}
	}
}

func TestDarwinCATrustInstallCommitsVerifiedLoginOwnership(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)

	if err := installCATrust(environment.ca.CertPath()); err != nil {
		t.Fatalf("install trust: %v", err)
	}
	record, exists, err := loadDarwinCATrustOwnership()
	if err != nil || !exists {
		t.Fatalf("load ownership: exists=%t err=%v", exists, err)
	}
	if record.Phase != darwinCATrustActive || record.Store != darwinCATrustLoginStore ||
		record.Keychain != environment.fake.login || record.caIdentity() != environment.identity {
		t.Fatalf("unexpected active ownership: %+v", record)
	}
	for _, call := range environment.fake.calls {
		if len(call) == 0 || call[0] != "add-trusted-cert" {
			continue
		}
		if containsArgument(call, "-d") || argumentAfter(call, "-k") != environment.fake.login {
			t.Fatalf("per-user install attempted an administrator-domain mutation: %v", call)
		}
	}
	if !isCATrusted(environment.ca.CertPath()) || isCATrustCleanupRequired() {
		t.Fatal("verified active ownership was not reported trusted")
	}
	if _, err := os.Lstat(localCATrustCleanupMarkerPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful install retained cleanup marker: %v", err)
	}
	var verifyCall []string
	for _, call := range environment.fake.calls {
		if len(call) != 0 && call[0] == "verify-cert" {
			verifyCall = call
			break
		}
	}
	for _, required := range []string{"-q", "-L", "-l", "-p", "basic", "-N", "-k"} {
		if !containsArgument(verifyCall, required) {
			t.Fatalf("native trust verification omitted %q: %v", required, verifyCall)
		}
	}
}

func TestDarwinCATrustLoginFailureNeverEscalatesToSystem(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "add-trusted-cert" {
			if containsArgument(args, "-d") || argumentAfter(args, "-k") != environment.fake.login {
				t.Fatalf("automatic setup escalated outside the login keychain: %v", args)
			}
			return darwinSecurityCommandResult{ExitCode: 1, Output: "authorization denied"}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	err := installCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("denied login-keychain install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if commandCount(environment.fake.calls, "add-trusted-cert") != 1 ||
		environment.fake.present[darwinSystemKeychainPath] {
		t.Fatalf("failed user-domain install attempted a fallback: %v", environment.fake.calls)
	}
	if _, exists, loadErr := loadDarwinCATrustOwnership(); loadErr != nil || exists {
		t.Fatalf("conclusive login-keychain denial retained ownership: exists=%t err=%v", exists, loadErr)
	}
}

func TestDarwinCATrustInstallTimeoutLeavesPendingCleanupAndDoesNotFallback(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "add-trusted-cert" {
			environment.fake.present[environment.fake.login] = true
			environment.fake.trusted[environment.fake.login] = true
			return darwinSecurityCommandResult{
				ExitCode: -1, TimedOut: true, Err: context.DeadlineExceeded,
			}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	err := installCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("timed-out install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	record, exists, loadErr := loadDarwinCATrustOwnership()
	if loadErr != nil || !exists || record.Phase != darwinCATrustInstallPending ||
		record.Store != darwinCATrustLoginStore || record.Keychain != environment.fake.login {
		t.Fatalf("timed-out ownership = (%+v, %t, %v)", record, exists, loadErr)
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("timed-out install did not retain cleanup marker/state")
	}
	if commandCount(environment.fake.calls, "add-trusted-cert") != 1 {
		t.Fatalf("ambiguous login mutation was retried or escalated: %v", environment.fake.calls)
	}
}

func TestDarwinCATrustCanceledInstallLeavesNoOwnership(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "add-trusted-cert" {
			return darwinSecurityCommandResult{ExitCode: 1, Output: "The authorization was canceled by the user."}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	err := installCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustApprovalCanceledCode {
		t.Fatalf("canceled install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if isCATrustCleanupRequired() {
		t.Fatal("conclusively canceled install retained cleanup state")
	}
	if _, exists, loadErr := loadDarwinCATrustOwnership(); loadErr != nil || exists {
		t.Fatalf("canceled install ownership = (%t, %v)", exists, loadErr)
	}
}

func TestDarwinCATrustUnknownLoginMutationFailureDoesNotEscalate(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "add-trusted-cert" {
			return darwinSecurityCommandResult{ExitCode: 1, Output: "unexpected trust settings failure"}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	err := installCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("ambiguous failed install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("ambiguous failed install did not retain cleanup state")
	}
	if commandCount(environment.fake.calls, "add-trusted-cert") != 1 {
		t.Fatalf("ambiguous login failure was retried or escalated: %v", environment.fake.calls)
	}
}

func TestDarwinCATrustRemovalRunsTrustSettingsFirstAndReconcilesCommandError(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustSystemStore)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "remove-trusted-cert" {
			environment.fake.trusted[darwinSystemKeychainPath] = false
			return darwinSecurityCommandResult{ExitCode: 1, Output: "settings already absent"}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	if err := removeCATrust(environment.ca.CertPath()); err != nil {
		t.Fatalf("verified removal with reconciled command error: %v", err)
	}
	removeIndex := firstCommandIndex(environment.fake.calls, "remove-trusted-cert")
	deleteIndex := firstCommandIndex(environment.fake.calls, "delete-certificate")
	if removeIndex < 0 || deleteIndex < 0 || removeIndex >= deleteIndex {
		t.Fatalf("trust settings were not removed before the exact certificate: %v", environment.fake.calls)
	}
	deleteCall := environment.fake.calls[deleteIndex]
	wantDelete := []string{"delete-certificate", "-Z", environment.identity.SHA256, darwinSystemKeychainPath}
	if !reflect.DeepEqual(deleteCall, wantDelete) {
		t.Fatalf("exact delete call = %v, want %v", deleteCall, wantDelete)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("conclusively clean removal retained cleanup state")
	}
	for _, path := range []string{localDarwinCATrustOwnershipPath(), localCATrustIdentityPath(), localCATrustCleanupMarkerPath()} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("successful removal retained %s: %v", path, statErr)
		}
	}
}

func TestDarwinCATrustRemovalTimeoutRequiresAConclusiveRetry(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustSystemStore)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "remove-trusted-cert" {
			environment.fake.trusted[darwinSystemKeychainPath] = false
			return darwinSecurityCommandResult{
				ExitCode: -1, TimedOut: true, Err: context.DeadlineExceeded,
			}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	err := removeCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode || !isCATrustCleanupRequired() {
		t.Fatalf("timed-out removal = %v (%q), cleanup=%t", err, caTrustOperationErrorCode(err), isCATrustCleanupRequired())
	}
	record, exists, loadErr := loadDarwinCATrustOwnership()
	if loadErr != nil || !exists || record.Phase != darwinCATrustRemovePending {
		t.Fatalf("timed-out removal ownership = (%+v, %t, %v)", record, exists, loadErr)
	}

	environment.fake.before = nil
	if err := removeCATrust(environment.ca.CertPath()); err != nil {
		t.Fatalf("conclusive removal retry: %v", err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("successful cleanup retry retained cleanup state")
	}
}

func TestDarwinCATrustRemovalSurvivesMissingLocalCertificate(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustLoginStore)
	if err := os.Remove(environment.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	checkedTemporary := false
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) == 0 || args[0] != "remove-trusted-cert" {
			return darwinSecurityCommandResult{}, false
		}
		temporaryPath := args[len(args)-1]
		identity, err := loadCACertificateIdentity(temporaryPath)
		if err != nil || identity != environment.identity {
			t.Fatalf("temporary cleanup certificate = (%+v, %v), want %+v", identity, err, environment.identity)
		}
		checkedTemporary = true
		return darwinSecurityCommandResult{}, false
	}

	if err := removeCATrust(environment.ca.CertPath()); err != nil {
		t.Fatalf("remove after local CA loss: %v", err)
	}
	if !checkedTemporary {
		t.Fatal("cleanup did not materialize the durable owned certificate")
	}
	removeIndex := firstCommandIndex(environment.fake.calls, "remove-trusted-cert")
	deleteIndex := firstCommandIndex(environment.fake.calls, "delete-certificate")
	if removeIndex < 0 || containsArgument(environment.fake.calls[removeIndex], "-d") {
		t.Fatalf("login trust settings removal used the wrong domain: %v", environment.fake.calls)
	}
	if deleteIndex < 0 || environment.fake.calls[deleteIndex][len(environment.fake.calls[deleteIndex])-1] != environment.fake.login {
		t.Fatalf("login ownership deleted the wrong keychain: %v", environment.fake.calls)
	}
}

func TestDarwinCATrustRemovalCollectsDeleteFailureAndKeepsEvidence(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustSystemStore)
	environment.fake.before = func(args []string) (darwinSecurityCommandResult, bool) {
		if len(args) != 0 && args[0] == "delete-certificate" {
			return darwinSecurityCommandResult{ExitCode: 1, Output: "delete failed"}, true
		}
		return darwinSecurityCommandResult{}, false
	}

	err := removeCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("failed exact delete = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if commandCount(environment.fake.calls, "verify-cert") == 0 || !isCATrustCleanupRequired() {
		t.Fatal("failed removal was not verified and retained as cleanup-required")
	}
	if !environment.fake.present[darwinSystemKeychainPath] {
		t.Fatal("fake delete failure unexpectedly removed the certificate")
	}
}

func TestDarwinCATrustRemovalPreservesConcurrentForeignStoreCopy(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	environment.persistOwnedTrust(t, darwinCATrustSystemStore)
	// This copy appeared after WCF's system-store transaction. It is not named by
	// the ownership record and cleanup must not broaden its deletion authority.
	environment.fake.present[environment.fake.login] = true
	environment.fake.trusted[environment.fake.login] = true

	err := removeCATrust(environment.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("foreign trusted copy removal = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if !environment.fake.present[environment.fake.login] {
		t.Fatal("cleanup deleted an unowned exact certificate from the login keychain")
	}
	for _, call := range environment.fake.calls {
		if len(call) != 0 && call[0] == "delete-certificate" && call[len(call)-1] == environment.fake.login {
			t.Fatalf("cleanup attempted an unowned login-keychain delete: %v", call)
		}
	}
}

func TestDarwinCATrustMigratesExactLegacySystemAndLoginOwnership(t *testing.T) {
	for _, store := range []darwinCATrustStore{darwinCATrustSystemStore, darwinCATrustLoginStore} {
		store := store
		t.Run(string(store), func(t *testing.T) {
			environment := newDarwinTrustTestEnvironment(t)
			if err := persistCATrustIdentity(localCATrustIdentityPath(), environment.identity); err != nil {
				t.Fatal(err)
			}
			keychain := darwinSystemKeychainPath
			if store == darwinCATrustLoginStore {
				keychain = environment.fake.login
			}
			environment.fake.present[keychain] = true
			environment.fake.trusted[keychain] = true

			if !isCATrusted(environment.ca.CertPath()) {
				t.Fatal("exact sole-store legacy trust was not migrated")
			}
			record, exists, err := loadDarwinCATrustOwnership()
			if err != nil || !exists || record.Store != store || record.Keychain != keychain ||
				record.caIdentity() != environment.identity {
				t.Fatalf("migrated ownership = (%+v, %t, %v)", record, exists, err)
			}
			if err := removeCATrust(environment.ca.CertPath()); err != nil {
				t.Fatalf("remove migrated legacy trust: %v", err)
			}
			if environment.fake.present[keychain] || environment.fake.trusted[keychain] {
				t.Fatal("migrated exact legacy trust remained after cleanup")
			}
		})
	}
}

func TestDarwinCATrustLegacyMigrationRefusesAmbiguousOrMismatchedState(t *testing.T) {
	t.Run("both stores", func(t *testing.T) {
		environment := newDarwinTrustTestEnvironment(t)
		if err := persistCATrustIdentity(localCATrustIdentityPath(), environment.identity); err != nil {
			t.Fatal(err)
		}
		for _, keychain := range []string{darwinSystemKeychainPath, environment.fake.login} {
			environment.fake.present[keychain] = true
			environment.fake.trusted[keychain] = true
		}
		err := removeCATrust(environment.ca.CertPath())
		if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
			t.Fatalf("ambiguous legacy cleanup = %v (%q)", err, caTrustOperationErrorCode(err))
		}
		if commandCount(environment.fake.calls, "remove-trusted-cert") != 0 ||
			commandCount(environment.fake.calls, "delete-certificate") != 0 {
			t.Fatal("ambiguous identity-only evidence authorized trust mutation")
		}
	})

	t.Run("identity mismatch", func(t *testing.T) {
		environment := newDarwinTrustTestEnvironment(t)
		foreign, err := LoadOrCreateCA(filepath.Join(t.TempDir(), "foreign-ca"))
		if err != nil {
			t.Fatal(err)
		}
		foreignIdentity, err := loadCACertificateIdentity(foreign.CertPath())
		if err != nil {
			t.Fatal(err)
		}
		if err := persistCATrustIdentity(localCATrustIdentityPath(), foreignIdentity); err != nil {
			t.Fatal(err)
		}
		environment.fake.present[darwinSystemKeychainPath] = true
		environment.fake.trusted[darwinSystemKeychainPath] = true
		if _, migrated, err := migrateLegacyDarwinCATrustOwnership(environment.ca.CertPath()); err == nil || migrated {
			t.Fatalf("mismatched legacy state migrated: migrated=%t err=%v", migrated, err)
		}
		if _, exists, err := loadDarwinCATrustOwnership(); err != nil || exists {
			t.Fatalf("mismatched legacy state gained ownership: exists=%t err=%v", exists, err)
		}
	})
}

func TestDarwinCATrustOwnershipIsPrivateAndRejectsTampering(t *testing.T) {
	environment := newDarwinTrustTestEnvironment(t)
	record := environment.persistOwnedTrust(t, darwinCATrustLoginStore)
	info, err := os.Stat(localDarwinCATrustOwnershipPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("ownership permissions = %o, want private", info.Mode().Perm())
	}

	record.Keychain = filepath.Join(t.TempDir(), "foreign.keychain-db")
	payload, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localDarwinCATrustOwnershipPath(), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, exists, loadErr := loadDarwinCATrustOwnership(); loadErr == nil || !exists || !strings.Contains(loadErr.Error(), "outside") {
		t.Fatalf("tampered ownership = exists:%t err:%v", exists, loadErr)
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("tampered ownership was not reported cleanup-required")
	}
}
