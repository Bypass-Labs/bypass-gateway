//go:build windows

package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Test binaries do not execute the package's application main. Dispatch the
// production internal modes here so installCATrust exercises the same helper
// subprocess boundary as the shipped client.
func TestMain(m *testing.M) {
	type internalMode struct {
		prefix string
		run    func(string) error
	}
	modes := []internalMode{
		{prefix: "--windows-ca-trust-helper=", run: runWindowsCATrustHelperMode},
		{prefix: "--windows-ca-trust-launcher=", run: runWindowsCATrustLauncherMode},
	}
	var selected *internalMode
	var payload string
	for _, arg := range os.Args[1:] {
		for i := range modes {
			mode := &modes[i]
			if !strings.HasPrefix(arg, mode.prefix) {
				continue
			}
			if selected != nil {
				_, _ = fmt.Fprintln(os.Stderr, "conflicting Windows CA trust modes")
				os.Exit(2)
			}
			selected = mode
			payload = strings.TrimPrefix(arg, mode.prefix)
		}
	}
	if selected != nil {
		err := selected.run(payload)
		if err != nil {
			_, _ = fmt.Fprintln(os.Stderr, err)
			os.Exit(windowsCATrustProcessExitCode(err))
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestNativeWindowsCertificateStoreInstallIsExactAndIdempotent(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := loadCACertificate(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	identity := caIdentityForCertificate(certificate)
	store, err := windows.CertOpenStore(
		uintptr(windows.CERT_STORE_PROV_MEMORY),
		0,
		0,
		0,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	storeClosed := false
	defer func() {
		if !storeClosed {
			_ = windows.CertCloseStore(store, 0)
		}
	}()

	for attempt := 0; attempt < 2; attempt++ {
		stored, err := addCertificateToStore(store, certificate.Raw)
		if err != nil {
			t.Fatalf("native store add %d: %v", attempt+1, err)
		}
		storedDER, derErr := certificateContextDER(stored)
		storedIdentity, identityErr := certificateContextIdentity(stored)
		storedDER = bytes.Clone(storedDER)
		_ = windows.CertFreeCertificateContext(stored)
		if derErr != nil || identityErr != nil {
			t.Fatalf("inspect native store result %d: der=%v identity=%v", attempt+1, derErr, identityErr)
		}
		if !bytes.Equal(storedDER, certificate.Raw) || storedIdentity != identity {
			t.Fatalf("native store add %d returned a different certificate", attempt+1)
		}
	}

	stored, found, err := findCertificateByIdentity(store, identity)
	if err != nil || !found {
		t.Fatalf("find exact native-store certificate: found=%t err=%v", found, err)
	}
	if err := windows.CertDeleteCertificateFromStore(stored); err != nil {
		t.Fatalf("delete exact native-store certificate: %v", err)
	}
	if stored, found, err = findCertificateByIdentity(store, identity); err != nil || found {
		if stored != nil {
			_ = windows.CertFreeCertificateContext(stored)
		}
		t.Fatalf("duplicate certificate remained after one exact delete: found=%t err=%v", found, err)
	}
	closeErr := windows.CertCloseStore(store, windows.CERT_CLOSE_STORE_CHECK_FLAG)
	storeClosed = true
	if closeErr != nil {
		t.Fatalf("close native memory store without leaked contexts: %v", closeErr)
	}
}

func TestNativeWindowsMachineTrustHelperRoundTrip(t *testing.T) {
	if os.Getenv("WCF_TEST_LOCAL_MACHINE_ROOT") != "1" {
		t.Skip("set WCF_TEST_LOCAL_MACHINE_ROOT=1 to exercise the production Windows trust helper")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("native LocalMachine trust gate requires an elevated Windows test runner")
	}

	stateDir := configDir()
	if record, exists, err := loadWindowsMachineCATrustRecord(); err != nil {
		t.Fatalf("inspect preexisting machine trust ownership: %v", err)
	} else if exists {
		t.Fatalf("refusing to alter preexisting machine trust ownership for %s", record.StateDir)
	}
	ownerSID, err := currentWindowsUserSID()
	if err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID); err != nil {
		t.Fatalf("no-record machine trust recovery was not idempotent: %v", err)
	}
	if _, err := os.Lstat(stateDir); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			t.Fatalf("inspect native trust-test state directory: %v", err)
		}
		t.Fatalf("refusing to alter existing WCF state at %s", stateDir)
	}
	ca, err := LoadOrCreateCA(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := loadCACertificate(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	identity := caIdentityForCertificate(certificate)
	t.Cleanup(func() {
		if err := deleteCAIdentityFromMachineRoot(identity); err != nil {
			t.Errorf("clean exact LocalMachine root certificate: %v", err)
		}
		if record, exists, err := loadWindowsMachineCATrustRecord(); err != nil {
			t.Errorf("load native machine trust record for cleanup: %v", err)
		} else if exists && strings.EqualFold(record.StateDir, stateDir) &&
			containsCAIdentity(record.caIdentities(), identity) {
			if err := deleteWindowsMachineCATrustRecordExact(record); err != nil {
				t.Errorf("clean native machine trust ownership record: %v", err)
			}
		}
		removeEmptyWindowsWCFRegistryKeyForTest(t)
		if err := os.RemoveAll(stateDir); err != nil {
			t.Errorf("clean native trust-test state: %v", err)
		}
		for _, path := range []string{
			clientUninstallBackupDir(stateDir),
			clientUninstallBackupDir(stateDir) + ".temporarily-missing",
		} {
			if err := os.RemoveAll(path); err != nil {
				t.Errorf("clean native uninstall transaction %s: %v", path, err)
			}
		}
	})

	if present, err := machineRootContainsIdentity(identity); err != nil || present {
		t.Fatalf("preexisting exact LocalMachine certificate: present=%t err=%v", present, err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := installCATrust(ca.CertPath()); err != nil {
			t.Fatalf("production trust install %d: %v", attempt+1, err)
		}
	}
	record, exists, err := loadWindowsMachineCATrustRecordForCurrentOwner(stateDir)
	if err != nil || !exists {
		t.Fatalf("load protected machine trust ownership: exists=%t err=%v", exists, err)
	}
	if record.Phase != windowsMachineCATrustActive || len(record.caIdentities()) != 1 ||
		record.caIdentities()[0] != identity {
		t.Fatalf("unexpected protected machine trust ownership: %+v", record)
	}

	// A profile owner can rewrite recovery JSON, but that must not expand the
	// exact identities an elevated helper is allowed to remove from the machine.
	forgedCA, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	forgedIdentity, err := loadCACertificateIdentity(forgedCA.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(localCATrustIdentityPath()); err != nil {
		t.Fatal(err)
	}
	if err := persistCATrustIdentity(localCATrustIdentityPath(), forgedIdentity); err != nil {
		t.Fatal(err)
	}
	if _, err := buildEncodedWindowsCATrustRequest(windowsCATrustActionRemovePersisted); err == nil {
		t.Fatal("owner-writable profile identity was accepted as LocalMachine deletion authority")
	}
	if err := os.Remove(localCATrustIdentityPath()); err != nil {
		t.Fatal(err)
	}
	if err := persistCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		t.Fatal(err)
	}
	if present, err := machineRootContainsIdentity(identity); err != nil || !present {
		t.Fatalf("profile forgery changed protected machine trust: present=%t err=%v", present, err)
	}

	present, err := machineRootContainsIdentity(identity)
	if err != nil || !present {
		t.Fatalf("find exact certificate in LocalMachine Root: present=%t err=%v", present, err)
	}
	trusted, err := isCAIdentityTrusted(identity)
	if err != nil || !trusted {
		t.Fatalf("find exact certificate through normal Windows trust: trusted=%t err=%v", trusted, err)
	}
	leaf, err := ca.LeafCert("claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	if leaf == nil || leaf.Leaf == nil {
		t.Fatal("production CA did not mint a parsed leaf certificate")
	}
	chains, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "claude.ai"})
	if err != nil || len(chains) == 0 {
		t.Fatalf("Windows system-chain verification rejected the installed CA: chains=%d err=%v", len(chains), err)
	}

	payloads, err := readLiveUpgradeState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	transaction := uninstallTransactionRecord{
		SchemaVersion: uninstallStateSchema,
		Phase:         uninstallPhasePrepared,
		ProxyAddr:     "localhost:8400",
		DashboardAddr: "127.0.0.1:8401",
		Trust: ownedCATrustSnapshot{MachineRoot: []uninstallCATrustIdentity{
			serializeUninstallCATrustIdentity(identity),
		}},
	}
	backupDir := clientUninstallBackupDir(stateDir)
	if err := writeClientUninstallBackup(stateDir, backupDir, transaction, payloads); err != nil {
		t.Fatalf("write native machine-trust recovery transaction: %v", err)
	}
	pending := record
	pending.Phase = windowsMachineCATrustMSIPending
	if err := transitionWindowsMachineCATrustRecord(record, pending); err != nil {
		t.Fatalf("mark native machine trust pending: %v", err)
	}
	if err := deleteCAIdentityFromMachineRoot(identity); err != nil {
		t.Fatalf("remove native machine trust before recovery: %v", err)
	}

	missingBackup := backupDir + ".temporarily-missing"
	if err := os.Rename(backupDir, missingBackup); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID); err == nil {
		t.Fatal("pending machine trust recovered without its durable uninstall transaction")
	}
	if current, exists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir); err != nil ||
		!exists || current.Phase != windowsMachineCATrustMSIPending {
		t.Fatalf("failed recovery did not retain pending ownership: record=%+v exists=%t err=%v", current, exists, err)
	}
	if present, err := machineRootContainsIdentity(identity); err != nil || present {
		t.Fatalf("failed recovery changed LocalMachine trust: present=%t err=%v", present, err)
	}
	if err := os.Rename(missingBackup, backupDir); err != nil {
		t.Fatal(err)
	}
	if err := recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID); err != nil {
		t.Fatalf("recover exact pending machine trust: %v", err)
	}
	if err := recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID); err != nil {
		t.Fatalf("active machine trust recovery was not idempotent: %v", err)
	}
	record, exists, err = loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
	if err != nil || !exists || record.Phase != windowsMachineCATrustActive {
		t.Fatalf("recovered machine ownership is not active: record=%+v exists=%t err=%v", record, exists, err)
	}
	if present, err := machineRootContainsIdentity(identity); err != nil || !present {
		t.Fatalf("recovered LocalMachine trust is missing: present=%t err=%v", present, err)
	}

	pending = record
	pending.Phase = windowsMachineCATrustMSIPending
	if err := transitionWindowsMachineCATrustRecord(record, pending); err != nil {
		t.Fatalf("mark native machine trust pending for commit: %v", err)
	}
	if err := deleteCAIdentityFromMachineRoot(identity); err != nil {
		t.Fatalf("remove native machine trust before commit: %v", err)
	}
	if err := commitWindowsMSIMachineTrust(stateDir, ownerSID); err == nil {
		t.Fatal("prepared uninstall transaction authorized machine trust commit")
	}
	if current, exists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir); err != nil ||
		!exists || current.Phase != windowsMachineCATrustMSIPending {
		t.Fatalf("inconclusive commit did not retain pending ownership: record=%+v exists=%t err=%v", current, exists, err)
	}
	if err := markClientUninstallCleaned(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := commitClientUninstallState(stateDir); err != nil {
		t.Fatalf("durably commit native uninstall witness: %v", err)
	}
	if err := commitWindowsMSIMachineTrust(stateDir, ownerSID); err != nil {
		t.Fatalf("commit machine trust with durable committed witness: %v", err)
	}
	if err := commitWindowsMSIMachineTrust(stateDir, ownerSID); err != nil {
		t.Fatalf("completed machine trust commit was not idempotent: %v", err)
	}
	if current, exists, err := loadWindowsMachineCATrustRecord(); err != nil || exists {
		t.Fatalf("committed machine ownership remained: record=%+v exists=%t err=%v", current, exists, err)
	}

	// Reinstall once so the existing assertions still exercise the production
	// remove helper rather than only observing the earlier MSI commit cleanup.
	if err := installCATrust(ca.CertPath()); err != nil {
		t.Fatalf("reinstall machine trust before production removal: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := removeCATrust(ca.CertPath()); err != nil {
			t.Fatalf("production trust removal %d: %v", attempt+1, err)
		}
	}
	present, err = machineRootContainsIdentity(identity)
	if err != nil || present {
		t.Fatalf("exact LocalMachine certificate remained after removal: present=%t err=%v", present, err)
	}
	trusted, err = isCAIdentityTrusted(identity)
	if err != nil || trusted {
		t.Fatalf("normal Windows trust remained after removal: trusted=%t err=%v", trusted, err)
	}
	if record, exists, err := loadWindowsMachineCATrustRecord(); err != nil || exists {
		t.Fatalf("protected machine trust ownership remained after removal: record=%+v exists=%t err=%v", record, exists, err)
	}
	for _, path := range []string{localCATrustIdentityPath(), localCATrustCleanupMarkerPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				t.Fatalf("inspect trust cleanup evidence %s: %v", path, err)
			}
			t.Fatalf("trust cleanup evidence remained after idempotent removal: %s", path)
		}
	}
}

func TestNativeWindowsMSIInstallRootFinalizerRemovesEmptyViews(t *testing.T) {
	if os.Getenv("WCF_TEST_LOCAL_MACHINE_ROOT") != "1" {
		t.Skip("set WCF_TEST_LOCAL_MACHINE_ROOT=1 to exercise the production Windows registry finalizer")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("native MSI registry finalizer requires an elevated Windows test runner")
	}
	views := []uint32{registry.WOW64_64KEY, registry.WOW64_32KEY}
	for _, view := range views {
		key, _, err := registry.CreateKey(
			registry.LOCAL_MACHINE,
			windowsWCFRegistryKey,
			registry.ALL_ACCESS|view,
		)
		if err != nil {
			t.Fatalf("create empty MSI registry root view 0x%x: %v", view, err)
		}
		if err := key.Close(); err != nil {
			t.Fatalf("close empty MSI registry root view 0x%x: %v", view, err)
		}
	}
	t.Cleanup(func() {
		for _, view := range views {
			software, err := registry.OpenKey(
				registry.LOCAL_MACHINE,
				`SOFTWARE`,
				registry.ALL_ACCESS|view,
			)
			if err != nil {
				t.Errorf("open registry view 0x%x for cleanup: %v", view, err)
				continue
			}
			deleteErr := registry.DeleteKey(software, "WCF")
			closeErr := software.Close()
			if deleteErr != nil && !errors.Is(deleteErr, registry.ErrNotExist) {
				t.Errorf("clean MSI registry root view 0x%x: %v", view, deleteErr)
			}
			if closeErr != nil {
				t.Errorf("close registry cleanup view 0x%x: %v", view, closeErr)
			}
		}
	})

	if err := finalizeWindowsMSIInstallRoot(); err != nil {
		t.Fatalf("finalize empty MSI registry root views: %v", err)
	}
	for _, view := range views {
		key, err := registry.OpenKey(
			registry.LOCAL_MACHINE,
			windowsWCFRegistryKey,
			registry.QUERY_VALUE|view,
		)
		if err == nil {
			_ = key.Close()
			t.Fatalf("MSI registry root view 0x%x remained", view)
		}
		if !errors.Is(err, registry.ErrNotExist) {
			t.Fatalf("verify MSI registry root view 0x%x: %v", view, err)
		}
	}
}

// The production helper owns only the CATrust child. On an installed client,
// Windows Installer also owns values beneath the WCF parent, so production code
// must not remove that parent. This native test runs without the MSI and must
// remove the empty parent that its own registry fixture created.
func removeEmptyWindowsWCFRegistryKeyForTest(t *testing.T) {
	t.Helper()
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		windowsWCFRegistryKey,
		registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY,
	)
	if errors.Is(err, registry.ErrNotExist) {
		return
	}
	if err != nil {
		t.Errorf("open native trust-test registry parent for cleanup: %v", err)
		return
	}
	valueNames, valuesErr := key.ReadValueNames(-1)
	subKeyNames, subKeysErr := key.ReadSubKeyNames(-1)
	closeErr := key.Close()
	if valuesErr != nil || subKeysErr != nil || closeErr != nil {
		t.Errorf(
			"inspect native trust-test registry parent for cleanup: values=%v subkeys=%v close=%v",
			valuesErr,
			subKeysErr,
			closeErr,
		)
		return
	}
	if len(valueNames) != 0 || len(subKeyNames) != 0 {
		t.Errorf(
			"native trust test left non-empty WCF registry state: values=%v subkeys=%v",
			valueNames,
			subKeyNames,
		)
		return
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, windowsWCFRegistryKey); err != nil &&
		!errors.Is(err, registry.ErrNotExist) {
		t.Errorf("remove empty native trust-test registry parent: %v", err)
	}
}

func TestWindowsUncertainTrustHelperIsNotConclusive(t *testing.T) {
	if code := windowsCATrustProcessExitCode(errWindowsCATrustCleanupUncertain); code != windowsCATrustUncertainExitCode {
		t.Fatalf("uncertain helper exit code = %d, want %d", code, windowsCATrustUncertainExitCode)
	}
	err := &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errWindowsCATrustCleanupUncertain}
	if isConclusiveWindowsCATrustMutation(err) {
		t.Fatal("an elevated helper that may still be alive was treated as conclusively stopped")
	}
}

func machineRootContainsIdentity(identity caCertificateIdentity) (bool, error) {
	store, err := openLocalMachineRootStore()
	if err != nil {
		return false, err
	}
	defer windows.CertCloseStore(store, 0)
	context, found, err := findCertificateByIdentity(store, identity)
	if context != nil {
		_ = windows.CertFreeCertificateContext(context)
	}
	return found, err
}
