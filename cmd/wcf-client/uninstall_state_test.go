package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUninstallTransactionRollbackRestoresDurableState(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	config := upgradeTestConfig("before-uninstall")
	writeUpgradeTestFile(t, stateDir, "client-config.json", config)
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", `{"policy":"signed"}`)

	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatalf("prepare uninstall: %v", err)
	}
	record, _, err := loadClientUninstallBackup(clientUninstallBackupDir(stateDir))
	if err != nil || record.Phase != uninstallPhasePrepared {
		t.Fatalf("prepared transaction = (%+v, %v)", record, err)
	}
	if err := markClientUninstallCleaned(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := rollbackClientUninstallState(stateDir); err != nil {
		t.Fatalf("rollback uninstall: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "client-config.json"))
	if err != nil || string(data) != config {
		t.Fatalf("restored config = (%q, %v), want %q", data, err, config)
	}
	if _, err := os.Stat(clientUninstallBackupDir(stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback retained transaction: %v", err)
	}
}

func TestCommittedUninstallLeftoverIsNeverRestored(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("must-not-return"))
	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := markClientUninstallCleaned(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := commitClientUninstallState(stateDir); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected commit deletion failure")
	err := finalizeClientUninstallStateWithRemove(stateDir, func(string) error { return injected })
	if !errors.Is(err, injected) {
		t.Fatalf("commit error = %v, want injected failure", err)
	}
	record, _, err := loadClientUninstallBackup(clientUninstallBackupDir(stateDir))
	if err != nil || record.Phase != uninstallPhaseCommitted {
		t.Fatalf("failed deletion did not retain committed marker: (%+v, %v)", record, err)
	}
	recovered, err := recoverClientUninstallStateIfPresent(stateDir)
	if err != nil || !recovered {
		t.Fatalf("committed-leftover recovery = (%t, %v)", recovered, err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup resurrected committed credentials: %v", err)
	}
}

func TestCommitStartedUninstallResumesWithoutRollback(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("commit-resume"))
	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := markClientUninstallCleaned(stateDir); err != nil {
		t.Fatal(err)
	}
	backupDir := clientUninstallBackupDir(stateDir)
	if err := updateClientUninstallPhase(backupDir, uninstallPhaseCommitted); err == nil {
		t.Fatal("cleaned transaction skipped the durable commit-started phase")
	}
	if err := updateClientUninstallPhase(backupDir, uninstallPhaseCommitStarted); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := rollbackClientUninstallState(stateDir); err == nil {
		t.Fatal("commit-started uninstall was allowed to resurrect removed state")
	}

	if err := commitClientUninstallState(stateDir); err != nil {
		t.Fatalf("resume commit-started uninstall: %v", err)
	}
	record, _, err := loadClientUninstallBackup(backupDir)
	if err != nil || record.Phase != uninstallPhaseCommitted {
		t.Fatalf("resumed uninstall witness = (%+v, %v)", record, err)
	}
	if err := finalizeClientUninstallState(stateDir); err != nil {
		t.Fatalf("finalize resumed uninstall: %v", err)
	}
	if err := finalizeClientUninstallState(stateDir); err != nil {
		t.Fatalf("repeat uninstall finalizer: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("commit retry resurrected removed client state: %v", err)
	}
}

func TestLaterUninstallResolvesAbruptCommitInterruption(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("abrupt-commit"))
	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := markClientUninstallCleaned(stateDir); err != nil {
		t.Fatal(err)
	}
	backupDir := clientUninstallBackupDir(stateDir)
	if err := updateClientUninstallPhase(backupDir, uninstallPhaseCommitStarted); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}

	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatalf("later uninstall did not resolve commit-started residue: %v", err)
	}
	record, _, err := loadClientUninstallBackup(backupDir)
	if err != nil || record.Phase != uninstallPhasePrepared {
		t.Fatalf("later uninstall transaction = (%+v, %v), want fresh prepared state", record, err)
	}
}

func TestUninstallTransactionTamperingFailsClosed(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("tamper"))
	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatal(err)
	}
	backupConfig := filepath.Join(clientUninstallBackupDir(stateDir), uninstallStateDirectory, "client-config.json")
	data, err := os.ReadFile(backupConfig)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-2] ^= 1
	if err := os.WriteFile(backupConfig, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	err = rollbackClientUninstallState(stateDir)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("tampered rollback error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tampered transaction published state: %v", err)
	}
}

func TestUninstallTransactionRejectsLegacyTrustSchema(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("legacy-schema"))
	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(clientUninstallBackupDir(stateDir), uninstallTransactionFile)
	data, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	legacy := strings.Replace(string(data), `"schema_version": 2`, `"schema_version": 1`, 1)
	if legacy == string(data) {
		t.Fatal("prepared uninstall transaction did not use schema 2")
	}
	if err := os.WriteFile(recordPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadClientUninstallBackup(clientUninstallBackupDir(stateDir)); err == nil ||
		!strings.Contains(err.Error(), "unsupported uninstall transaction schema 1") {
		t.Fatalf("legacy uninstall transaction error = %v", err)
	}
}

func TestTrustedUninstallRequiresRestorableCertificatePair(t *testing.T) {
	placeholderIdentity := uninstallCATrustIdentity{
		SHA1: strings.Repeat("A", 40), SHA256: strings.Repeat("B", 64),
	}
	trusted := ownedCATrustSnapshot{MachineRoot: []uninstallCATrustIdentity{placeholderIdentity}}
	for name, payloads := range map[string][]upgradeStatePayload{
		"none":             nil,
		"certificate only": {{spec: upgradeStateFileSpec{path: "ca/wfca.crt"}, data: []byte("cert")}},
		"key only":         {{spec: upgradeStateFileSpec{path: "ca/wfca.key"}, data: []byte("key")}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateRestorableTLSState(trusted, payloads); err == nil {
				t.Fatal("trusted CA without complete rollback material was accepted")
			}
		})
	}
	legacyWithoutPair := ownedCATrustSnapshot{
		LegacyCurrentUserRoot: []uninstallCATrustIdentity{placeholderIdentity},
	}
	if err := validateRestorableTLSState(legacyWithoutPair, nil); err != nil {
		t.Fatalf("untouched legacy CurrentUser trust required machine rollback material: %v", err)
	}
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	certData, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	keyData, err := os.ReadFile(filepath.Join(filepath.Dir(ca.CertPath()), "wfca.key"))
	if err != nil {
		t.Fatal(err)
	}
	complete := []upgradeStatePayload{
		{spec: upgradeStateFileSpec{path: "ca/wfca.crt"}, data: certData},
		{spec: upgradeStateFileSpec{path: "ca/wfca.key"}, data: keyData},
	}
	identity, err := loadCACertificateIdentity(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	trusted = ownedCATrustSnapshot{
		MachineRoot: []uninstallCATrustIdentity{serializeUninstallCATrustIdentity(identity)},
	}
	if err := validateRestorableTLSState(trusted, complete); err != nil {
		t.Fatalf("complete CA rollback material rejected: %v", err)
	}
	legacyOnly := ownedCATrustSnapshot{
		LegacyCurrentUserRoot: []uninstallCATrustIdentity{serializeUninstallCATrustIdentity(identity)},
	}
	if err := validateRestorableTLSState(legacyOnly, complete); err != nil {
		t.Fatalf("restorable legacy-only trust rejected: %v", err)
	}
	otherIdentity := identity
	otherIdentity.SHA256 = strings.Repeat("C", 64)
	widened := ownedCATrustSnapshot{
		MachineRoot: []uninstallCATrustIdentity{serializeUninstallCATrustIdentity(otherIdentity)},
	}
	if err := validateRestorableTLSState(widened, complete); err == nil {
		t.Fatal("machine trust outside the rollback certificate identity was accepted")
	}
}

func TestFreshUnusedProfileCanUninstallButUnknownStateCannot(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	writeUpgradeTestFile(t, stateDir, "wcf-client.log", "startup log")
	if _, err := LoadOrCreateCA(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := validateClientUninstallState(stateDir); err != nil {
		t.Fatalf("known unused profile rejected: %v", err)
	}
	writeUpgradeTestFile(t, stateDir, "unexpected.json", `{}`)
	if err := validateClientUninstallState(stateDir); err == nil {
		t.Fatal("unknown config-less profile state was accepted")
	}
}

func TestUninstallOwnershipRefusalsDoNotCreateTransaction(t *testing.T) {
	injected := errors.New("injected ownership check failure")
	for _, operation := range []struct {
		name string
		run  func(string) error
	}{
		{"validate", validateClientUninstallState},
		{"prepare", prepareClientUninstallState},
	} {
		t.Run(operation.name, func(t *testing.T) {
			for _, refusal := range []string{"routing capture", "trust capture", "orphaned routing", "trust without ownership"} {
				t.Run(refusal, func(t *testing.T) {
					stateDir := uninstallTestStateDir(t)
					switch refusal {
					case "routing capture":
						writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("routing-refusal"))
						uninstallCaptureRoutingSnapshot = func(_, _, _ string) (ownedRoutingSnapshot, error) {
							return ownedRoutingSnapshot{}, injected
						}
					case "trust capture":
						writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("trust-refusal"))
						uninstallCaptureCATrustSnapshot = func(string) (ownedCATrustSnapshot, error) {
							return ownedCATrustSnapshot{}, injected
						}
					case "orphaned routing":
						uninstallValidateNoOrphanedRouting = func() error { return injected }
					case "trust without ownership":
						ca, err := LoadOrCreateCA(stateDir)
						if err != nil {
							t.Fatal(err)
						}
						identity, err := loadCACertificateIdentity(ca.CertPath())
						if err != nil {
							t.Fatal(err)
						}
						uninstallCaptureCATrustSnapshot = func(string) (ownedCATrustSnapshot, error) {
							return ownedCATrustSnapshot{MachineRoot: []uninstallCATrustIdentity{
								serializeUninstallCATrustIdentity(identity),
							}}, nil
						}
					}
					err := operation.run(stateDir)
					if refusal == "trust without ownership" {
						if err == nil || !strings.Contains(err.Error(), "CA trust is active but client ownership configuration is missing") {
							t.Fatalf("active trust without ownership error = %v", err)
						}
					} else if !errors.Is(err, injected) {
						t.Fatalf("ownership refusal = %v, want injected failure", err)
					}
					if _, err := os.Lstat(clientUninstallBackupDir(stateDir)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("ownership refusal created uninstall transaction: %v", err)
					}
				})
			}
		})
	}
}

func TestFinalizedUninstallRemovesOnlyRuntimeProfileShell(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	for name, contents := range map[string]string{
		"wcf-client.log":        "uninstall log",
		".ca-startup.lock":      "",
		".client-instance.lock": "",
	} {
		writeUpgradeTestFile(t, stateDir, name, contents)
	}
	if err := os.MkdirAll(filepath.Join(stateDir, "ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := finalizeClientUninstallProfile(stateDir); err != nil {
		t.Fatalf("finalize runtime profile shell: %v", err)
	}
	if _, err := os.Lstat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("runtime profile shell remained: %v", err)
	}
	if err := finalizeClientUninstallProfile(stateDir); err != nil {
		t.Fatalf("repeat runtime profile finalization: %v", err)
	}
}

func TestFinalizedUninstallRetainsUnknownProfileWithoutPartialDeletion(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	logPath := filepath.Join(stateDir, "wcf-client.log")
	writeUpgradeTestFile(t, stateDir, "wcf-client.log", "retain until ownership is certain")
	writeUpgradeTestFile(t, stateDir, "unknown-state.json", `{}`)

	err := finalizeClientUninstallProfile(stateDir)
	if err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("unknown finalized profile error = %v", err)
	}
	if contents, err := os.ReadFile(logPath); err != nil || string(contents) != "retain until ownership is certain" {
		t.Fatalf("profile preflight partially deleted owned state: contents=%q err=%v", contents, err)
	}
}

func TestUninstallPreparationRecoversValidatedUpgradeSnapshot(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	config := `{"proxy_addr":"127.0.0.1:19400","dashboard_addr":"127.0.0.1:19401","email":"upgrade"}`
	writeUpgradeTestFile(t, stateDir, "client-config.json", config)
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := validateClientUninstallState(stateDir); err != nil {
		t.Fatalf("validated upgrade recovery rejected: %v", err)
	}
	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatalf("prepare after interrupted upgrade: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "client-config.json"))
	if err != nil || string(data) != config {
		t.Fatalf("upgrade state not recovered before uninstall: (%q, %v)", data, err)
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("upgrade snapshot remained after recovery: %v", err)
	}
}

func TestUninstallPreparationDiscardsStaleUpgradeSnapshot(t *testing.T) {
	stateDir := uninstallTestStateDir(t)
	oldConfig := upgradeTestConfig("old-upgrade-state")
	newConfig := upgradeTestConfig("new-live-state")
	writeUpgradeTestFile(t, stateDir, "client-config.json", oldConfig)
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", `{"policy":"old-snapshot"}`)
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	writeUpgradeTestFile(t, stateDir, "client-config.json", newConfig)
	if err := os.Remove(filepath.Join(stateDir, "policy-v2-lkg.json")); err != nil {
		t.Fatal(err)
	}

	if err := prepareClientUninstallState(stateDir); err != nil {
		t.Fatalf("prepare with stale upgrade snapshot: %v", err)
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale upgrade snapshot survived uninstall preparation: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(stateDir, "client-config.json")); err != nil || string(data) != newConfig {
		t.Fatalf("stale upgrade recovery replaced newer live config: (%q, %v)", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(stateDir, "policy-v2-lkg.json")); err != nil || string(data) != `{"policy":"old-snapshot"}` {
		t.Fatalf("stale upgrade recovery did not restore missing policy: (%q, %v)", data, err)
	}
	if err := markClientUninstallCleaned(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if recovered, err := recoverClientUpgradeStateIfPresent(stateDir); err != nil || recovered {
		t.Fatalf("stale upgrade recovery remained = (%t, %v)", recovered, err)
	}
	if recovered, err := recoverClientUninstallStateIfPresent(stateDir); err != nil || !recovered {
		t.Fatalf("uninstall recovery = (%t, %v)", recovered, err)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "client-config.json"))
	if err != nil || string(data) != newConfig {
		t.Fatalf("rollback restored config = (%q, %v), want newest live state", data, err)
	}
}

func uninstallTestStateDir(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	t.Setenv("USERPROFILE", home)
	// t.Setenv also prevents parallel use of these process-wide dependencies.
	// Empty snapshots keep rollback/commit/finalization out of OS routing and
	// certificate stores; the durable filesystem transaction remains real.
	routing, trust, orphaned := uninstallCaptureRoutingSnapshot, uninstallCaptureCATrustSnapshot, uninstallValidateNoOrphanedRouting
	t.Cleanup(func() {
		uninstallCaptureRoutingSnapshot = routing
		uninstallCaptureCATrustSnapshot = trust
		uninstallValidateNoOrphanedRouting = orphaned
	})
	uninstallCaptureRoutingSnapshot = func(_, _, _ string) (ownedRoutingSnapshot, error) {
		return ownedRoutingSnapshot{}, nil
	}
	uninstallCaptureCATrustSnapshot = func(string) (ownedCATrustSnapshot, error) {
		return ownedCATrustSnapshot{}, nil
	}
	uninstallValidateNoOrphanedRouting = func() error { return nil }
	return configDir()
}
