package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUpgradeStateRoundTripPreservesOnlyAllowlistedFiles(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	want := map[string]string{
		"client-config.json":    `{"auth_token":"secret"}`,
		"policy-v2-lkg.json":    `{ "bundle": "signed" }`,
		"quota-state.json":      `{"schema_version":1}`,
		caTrustIdentityFileName: `{"schema_version":1,"sha1":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","sha256":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}`,
		"ca/wfca.crt":           "certificate",
		"ca/wfca.key":           "private-key",
	}
	for path, contents := range want {
		writeUpgradeTestFile(t, stateDir, path, contents)
	}
	writeUpgradeTestFile(t, stateDir, "wcf-client.log", "must-not-be-backed-up")
	writeUpgradeTestFile(t, stateDir, ".policy-v2-lkg-stale", "temporary")

	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatalf("prepare upgrade state: %v", err)
	}
	backupDir := clientUpgradeBackupDir(stateDir)
	if got, wantPath := backupDir, filepath.Join(filepath.Dir(stateDir), "WCF-upgrade-backup"); got != wantPath {
		t.Fatalf("backup path = %q, want %q", got, wantPath)
	}
	for _, excluded := range []string{"wcf-client.log", ".policy-v2-lkg-stale"} {
		if _, err := os.Stat(filepath.Join(backupDir, excluded)); !os.IsNotExist(err) {
			t.Fatalf("excluded file %s was copied to backup", excluded)
		}
	}
	assertUpgradeTestMode(t, backupDir, 0o700)
	assertUpgradeTestMode(t, filepath.Join(backupDir, "client-config.json"), 0o600)
	assertUpgradeTestMode(t, filepath.Join(backupDir, "ca", "wfca.crt"), 0o600)

	for path := range want {
		if err := os.Remove(filepath.Join(stateDir, filepath.FromSlash(path))); err != nil {
			t.Fatal(err)
		}
	}
	if err := restoreClientUpgradeState(stateDir); err != nil {
		t.Fatalf("restore upgrade state: %v", err)
	}
	for path, expected := range want {
		data, err := os.ReadFile(filepath.Join(stateDir, filepath.FromSlash(path)))
		if err != nil || string(data) != expected {
			t.Fatalf("restored %s = (%q, %v), want %q", path, data, err, expected)
		}
	}
	if _, err := os.Stat(backupDir); !os.IsNotExist(err) {
		t.Fatalf("successful restore retained backup: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(stateDir, "wcf-client.log")); err != nil || string(data) != "must-not-be-backed-up" {
		t.Fatalf("unmanaged log changed: (%q, %v)", data, err)
	}
	assertUpgradeTestMode(t, filepath.Join(stateDir, "client-config.json"), 0o600)
	assertUpgradeTestMode(t, filepath.Join(stateDir, "policy-v2-lkg.json"), 0o600)
	assertUpgradeTestMode(t, filepath.Join(stateDir, "quota-state.json"), 0o600)
	assertUpgradeTestMode(t, filepath.Join(stateDir, caTrustIdentityFileName), 0o600)
	assertUpgradeTestMode(t, filepath.Join(stateDir, "ca", "wfca.crt"), 0o644)
	assertUpgradeTestMode(t, filepath.Join(stateDir, "ca", "wfca.key"), 0o600)
}

func TestPrepareUpgradeStateRefreshesStaleSnapshotWhenLiveStateIsIntact(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	original := upgradeTestConfig("original")
	newer := upgradeTestConfig("partial-new-state")
	writeUpgradeTestFile(t, stateDir, "client-config.json", original)
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	writeUpgradeTestFile(t, stateDir, "client-config.json", newer)
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatalf("repeat prepare: %v", err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := restoreClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(stateDir, "client-config.json"))
	if err != nil || string(data) != newer {
		t.Fatalf("recovery snapshot = (%q, %v), want refreshed state", data, err)
	}
}

func TestStartupRecoveryKeepsNewerIntactLiveStateAfterRollback(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	want := map[string]string{
		"client-config.json": upgradeTestConfig("new-enrollment"),
		"policy-v2-lkg.json": "new-policy",
		roleQuotaStateFile:   "new-quota",
		"ca/wfca.crt":        "new-certificate",
		"ca/wfca.key":        "new-private-key",
	}
	for path := range want {
		contents := "old-" + path
		if path == "client-config.json" {
			contents = upgradeTestConfig("old-enrollment")
		}
		writeUpgradeTestFile(t, stateDir, path, contents)
	}
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	for path, contents := range want {
		writeUpgradeTestFile(t, stateDir, path, contents)
	}

	recovered, err := recoverClientUpgradeStateIfPresent(stateDir)
	if err != nil || !recovered {
		t.Fatalf("startup rollback resolution = (%v, %v), want true, nil", recovered, err)
	}
	for path, expected := range want {
		data, readErr := os.ReadFile(filepath.Join(stateDir, filepath.FromSlash(path)))
		if readErr != nil || string(data) != expected {
			t.Fatalf("live %s = (%q, %v), want newer value %q", path, data, readErr, expected)
		}
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); !os.IsNotExist(err) {
		t.Fatalf("stale rollback snapshot was not removed: %v", err)
	}
}

func TestStartupRecoveryRestoresValidInterruptedUpgrade(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	enrollment := upgradeTestConfig("enrollment")
	writeUpgradeTestFile(t, stateDir, "client-config.json", enrollment)
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", "signed-policy")
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "policy-v2-lkg.json")); err != nil {
		t.Fatal(err)
	}
	recovered, err := recoverClientUpgradeStateIfPresent(stateDir)
	if err != nil || !recovered {
		t.Fatalf("startup recovery = (%v, %v), want true, nil", recovered, err)
	}
	for path, want := range map[string]string{
		"client-config.json": enrollment, "policy-v2-lkg.json": "signed-policy",
	} {
		data, err := os.ReadFile(filepath.Join(stateDir, path))
		if err != nil || string(data) != want {
			t.Fatalf("recovered %s = (%q, %v), want %q", path, data, err, want)
		}
	}
	recovered, err = recoverClientUpgradeStateIfPresent(stateDir)
	if err != nil || recovered {
		t.Fatalf("second startup recovery = (%v, %v), want false, nil", recovered, err)
	}
}

func TestStartupRecoveryRepairsConfigWithoutOverwritingNewerLiveState(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	config := upgradeTestConfig("recover-config")
	writeUpgradeTestFile(t, stateDir, "client-config.json", config)
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", "old-policy")
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	writeUpgradeTestFile(t, stateDir, "client-config.json", `{`)
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", "new-policy")

	recovered, err := recoverClientUpgradeStateIfPresent(stateDir)
	if err != nil || !recovered {
		t.Fatalf("startup recovery = (%t, %v)", recovered, err)
	}
	if data, err := os.ReadFile(filepath.Join(stateDir, "client-config.json")); err != nil || string(data) != config {
		t.Fatalf("invalid config was not repaired: (%q, %v)", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(stateDir, "policy-v2-lkg.json")); err != nil || string(data) != "new-policy" {
		t.Fatalf("recovery overwrote newer live policy: (%q, %v)", data, err)
	}
}

func TestStartupRecoveryFailsClosedOnTamperedBackup(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("enrollment"))
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	backupConfig := filepath.Join(clientUpgradeBackupDir(stateDir), "client-config.json")
	tampered, err := os.ReadFile(backupConfig)
	if err != nil {
		t.Fatal(err)
	}
	tampered[len(tampered)-2] ^= 1
	if err := os.WriteFile(backupConfig, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	recovered, err := recoverClientUpgradeStateIfPresent(stateDir)
	if err == nil || !recovered || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("tampered startup recovery = (%v, %v)", recovered, err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); !os.IsNotExist(err) {
		t.Fatalf("tampered startup recovery published live state: %v", err)
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); err != nil {
		t.Fatalf("tampered startup recovery discarded backup: %v", err)
	}
}

func TestRestoreUpgradeStateRejectsTamperingBeforePublishingAnything(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("config"))
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", "policy")
	writeUpgradeTestFile(t, stateDir, roleQuotaStateFile, "quota")
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clientUpgradeBackupDir(stateDir), "policy-v2-lkg.json"), []byte("tamper"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stateDir, "policy-v2-lkg.json")); err != nil {
		t.Fatal(err)
	}
	err := restoreClientUpgradeState(stateDir)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("restore error = %v, want checksum mismatch", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); !os.IsNotExist(err) {
		t.Fatalf("restore published a file before validating all checksums: %v", err)
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); err != nil {
		t.Fatalf("failed restore did not retain backup: %v", err)
	}
}

func TestRestoreUpgradeStateRejectsSymlinkAndUnknownManifestPath(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "WCF")
		writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("config"))
		if err := prepareClientUpgradeState(stateDir); err != nil {
			t.Fatal(err)
		}
		backupFile := filepath.Join(clientUpgradeBackupDir(stateDir), "client-config.json")
		if err := os.Remove(backupFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(stateDir, "client-config.json"), backupFile); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := restoreClientUpgradeState(stateDir); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("symlink restore error = %v", err)
		}
	})

	t.Run("unknown-path", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "WCF")
		writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("config"))
		if err := prepareClientUpgradeState(stateDir); err != nil {
			t.Fatal(err)
		}
		manifestPath := filepath.Join(clientUpgradeBackupDir(stateDir), "manifest.json")
		data, err := os.ReadFile(manifestPath)
		if err != nil {
			t.Fatal(err)
		}
		var manifest upgradeStateManifest
		if err := json.Unmarshal(data, &manifest); err != nil {
			t.Fatal(err)
		}
		manifest.Files[0].Path = "../outside.json"
		data, _ = json.Marshal(manifest)
		if err := os.WriteFile(manifestPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restoreClientUpgradeState(stateDir); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Fatalf("unknown path restore error = %v", err)
		}
	})
}

func TestUpgradeArtifactCleanupRemovesBackupAndStagingOnly(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	writeUpgradeTestFile(t, stateDir, "client-config.json", upgradeTestConfig("config"))
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(filepath.Dir(stateDir), ".WCF-upgrade-staging-leftover")
	if err := os.MkdirAll(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := removeClientUpgradeArtifacts(stateDir); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{clientUpgradeBackupDir(stateDir), staging} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("upgrade artifact still exists at %s: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatalf("artifact cleanup removed live state: %v", err)
	}
}

func TestLegacyUninstallCleanupPreservesUpgradeRecoveryState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)
	t.Setenv("USERPROFILE", home)
	stateDir := configDir()
	config := upgradeTestConfig("config")
	writeUpgradeTestFile(t, stateDir, "client-config.json", config)
	writeUpgradeTestFile(t, stateDir, "policy-v2-lkg.json", "policy")
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	bypass, err := shouldBypassLegacyUpgradeCleanup(stateDir, false)
	if err != nil || !bypass {
		t.Fatalf("legacy cleanup bypass = (%v, %v), want true, nil", bypass, err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); err != nil {
		t.Fatalf("bypass changed live config: %v", err)
	}
	bypass, err = shouldBypassLegacyUpgradeCleanup(stateDir, true)
	if err != nil || bypass {
		t.Fatalf("explicit true-uninstall bypass = (%v, %v), want false, nil", bypass, err)
	}
	if err := removeClientCredentialConfig(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "client-config.json")); !os.IsNotExist(err) {
		t.Fatalf("legacy cleanup retained live config: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, roleQuotaStateFile)); !os.IsNotExist(err) {
		t.Fatalf("legacy cleanup retained live quota state: %v", err)
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); err != nil {
		t.Fatalf("legacy cleanup removed upgrade recovery state: %v", err)
	}
	if err := removeClientUpgradeArtifacts(stateDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(clientUpgradeBackupDir(stateDir)); !os.IsNotExist(err) {
		t.Fatalf("opt-in upgrade cleanup retained backup: %v", err)
	}
}

func TestLegacyUninstallCleanupRejectsInvalidBackupBeforeMutation(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "WCF")
	config := upgradeTestConfig("config")
	writeUpgradeTestFile(t, stateDir, "client-config.json", config)
	if err := prepareClientUpgradeState(stateDir); err != nil {
		t.Fatal(err)
	}
	backupConfig := filepath.Join(clientUpgradeBackupDir(stateDir), "client-config.json")
	tampered, err := os.ReadFile(backupConfig)
	if err != nil {
		t.Fatal(err)
	}
	tampered[len(tampered)-2] ^= 1
	if err := os.WriteFile(backupConfig, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	bypass, err := shouldBypassLegacyUpgradeCleanup(stateDir, false)
	if err == nil || bypass || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("invalid backup bypass = (%v, %v)", bypass, err)
	}
	data, readErr := os.ReadFile(filepath.Join(stateDir, "client-config.json"))
	if readErr != nil || string(data) != config {
		t.Fatalf("invalid-backup check mutated live state: (%q, %v)", data, readErr)
	}
}

func writeUpgradeTestFile(t *testing.T, root, relative, contents string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func upgradeTestConfig(marker string) string {
	return `{"proxy_addr":"localhost:8400","dashboard_addr":"127.0.0.1:8401","email":"` + marker + `"}`
}

func assertUpgradeTestMode(t *testing.T, path string, expected os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != expected {
		t.Fatalf("mode for %s = %o, want %o", path, got, expected)
	}
}
