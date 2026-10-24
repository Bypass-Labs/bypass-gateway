//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type linuxNSSActualTestEnv struct {
	*linuxTrustTestEnv
	certutil string
}

func newLinuxNSSActualTestEnv(t *testing.T) *linuxNSSActualTestEnv {
	t.Helper()
	testEnv := &linuxNSSActualTestEnv{linuxTrustTestEnv: newLinuxTrustTestEnv(t, "debian")}
	for _, candidate := range []string{"/usr/bin/certutil", "/usr/sbin/certutil"} {
		if err := validateLinuxNSSRootExecutable(candidate); err == nil {
			testEnv.certutil = candidate
			break
		}
	}
	if testEnv.certutil == "" {
		t.Skip("native NSS lifecycle requires root-owned certutil from libnss3-tools or nss-tools")
	}
	linuxNSSCertutilCandidates = []string{testEnv.certutil}
	linuxNSSCurrentUID = func() int { return os.Getuid() }
	linuxNSSCurrentEUID = func() int { return os.Geteuid() }
	linuxNSSCurrentHome = func() (string, error) { return testEnv.home, nil }
	return testEnv
}

func (testEnv *linuxNSSActualTestEnv) enableNativeBrowser(t *testing.T) linuxNSSStore {
	t.Helper()
	browser := filepath.Join(testEnv.home, "installed", "chromium")
	if err := os.MkdirAll(filepath.Dir(browser), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(browser, []byte("test browser marker\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	linuxNSSNativeBrowserCandidates = []string{browser}
	stores, err := discoverLinuxNSSStores()
	if err != nil || len(stores) != 1 || stores[0].Kind != linuxNSSStoreNative {
		t.Fatalf("native NSS discovery = %#v, %v", stores, err)
	}
	return stores[0]
}

func (testEnv *linuxNSSActualTestEnv) configureSnap(t *testing.T, revision string, createUserRoot bool) linuxNSSStore {
	t.Helper()
	linuxNSSNativeBrowserCandidates = nil
	mountRoot := filepath.Join(testEnv.systemRoot, "snap")
	linuxNSSSnapMountRoot = mountRoot
	revisionRoot := filepath.Join(mountRoot, linuxNSSChromiumSnap, revision)
	if err := os.MkdirAll(filepath.Join(revisionRoot, "meta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(revisionRoot, "meta", "snap.yaml"), []byte("name: chromium\nconfinement: strict\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(mountRoot, linuxNSSChromiumSnap, linuxNSSCurrentLink)
	if err := os.Symlink(revision, current); err != nil {
		t.Fatal(err)
	}
	if createUserRoot {
		if err := os.MkdirAll(filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, revision), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(revision, filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)); err != nil {
			t.Fatal(err)
		}
	}
	stores, err := discoverLinuxNSSStores()
	if err != nil || len(stores) != 1 || stores[0].Kind != linuxNSSStoreSnap || stores[0].Revision != revision {
		t.Fatalf("snap NSS discovery = %#v, %v", stores, err)
	}
	return stores[0]
}

func assertLinuxNSSIdentity(t *testing.T, store linuxNSSStore, identity caCertificateIdentity, want bool) []linuxNSSCertificate {
	t.Helper()
	store.MissingRoot = false
	store.MissingAlias = false
	certificates, err := inspectLinuxNSSDatabase(store)
	if err != nil {
		t.Fatalf("inspect NSS store %s: %v", store.ID, err)
	}
	if got := linuxNSSCertificatesTrustIdentity(certificates, identity); got != want {
		t.Fatalf("NSS store %s trusts %s = %v, want %v", store.ID, identity.SHA256, got, want)
	}
	return certificates
}

func TestLinuxNSSNativeExactLifecyclePreservesForeignNickname(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := ensureLinuxNSSDatabase(store); err != nil {
		t.Fatal(err)
	}
	targetIdentity := caIdentityForCertificate(testEnv.ca.caCert)
	foreign, err := LoadOrCreateCA(filepath.Join(testEnv.home, "foreign"))
	if err != nil {
		t.Fatal(err)
	}
	preferredNickname := "WebCook Firewall CA [" + targetIdentity.SHA256 + "]"
	if err := importLinuxNSSCertificateFromPath(store, preferredNickname, linuxNSSPreferredTrust, foreign.CertPath()); err != nil {
		t.Fatal(err)
	}
	foreignIdentity := caIdentityForCertificate(foreign.caCert)

	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install native NSS trust: %v", err)
	}
	if !isCATrusted(testEnv.ca.CertPath()) || isCATrustCleanupRequired() {
		t.Fatal("native browser trust was not reported clean and ready")
	}
	certificates := assertLinuxNSSIdentity(t, store, targetIdentity, true)
	foreignCertificate, exists := linuxNSSCertificateByNickname(certificates, preferredNickname)
	if !exists || foreignCertificate.Identity != foreignIdentity {
		t.Fatal("foreign same-nickname certificate was overwritten")
	}
	ownership, exists, err := loadLinuxNSSOwnership(testEnv.stateDir)
	if err != nil || !exists || len(ownership.Certificates) != 1 || ownership.Certificates[0].Nickname == preferredNickname {
		t.Fatalf("collision-safe ownership = %#v, %v, %v", ownership, exists, err)
	}
	if info, err := os.Lstat(linuxNSSOwnershipPath(testEnv.stateDir)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("NSS ownership ledger permissions = %v, %v", info, err)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("idempotent NSS install: %v", err)
	}
	certificates = assertLinuxNSSIdentity(t, store, targetIdentity, true)
	targets := 0
	for _, certificate := range certificates {
		if certificate.Identity == targetIdentity {
			targets++
		}
	}
	if targets != 1 {
		t.Fatalf("idempotent install left %d exact target certificates", targets)
	}

	for _, name := range []string{"wfca.crt", "wfca.key"} {
		if err := os.Remove(filepath.Join(testEnv.stateDir, "ca", name)); err != nil {
			t.Fatal(err)
		}
	}
	replacement, err := LoadOrCreateCA(testEnv.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	replacementIdentity := caIdentityForCertificate(replacement.caCert)
	if err := installCATrust(replacement.CertPath()); err != nil {
		t.Fatalf("rotate native NSS trust: %v", err)
	}
	assertLinuxNSSIdentity(t, store, targetIdentity, false)
	certificates = assertLinuxNSSIdentity(t, store, replacementIdentity, true)
	foreignCertificate, exists = linuxNSSCertificateByNickname(certificates, preferredNickname)
	if !exists || foreignCertificate.Identity != foreignIdentity {
		t.Fatal("rotation removed the foreign same-nickname certificate")
	}
	if err := removeCATrust(replacement.CertPath()); err != nil {
		t.Fatalf("remove native NSS trust: %v", err)
	}
	certificates = assertLinuxNSSIdentity(t, store, replacementIdentity, false)
	foreignCertificate, exists = linuxNSSCertificateByNickname(certificates, preferredNickname)
	if !exists || foreignCertificate.Identity != foreignIdentity {
		t.Fatal("cleanup removed the foreign same-nickname certificate")
	}
	if _, exists, err := loadLinuxNSSOwnership(testEnv.stateDir); err != nil || exists {
		t.Fatalf("NSS ownership remained after removal: exists=%v err=%v", exists, err)
	}
}

func TestLinuxNSSExactInspectionSnapshotDoesNotCopyPrivateKeys(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := ensureLinuxNSSDatabase(store); err != nil {
		t.Fatal(err)
	}
	passwordPath := filepath.Join(testEnv.home, "empty-nss-password")
	if err := os.WriteFile(passwordPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 1024)
	if _, err := rand.Read(noise); err != nil {
		t.Fatal(err)
	}
	noisePath := filepath.Join(testEnv.home, "nss-key-noise")
	if err := os.WriteFile(noisePath, noise, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := invokeLinuxNSSCertutil("-G", "-d", "sql:"+store.DatabaseDir, "-f", passwordPath, "-z", noisePath, "-n", "private-test", "-k", "ec", "-q", "nistp256"); err != nil {
		t.Fatalf("create source-only private key: %v", err)
	}
	foreign, err := LoadOrCreateCA(filepath.Join(testEnv.home, "snapshot-foreign"))
	if err != nil {
		t.Fatal(err)
	}
	if err := importLinuxNSSCertificateFromPath(store, "snapshot-one", linuxNSSPreferredTrust, testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if err := importLinuxNSSCertificateFromPath(store, "snapshot-two", linuxNSSPreferredTrust, foreign.CertPath()); err != nil {
		t.Fatal(err)
	}
	output, err := invokeLinuxNSSCertutil("-L", "-d", "sql:"+store.DatabaseDir)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := parseLinuxNSSCertificateList(output)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := cloneLinuxNSSDatabase(store, listed)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(scratch)
	if sourceKeys, err := invokeLinuxNSSCertutil("-K", "-d", "sql:"+store.DatabaseDir, "-f", passwordPath); err != nil || !strings.Contains(string(sourceKeys), "private-test") && !strings.Contains(string(sourceKeys), "(orphan)") {
		t.Fatalf("source private key is unavailable: %q, %v", sourceKeys, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), linuxNSSCommandTimeout)
	defer cancel()
	cloneKeys, cloneErr := linuxNSSRunCommand(ctx, testEnv.certutil, "-K", "-d", "sql:"+scratch, "-f", passwordPath)
	if cloneErr == nil || !strings.Contains(string(cloneKeys), "no keys found") {
		t.Fatalf("certificate-only snapshot contains private keys: %q, %v", cloneKeys, cloneErr)
	}
}

func TestLinuxNSSSnapFreshInstallCreatesOnlyAuthoritativeCurrentRoot(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.configureSnap(t, "3488", false)
	if !store.MissingRoot || !store.MissingAlias {
		t.Fatalf("fresh snap store was not reported missing: %#v", store)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install fresh snap NSS trust: %v", err)
	}
	userRoot := filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, "3488")
	if info, err := os.Lstat(userRoot); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("canonical snap user root was not created: %v, %v", info, err)
	}
	alias := filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
	if target, err := os.Readlink(alias); err != nil || target != "3488" {
		t.Fatalf("snap current alias = %q, %v", target, err)
	}
	store.MissingRoot = false
	store.MissingAlias = false
	assertLinuxNSSIdentity(t, store, caIdentityForCertificate(testEnv.ca.caCert), true)
	if _, err := os.Lstat(filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, "3487")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("an uninstalled snap revision was invented: %v", err)
	}
	if !isCATrusted(testEnv.ca.CertPath()) || isCATrustCleanupRequired() {
		t.Fatal("fresh snap NSS trust was not reported ready")
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove snap NSS trust: %v", err)
	}
	for _, path := range []string{userRoot, alias, filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap), filepath.Join(testEnv.home, "snap")} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("product-created snap state remains at %s: %v", path, err)
		}
	}
}

func TestLinuxNSSRealInstalledChromiumSnapFreshLifecycle(t *testing.T) {
	if os.Getenv("WCF_TEST_REAL_CHROMIUM_SNAP") != "1" {
		t.Skip("set WCF_TEST_REAL_CHROMIUM_SNAP=1 on a native Linux host with the Chromium snap")
	}
	testEnv := newLinuxNSSActualTestEnv(t)
	linuxNSSNativeBrowserCandidates = nil
	linuxNSSSnapMountRoot = "/snap"
	stores, err := discoverLinuxNSSStores()
	if err != nil {
		t.Fatalf("discover real Chromium snap: %v", err)
	}
	if len(stores) != 1 || stores[0].Kind != linuxNSSStoreSnap || !stores[0].Current || !stores[0].MissingRoot || !stores[0].MissingAlias {
		t.Fatalf("fresh real Chromium snap discovery = %#v", stores)
	}
	store := stores[0]
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install trust into fresh real Chromium snap layout: %v", err)
	}
	store.MissingRoot = false
	store.MissingAlias = false
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	assertLinuxNSSIdentity(t, store, identity, true)
	if !isCATrusted(testEnv.ca.CertPath()) || isCATrustCleanupRequired() {
		t.Fatal("real Chromium snap lifecycle was not reported ready")
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove trust from real Chromium snap layout: %v", err)
	}
	if _, err := os.Lstat(store.Root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("real fresh Chromium snap root remains after cleanup: %v", err)
	}
}

func TestLinuxNSSInstallRollbackAcrossTwoStores(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	nativeStore := testEnv.enableNativeBrowser(t)
	mountRoot := filepath.Join(testEnv.systemRoot, "snap")
	linuxNSSSnapMountRoot = mountRoot
	revisionRoot := filepath.Join(mountRoot, linuxNSSChromiumSnap, "3488")
	if err := os.MkdirAll(filepath.Join(revisionRoot, "meta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(revisionRoot, "meta", "snap.yaml"), []byte("name: chromium\nconfinement: strict\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("3488", filepath.Join(mountRoot, linuxNSSChromiumSnap, linuxNSSCurrentLink)); err != nil {
		t.Fatal(err)
	}
	originalRunner := linuxNSSRunCommand
	imports := 0
	linuxNSSRunCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "-A" {
			imports++
			if imports == 2 {
				return []byte("injected second-store import failure"), errors.New("injected failure")
			}
		}
		return originalRunner(ctx, name, args...)
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("two-store install error = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, statErr := os.Lstat(nativeStore.DatabaseDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rolled-back native NSS database remains: %v", statErr)
	}
	snapStore := linuxNSSStore{
		ID:          linuxNSSSnapStoreID("3488"),
		Kind:        linuxNSSStoreSnap,
		Root:        filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, "3488"),
		DatabaseDir: filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, "3488", ".pki", "nssdb"),
		Revision:    "3488",
	}
	if _, statErr := os.Lstat(snapStore.Root); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rolled-back snap user root remains: %v", statErr)
	}
	if _, exists, loadErr := loadLinuxNSSTransaction(testEnv.stateDir); loadErr != nil || exists {
		t.Fatalf("rolled-back transaction remains: exists=%v err=%v", exists, loadErr)
	}
	if _, exists, loadErr := loadLinuxNSSOwnership(testEnv.stateDir); loadErr != nil || exists {
		t.Fatalf("rolled-back ownership remains: exists=%v err=%v", exists, loadErr)
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("system trust changed after pre-elevation NSS failure: %v", statErr)
	}
}

func TestLinuxNSSSystemTrustFailureRollsBackBrowserTrust(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	linuxTrustRunCommand = func(_ context.Context, _ string, _ ...string) error {
		testEnv.refreshes++
		if testEnv.refreshes == 1 {
			return errors.New("injected system trust refresh failure")
		}
		return testEnv.syncBundle()
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("cross-layer install error = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, statErr := os.Lstat(store.DatabaseDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("rolled-back native NSS database remains: %v", statErr)
	}
	if _, exists, loadErr := loadLinuxNSSTransaction(testEnv.stateDir); loadErr != nil || exists {
		t.Fatalf("NSS transaction remained after system rollback: exists=%v err=%v", exists, loadErr)
	}
	if _, exists, loadErr := loadLinuxNSSOwnership(testEnv.stateDir); loadErr != nil || exists {
		t.Fatalf("NSS ownership remained after system rollback: exists=%v err=%v", exists, loadErr)
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("system anchor remained after failed refresh: %v", statErr)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("fully rolled-back cross-layer install requires cleanup")
	}
	for _, path := range []string{filepath.Join(testEnv.home, ".pki"), localCATrustIdentityPath()} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("conclusive install rollback left state at %s: %v", path, statErr)
		}
	}
}

func TestLinuxNSSApprovalCancelRestoresBrowserAndIdentityState(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	linuxInvokeCATrustHelper = func(string, string, caCertificateIdentity) error {
		return &caTrustOperationError{Code: caTrustApprovalCanceledCode, Err: errLinuxCATrustApprovalCanceled}
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustApprovalCanceledCode {
		t.Fatalf("canceled trust install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	for _, path := range []string{filepath.Join(testEnv.home, ".pki"), store.DatabaseDir, localCATrustIdentityPath()} {
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("canceled install left state at %s: %v", path, statErr)
		}
	}
	if isCATrustCleanupRequired() {
		t.Fatal("conclusively canceled NSS install requires cleanup")
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
			t.Fatalf("remove attempt %d after canceled NSS install: %v", attempt+1, err)
		}
	}
}

func TestLinuxNSSFreshNativeRemovalRestoresPristineFilesystem(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	classicRoot := filepath.Join(testEnv.home, ".pki")
	if store.DatabaseDir != filepath.Join(classicRoot, "nssdb") {
		t.Fatalf("fresh native NSS database = %q", store.DatabaseDir)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	ownership, exists, err := loadLinuxNSSOwnership(testEnv.stateDir)
	if err != nil || !exists || len(ownership.CreatedPaths) != 5 {
		t.Fatalf("fresh native NSS provenance = %#v, %v, %v", ownership.CreatedPaths, exists, err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(classicRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh native NSS filesystem was not restored: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(testEnv.home, "installed", "chromium")); err != nil {
		t.Fatalf("foreign browser marker was removed: %v", err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("pristine native removal requires cleanup")
	}
}

func TestLinuxNSSPreexistingEmptyDatabaseDirectoryIsPreserved(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	databaseDir := filepath.Join(testEnv.home, ".pki", "nssdb")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := testEnv.enableNativeBrowser(t)
	if store.DatabaseDir != databaseDir {
		t.Fatalf("preexisting classic database was not selected: %q", store.DatabaseDir)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(databaseDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("preexisting empty database directory = %#v, %v", entries, err)
	}
}

func TestLinuxNSSExistingXDGDatabaseRemainsAuthoritative(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	xdgData := filepath.Join(testEnv.home, "xdg-data")
	t.Setenv("XDG_DATA_HOME", xdgData)
	databaseDir := filepath.Join(xdgData, "pki", "nssdb")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := invokeLinuxNSSCertutil("-N", "-d", "sql:"+databaseDir, "--empty-password"); err != nil {
		t.Fatal(err)
	}
	store := testEnv.enableNativeBrowser(t)
	if store.DatabaseDir != databaseDir {
		t.Fatalf("existing XDG database was not preserved: %q", store.DatabaseDir)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if initialized, err := linuxNSSDatabaseInitialized(databaseDir); err != nil || !initialized {
		t.Fatalf("preexisting XDG database was removed: initialized=%v err=%v", initialized, err)
	}
	if _, err := os.Lstat(filepath.Join(testEnv.home, ".pki")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("classic database was invented beside existing XDG state: %v", err)
	}
}

func TestLinuxNSSSnapExistingXDGDatabaseRemainsAuthoritative(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	testEnv.configureSnap(t, "3488", true)

	userRoot := filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, "3488")
	databaseDir := filepath.Join(userRoot, ".local", "share", "pki", "nssdb")
	if err := os.MkdirAll(databaseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := invokeLinuxNSSCertutil("-N", "-d", "sql:"+databaseDir, "--empty-password"); err != nil {
		t.Fatal(err)
	}

	stores, err := discoverLinuxNSSStores()
	if err != nil || len(stores) != 1 {
		t.Fatalf("snap XDG NSS discovery = %#v, %v", stores, err)
	}
	store := stores[0]
	if store.Kind != linuxNSSStoreSnap || store.Revision != "3488" || store.DatabaseDir != databaseDir {
		t.Fatalf("existing snap XDG database was not selected: %#v", store)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install trust into existing snap XDG database: %v", err)
	}
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	assertLinuxNSSIdentity(t, store, identity, true)
	ownership, exists, err := loadLinuxNSSOwnership(testEnv.stateDir)
	if err != nil || !exists || len(ownership.Certificates) != 1 || len(ownership.CreatedPaths) != 0 {
		t.Fatalf("snap XDG ownership = %#v, exists=%v err=%v", ownership, exists, err)
	}
	if ownership.Certificates[0].DatabaseDir != databaseDir {
		t.Fatalf("snap XDG ownership database = %q", ownership.Certificates[0].DatabaseDir)
	}

	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove trust from existing snap XDG database: %v", err)
	}
	if initialized, err := linuxNSSDatabaseInitialized(databaseDir); err != nil || !initialized {
		t.Fatalf("preexisting snap XDG database was removed: initialized=%v err=%v", initialized, err)
	}
	assertLinuxNSSIdentity(t, store, identity, false)
	if _, err := os.Lstat(filepath.Join(userRoot, ".pki")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("classic database was invented beside existing snap XDG state: %v", err)
	}
	if target, err := os.Readlink(filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)); err != nil || target != "3488" {
		t.Fatalf("preexisting snap current alias changed: %q, %v", target, err)
	}
	if _, exists, err := loadLinuxNSSOwnership(testEnv.stateDir); err != nil || exists {
		t.Fatalf("snap XDG ownership remained after removal: exists=%v err=%v", exists, err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("clean snap XDG removal requires cleanup")
	}
}

func TestLinuxNSSConcurrentForeignCertificateIsPreservedAndCleanupFailsClosed(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	foreign, err := LoadOrCreateCA(filepath.Join(testEnv.home, "concurrent-foreign"))
	if err != nil {
		t.Fatal(err)
	}
	if err := importLinuxNSSCertificateFromPath(store, "concurrent-foreign", linuxNSSPreferredTrust, foreign.CertPath()); err != nil {
		t.Fatal(err)
	}
	err = removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("cleanup with concurrent foreign certificate = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	certificates := assertLinuxNSSIdentity(t, store, caIdentityForCertificate(foreign.caCert), true)
	if linuxNSSCertificatesTrustIdentity(certificates, caIdentityForCertificate(testEnv.ca.caCert)) {
		t.Fatal("owned WCF certificate remained after failed-closed filesystem cleanup")
	}
	if _, statErr := os.Lstat(store.DatabaseDir); statErr != nil {
		t.Fatalf("foreign NSS database was removed: %v", statErr)
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("uncertain foreign NSS state was not reported cleanup-required")
	}
	transaction, transactionExists, transactionErr := loadLinuxNSSTransaction(testEnv.stateDir)
	if transactionErr != nil || !transactionExists {
		t.Fatalf("recoverable NSS removal transaction = exists=%v err=%v", transactionExists, transactionErr)
	}
	if transaction.CleanupPrepared || transaction.Finalizing || transaction.Previous == nil || len(transaction.Removed) != len(transaction.Previous.Certificates) {
		t.Fatalf("failed-closed NSS removal crossed its recovery barrier: cleanup_prepared=%v finalizing=%v previous=%v removed=%d", transaction.CleanupPrepared, transaction.Finalizing, transaction.Previous != nil, len(transaction.Removed))
	}
	if _, err := invokeLinuxNSSCertutil("-D", "-d", "sql:"+store.DatabaseDir, "-n", linuxNSSCertificateURI("concurrent-foreign")); err != nil {
		t.Fatal(err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("resume final cleanup after foreign state was removed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(testEnv.home, ".pki")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resumed final cleanup left product-created NSS state: %v", err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("resumed final cleanup still requires cleanup")
	}
}

func TestLinuxNSSConcurrentSnapProfileStateIsPreserved(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.configureSnap(t, "3488", false)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	profileMarker := filepath.Join(store.Root, ".config", "chromium", "Local State")
	if err := os.MkdirAll(filepath.Dir(profileMarker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profileMarker, []byte("foreign browser state\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("cleanup with concurrent snap profile = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if contents, readErr := os.ReadFile(profileMarker); readErr != nil || string(contents) != "foreign browser state\n" {
		t.Fatalf("concurrent snap profile state changed: %q, %v", contents, readErr)
	}
	if _, statErr := os.Lstat(store.DatabaseDir); statErr != nil {
		t.Fatalf("shared snap NSS state was removed despite foreign profile: %v", statErr)
	}
}

func TestLinuxNSSNewSnapRevisionReconcilesBeforeTrustReady(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	oldStore := testEnv.configureSnap(t, "3488", true)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	mountDir := filepath.Join(linuxNSSSnapMountRoot, linuxNSSChromiumSnap)
	newRevisionRoot := filepath.Join(mountDir, "3489")
	if err := os.MkdirAll(filepath.Join(newRevisionRoot, "meta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newRevisionRoot, "meta", "snap.yaml"), []byte("name: chromium\nconfinement: strict\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{
		filepath.Join(mountDir, linuxNSSCurrentLink),
		filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink),
	} {
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("3489", alias); err != nil {
			t.Fatal(err)
		}
	}
	if !isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("new snap revision was not reconciled before trust readiness")
	}
	stores, err := discoverLinuxNSSStores()
	if err != nil || len(stores) != 2 {
		t.Fatalf("snap stores after refresh = %#v, %v", stores, err)
	}
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	var newStore linuxNSSStore
	for _, store := range stores {
		store.MissingRoot = false
		store.MissingAlias = false
		assertLinuxNSSIdentity(t, store, identity, true)
		if store.Revision == "3489" {
			newStore = store
		}
	}
	if newStore.ID == "" {
		t.Fatal("new snap revision was not discovered")
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(newStore.Root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("product-created new snap revision root remains: %v", err)
	}
	if _, err := os.Lstat(oldStore.Root); err != nil {
		t.Fatalf("preexisting old snap revision root was removed: %v", err)
	}
}

func TestLinuxNSSSnapRefreshRelinquishesOnlySupersededOwnedAlias(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	testEnv.configureSnap(t, "3488", false)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	userAlias := filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
	before, exists, err := loadLinuxNSSOwnership(testEnv.stateDir)
	if err != nil || !exists {
		t.Fatalf("initial snap ownership = %#v, %v, %v", before, exists, err)
	}
	foundOwnedAlias := false
	for _, created := range before.CreatedPaths {
		foundOwnedAlias = foundOwnedAlias || created.Path == userAlias && created.ObjectType == linuxNSSCreatedSymlink
	}
	if !foundOwnedAlias {
		t.Fatal("fresh snap alias was not recorded as WCF-created")
	}
	mountDir := filepath.Join(linuxNSSSnapMountRoot, linuxNSSChromiumSnap)
	newRevisionRoot := filepath.Join(mountDir, "3489")
	if err := os.MkdirAll(filepath.Join(newRevisionRoot, "meta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newRevisionRoot, "meta", "snap.yaml"), []byte("name: chromium\nconfinement: strict\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{filepath.Join(mountDir, linuxNSSCurrentLink), userAlias} {
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("3489", alias); err != nil {
			t.Fatal(err)
		}
	}
	if !isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("authoritative snap alias takeover blocked new-revision reconciliation")
	}
	after, exists, err := loadLinuxNSSOwnership(testEnv.stateDir)
	if err != nil || !exists {
		t.Fatalf("reconciled snap ownership = %#v, %v, %v", after, exists, err)
	}
	for _, created := range after.CreatedPaths {
		if created.Path == userAlias {
			t.Fatal("snap-owned replacement alias remained in WCF creation provenance")
		}
	}
	if target, err := os.Readlink(userAlias); err != nil || target != "3489" {
		t.Fatalf("snap-owned replacement alias changed: %q, %v", target, err)
	}
}

func TestLinuxNSSUnknownOwnershipSchemaFailsClosedWithoutMutation(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	path := linuxNSSOwnershipPath(testEnv.stateDir)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(contents, &raw); err != nil {
		t.Fatal(err)
	}
	raw["schema_version"] = float64(1)
	contents, err = json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(contents, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isCATrustCleanupRequired() || isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("unknown NSS provenance schema did not fail closed")
	}
	err = removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("remove with unknown NSS provenance = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	assertLinuxNSSIdentity(t, store, caIdentityForCertificate(testEnv.ca.caCert), true)
}

func TestLinuxNSSFinalizationRecoversAfterPartialFilesystemRemoval(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	mutation, err := prepareLinuxNSSCATrustRemoval(testEnv.stateDir, identity)
	if err != nil || mutation == nil || !mutation.active || mutation.transaction.Previous == nil {
		t.Fatalf("prepare NSS removal = %#v, %v", mutation, err)
	}
	transaction := mutation.transaction
	if err := preflightLinuxNSSCreatedPaths(transaction.Previous.CreatedPaths); err != nil {
		t.Fatal(err)
	}
	transaction.CleanupPrepared = true
	transaction.Finalizing = true
	if err := writeLinuxNSSTransaction(testEnv.stateDir, transaction); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(store.DatabaseDir, "cert9.db")); err != nil {
		t.Fatal(err)
	}
	if err := recoverLinuxNSSTransaction(testEnv.stateDir); err != nil {
		t.Fatalf("recover partially removed NSS filesystem: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(testEnv.home, ".pki")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partially finalized NSS filesystem remains: %v", err)
	}
	if _, exists, err := loadLinuxNSSOwnership(testEnv.stateDir); err != nil || exists {
		t.Fatalf("ownership remains after finalization recovery: exists=%v err=%v", exists, err)
	}
	if _, exists, err := loadLinuxNSSTransaction(testEnv.stateDir); err != nil || exists {
		t.Fatalf("transaction remains after finalization recovery: exists=%v err=%v", exists, err)
	}
}

func TestLinuxNSSTamperedOwnedNicknameFailsClosedAndPreservesForeign(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	ownership, exists, err := loadLinuxNSSOwnership(testEnv.stateDir)
	if err != nil || !exists || len(ownership.Certificates) != 1 {
		t.Fatalf("load NSS ownership: %#v, %v, %v", ownership, exists, err)
	}
	record := ownership.Certificates[0]
	if _, err := invokeLinuxNSSCertutil("-D", "-d", "sql:"+store.DatabaseDir, "-n", linuxNSSCertificateURI(record.Nickname)); err != nil {
		t.Fatal(err)
	}
	foreign, err := LoadOrCreateCA(filepath.Join(testEnv.home, "tampered-foreign"))
	if err != nil {
		t.Fatal(err)
	}
	if err := importLinuxNSSCertificateFromPath(store, record.Nickname, linuxNSSPreferredTrust, foreign.CertPath()); err != nil {
		t.Fatal(err)
	}
	if !isCATrustCleanupRequired() || isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("changed owned nickname did not fail trust and cleanup closed")
	}
	if err := removeCATrust(testEnv.ca.CertPath()); caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("tampered NSS removal = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	certificates := assertLinuxNSSIdentity(t, store, caIdentityForCertificate(foreign.caCert), true)
	certificate, exists := linuxNSSCertificateByNickname(certificates, record.Nickname)
	if !exists || certificate.Identity != caIdentityForCertificate(foreign.caCert) {
		t.Fatal("failed-closed cleanup changed the foreign replacement")
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); statErr != nil {
		t.Fatalf("system anchor changed during refused browser cleanup: %v", statErr)
	}
}

func TestLinuxNSSRefusesExactCertificateWithoutWebsiteTrust(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	if err := ensureLinuxNSSDatabase(store); err != nil {
		t.Fatal(err)
	}
	if _, err := invokeLinuxNSSCertutil("-A", "-d", "sql:"+store.DatabaseDir, "-n", "external-untrusted-wcf", "-t", ",,", "-i", testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("install over exact untrusted certificate = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	certificates, err := inspectLinuxNSSDatabase(store)
	if err != nil {
		t.Fatal(err)
	}
	certificate, exists := linuxNSSCertificateByNickname(certificates, "external-untrusted-wcf")
	if !exists || certificate.Identity != caIdentityForCertificate(testEnv.ca.caCert) || certificate.Trust != ",," {
		t.Fatal("exact external untrusted certificate was changed")
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("system trust changed after refused browser trust: %v", statErr)
	}
}

func TestLinuxNSSIgnoresNonStrictInstalledSnapRevision(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	current := testEnv.configureSnap(t, "3488", true)
	devmodeMount := filepath.Join(linuxNSSSnapMountRoot, linuxNSSChromiumSnap, "3487")
	if err := os.MkdirAll(filepath.Join(devmodeMount, "meta"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devmodeMount, "meta", "snap.yaml"), []byte("name: chromium\nconfinement: devmode\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	devmodeUserRoot := filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, "3487")
	if err := os.MkdirAll(devmodeUserRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	stores, err := discoverLinuxNSSStores()
	if err != nil || len(stores) != 1 || stores[0].ID != current.ID {
		t.Fatalf("strict snap discovery = %#v, %v", stores, err)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(devmodeUserRoot, ".pki", "nssdb"),
		filepath.Join(devmodeUserRoot, ".local", "share", "pki", "nssdb"),
	} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("non-strict snap revision received an NSS database at %s: %v", path, err)
		}
	}
}

func TestLinuxNSSRejectsWrongCurrentSnapUserAlias(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.configureSnap(t, "3488", true)
	alias := filepath.Join(testEnv.home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("3487", alias); err != nil {
		t.Fatal(err)
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("install with wrong snap alias = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, err := os.Lstat(store.DatabaseDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong-alias snap database changed: %v", err)
	}
	if _, err := os.Lstat(testEnv.anchorPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong-alias system trust changed: %v", err)
	}
}

func TestLinuxNSSDoesNotInitializeNativeDatabaseWithoutBrowser(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	for _, databaseDir := range []string{
		filepath.Join(testEnv.home, ".pki", "nssdb"),
		filepath.Join(testEnv.home, ".local", "share", "pki", "nssdb"),
	} {
		if _, err := os.Lstat(databaseDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("native NSS database was initialized without a browser at %s: %v", databaseDir, err)
		}
	}
	if _, exists, err := loadLinuxNSSOwnership(testEnv.stateDir); err != nil || exists {
		t.Fatalf("NSS ownership exists without a browser: exists=%v err=%v", exists, err)
	}
}

func TestLinuxNSSOwnedMissingRevisionFailsCleanupClosed(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.configureSnap(t, "3488", true)
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(store.Root, store.Root+"-missing"); err != nil {
		t.Fatal(err)
	}
	if !isCATrustCleanupRequired() || isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("missing owned snap revision did not fail cleanup/trust closed")
	}
	err := removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("cleanup with missing owned revision = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); statErr != nil {
		t.Fatalf("system anchor changed before browser cleanup was authorized: %v", statErr)
	}
}

func TestLinuxNSSRefusesRootBeforeCreatingBrowserDatabase(t *testing.T) {
	testEnv := newLinuxNSSActualTestEnv(t)
	store := testEnv.enableNativeBrowser(t)
	linuxNSSCurrentEUID = func() int { return 0 }
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode || !strings.Contains(err.Error(), "non-root desktop session") {
		t.Fatalf("root NSS install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, statErr := os.Lstat(store.DatabaseDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("root invocation created a user NSS database: %v", statErr)
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("root NSS rejection changed system trust: %v", statErr)
	}
}

func TestLinuxNSSRepairsOwnedUmask0002Ancestors(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, ".pki")
	if err := os.Mkdir(parent, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o775); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, "nssdb")
	if err := ensureLinuxNSSOwnedPath(root, target, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("repaired mode = %o", info.Mode().Perm())
	}
	link := filepath.Join(root, "foreign-link")
	if err := os.Symlink(parent, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureLinuxNSSOwnedPath(root, filepath.Join(link, "nssdb"), os.Getuid()); err == nil {
		t.Fatal("followed symlink during repair")
	}
	if err := ensureLinuxNSSOwnedPath(root, target, os.Getuid()+1); err == nil {
		t.Fatal("accepted foreign-owned directory")
	}
}
