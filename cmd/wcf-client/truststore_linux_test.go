//go:build linux

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

type linuxTrustTestEnv struct {
	home       string
	stateDir   string
	systemRoot string
	backend    linuxCATrustBackend
	ca         *WFCA
	refreshes  int
	lastArgs   []string
}

func newLinuxTrustTestEnv(t *testing.T, backendID string) *linuxTrustTestEnv {
	t.Helper()
	originalSystemRoot := linuxTrustSystemRoot
	originalLookPath := linuxTrustLookPath
	originalRunCommand := linuxTrustRunCommand
	originalRemoveTrustLink := linuxRemoveCATrustLink
	originalInvokeHelper := linuxInvokeCATrustHelper
	originalCurrentUID := linuxCurrentUID
	originalEffectiveUID := linuxEffectiveUID
	originalOwnerHome := linuxOwnerHomeForUID
	originalExecutable := linuxExecutablePath
	originalPrivileged := linuxRunPrivilegedCommand
	originalValidateExecutable := linuxValidateRootExecutable
	originalInvokerUID := linuxHelperInvokerUID
	originalNSSCertutilCandidates := linuxNSSCertutilCandidates
	originalNSSBrowserCandidates := linuxNSSNativeBrowserCandidates
	originalNSSSnapRoot := linuxNSSSnapMountRoot
	originalNSSCurrentUID := linuxNSSCurrentUID
	originalNSSCurrentEUID := linuxNSSCurrentEUID
	originalNSSCurrentHome := linuxNSSCurrentHome
	originalNSSRunCommand := linuxNSSRunCommand
	t.Cleanup(func() {
		linuxTrustSystemRoot = originalSystemRoot
		linuxTrustLookPath = originalLookPath
		linuxTrustRunCommand = originalRunCommand
		linuxRemoveCATrustLink = originalRemoveTrustLink
		linuxInvokeCATrustHelper = originalInvokeHelper
		linuxCurrentUID = originalCurrentUID
		linuxEffectiveUID = originalEffectiveUID
		linuxOwnerHomeForUID = originalOwnerHome
		linuxExecutablePath = originalExecutable
		linuxRunPrivilegedCommand = originalPrivileged
		linuxValidateRootExecutable = originalValidateExecutable
		linuxHelperInvokerUID = originalInvokerUID
		linuxNSSCertutilCandidates = originalNSSCertutilCandidates
		linuxNSSNativeBrowserCandidates = originalNSSBrowserCandidates
		linuxNSSSnapMountRoot = originalNSSSnapRoot
		linuxNSSCurrentUID = originalNSSCurrentUID
		linuxNSSCurrentEUID = originalNSSCurrentEUID
		linuxNSSCurrentHome = originalNSSCurrentHome
		linuxNSSRunCommand = originalNSSRunCommand
	})

	home := t.TempDir()
	t.Setenv("HOME", home)
	stateDir := filepath.Join(home, ".wcf")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreateCA(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	systemRoot := t.TempDir()
	backend, err := linuxTrustBackendDefinition(backendID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(systemRoot, strings.TrimPrefix(backend.AnchorDir, "/")), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(systemRoot, "var", "lib"), 0o755); err != nil {
		t.Fatal(err)
	}

	testEnv := &linuxTrustTestEnv{
		home:       home,
		stateDir:   stateDir,
		systemRoot: systemRoot,
		backend:    backend,
		ca:         ca,
	}
	uid := os.Getuid()
	linuxTrustSystemRoot = systemRoot
	linuxTrustLookPath = func(name string) (string, error) {
		switch filepath.Base(name) {
		case "update-ca-certificates", "update-ca-trust", "pkexec":
			return filepath.Join("/fake", filepath.Base(name)), nil
		default:
			return "", fmt.Errorf("unexpected command %q", name)
		}
	}
	linuxCurrentUID = func() int { return uid }
	linuxEffectiveUID = func() int { return 0 }
	linuxOwnerHomeForUID = func(gotUID int) (string, error) {
		if gotUID != uid {
			return "", fmt.Errorf("unexpected UID %d", gotUID)
		}
		return home, nil
	}
	linuxExecutablePath = func() (string, error) { return "/fake/wcf-client", nil }
	linuxValidateRootExecutable = func(string) error { return nil }
	linuxHelperInvokerUID = func() (int, error) { return uid, nil }
	linuxNSSNativeBrowserCandidates = nil
	linuxNSSSnapMountRoot = filepath.Join(systemRoot, "snap")
	linuxNSSCurrentUID = func() int { return uid }
	linuxNSSCurrentEUID = func() int { return os.Geteuid() }
	linuxNSSCurrentHome = func() (string, error) { return home, nil }
	linuxTrustRunCommand = func(_ context.Context, _ string, args ...string) error {
		testEnv.refreshes++
		testEnv.lastArgs = append([]string(nil), args...)
		return testEnv.syncBundle()
	}
	if err := testEnv.syncBundle(); err != nil {
		t.Fatal(err)
	}
	return testEnv
}

func (testEnv *linuxTrustTestEnv) anchorPath() string {
	return filepath.Join(testEnv.systemRoot, strings.TrimPrefix(testEnv.backend.AnchorDir, "/"), linuxCATrustAnchorFileName)
}

func (testEnv *linuxTrustTestEnv) bundlePath() string {
	return filepath.Join(testEnv.systemRoot, strings.TrimPrefix(testEnv.backend.BundlePaths[0], "/"))
}

func (testEnv *linuxTrustTestEnv) namedLinkPath() string {
	return linuxTrustPath(filepath.Join(linuxDebianCATrustLinkDir, linuxDebianCATrustNamedLink))
}

func (testEnv *linuxTrustTestEnv) hashLinkPath() string {
	return linuxTrustPath(filepath.Join(linuxDebianCATrustLinkDir, "27453b1a.0"))
}

func (testEnv *linuxTrustTestEnv) syncBundle() error {
	anchor, err := os.ReadFile(testEnv.anchorPath())
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(testEnv.bundlePath()), 0o755); err != nil {
			return err
		}
		return os.WriteFile(testEnv.bundlePath(), []byte("# generated empty distro bundle\n"), 0o644)
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(testEnv.bundlePath()), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(testEnv.bundlePath(), append([]byte("# generated distro bundle\n"), anchor...), 0o644); err != nil {
		return err
	}
	if testEnv.backend.ID != "debian" {
		return nil
	}
	if _, err := os.Lstat(testEnv.namedLinkPath()); errors.Is(err, os.ErrNotExist) {
		if err := os.Symlink(filepath.Join(testEnv.backend.AnchorDir, linuxCATrustAnchorFileName), testEnv.namedLinkPath()); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := os.Lstat(testEnv.hashLinkPath()); errors.Is(err, os.ErrNotExist) {
		if err := os.Symlink(linuxDebianCATrustNamedLink, testEnv.hashLinkPath()); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return nil
}

func TestLinuxCATrustDebianInstallIdempotentRemove(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install trust: %v", err)
	}
	if !isCATrusted(testEnv.ca.CertPath()) || isCATrustCleanupRequired() {
		t.Fatal("exact installed CA was not reported as clean and trusted")
	}
	if testEnv.refreshes != 1 {
		t.Fatalf("refresh count = %d, want 1", testEnv.refreshes)
	}
	record, exists, err := loadLinuxCATrustOwnership()
	if err != nil || !exists || record.Backend != "debian" || record.caIdentity() != caIdentityForCertificate(testEnv.ca.caCert) {
		t.Fatalf("ownership record = %#v, %v, %v", record, exists, err)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("idempotent install: %v", err)
	}
	if testEnv.refreshes != 1 {
		t.Fatalf("idempotent install refreshed %d times", testEnv.refreshes)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	if testEnv.refreshes != 2 || isCATrusted(testEnv.ca.CertPath()) || isCATrustCleanupRequired() {
		t.Fatalf("remove did not produce a clean untrusted state (refreshes %d)", testEnv.refreshes)
	}
	for _, path := range []string{
		testEnv.anchorPath(), testEnv.namedLinkPath(), testEnv.hashLinkPath(),
		linuxTrustPath(linuxCATrustOwnershipFile), localCATrustIdentityPath(),
	} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("trust residue remains at %s: %v", path, err)
		}
	}
	ownershipParent := filepath.Dir(linuxTrustPath(linuxCATrustOwnershipFile))
	if _, err := os.Lstat(ownershipParent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty ownership parent remains at %s: %v", ownershipParent, err)
	}
}

func TestLinuxCATrustDebianRemovalPreservesForeignLinks(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	foreignPath := filepath.Join(filepath.Dir(testEnv.namedLinkPath()), "foreign-ca.0")
	const foreignTarget = "foreign-ca.pem"
	if err := os.Symlink(foreignTarget, foreignPath); err != nil {
		t.Fatal(err)
	}

	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove trust: %v", err)
	}
	for _, path := range []string{testEnv.namedLinkPath(), testEnv.hashLinkPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("WCF trust link remains at %s: %v", path, err)
		}
	}
	target, err := os.Readlink(foreignPath)
	if err != nil || target != foreignTarget {
		t.Fatalf("foreign trust link changed: target=%q err=%v", target, err)
	}
}

func TestLinuxCATrustDebianRemovalRefusesForeignReservedLink(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(testEnv.namedLinkPath()); err != nil {
		t.Fatal(err)
	}
	const foreignTarget = "/foreign/ca.pem"
	if err := os.Symlink(foreignTarget, testEnv.namedLinkPath()); err != nil {
		t.Fatal(err)
	}

	err := removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("foreign reserved link removal error = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	target, readErr := os.Readlink(testEnv.namedLinkPath())
	if readErr != nil || target != foreignTarget {
		t.Fatalf("foreign reserved trust link changed: target=%q err=%v", target, readErr)
	}
	if !isCATrusted(testEnv.ca.CertPath()) || !isCATrustCleanupRequired() {
		t.Fatal("failed removal did not restore trust and report the foreign reserved link")
	}
}

func TestLinuxCATrustDebianLinkRemovalFailureRollsBack(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	linuxRemoveCATrustLink = func(path string) error {
		if path == testEnv.namedLinkPath() {
			return errors.New("injected named-link removal failure")
		}
		return os.Remove(path)
	}

	err := removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("link cleanup failure = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	for _, path := range []string{testEnv.namedLinkPath(), testEnv.hashLinkPath()} {
		if info, statErr := os.Lstat(path); statErr != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("rollback did not restore WCF trust link %s: %v", path, statErr)
		}
	}
	if !isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("link cleanup failure did not restore exact installed trust")
	}
}

func TestLinuxCATrustDebianRecoversDanglingLinksWithoutOwnership(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	record, exists, err := loadLinuxCATrustOwnership()
	if err != nil || !exists {
		t.Fatalf("ownership record = %#v, exists=%v err=%v", record, exists, err)
	}
	if err := os.Remove(testEnv.anchorPath()); err != nil {
		t.Fatal(err)
	}
	if err := testEnv.syncBundle(); err != nil {
		t.Fatal(err)
	}
	if err := deleteLinuxCATrustOwnership(record); err != nil {
		t.Fatal(err)
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("dangling WCF trust links were not reported cleanup-required")
	}

	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("recover dangling WCF trust links: %v", err)
	}
	for _, path := range []string{testEnv.namedLinkPath(), testEnv.hashLinkPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("recovered WCF trust link remains at %s: %v", path, err)
		}
	}
	if isCATrustCleanupRequired() {
		t.Fatal("recovered dangling WCF trust links remain cleanup-required")
	}
}

func TestLinuxCATrustOwnershipParentIgnoresRestrictiveUmask(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "rhel")
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	record := linuxOwnershipForRequest(linuxCATrustRequest{
		OwnerUID: os.Getuid(),
		StateDir: testEnv.stateDir,
		Identity: linuxCATrustRequestIdentity(identity),
	}, testEnv.backend)
	ownershipPath := linuxTrustPath(linuxCATrustOwnershipFile)
	ownershipParent := filepath.Dir(ownershipPath)
	if _, err := os.Lstat(ownershipParent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ownership parent unexpectedly exists before write: %v", err)
	}

	originalUmask := syscall.Umask(0o077)
	writeErr := writeLinuxCATrustOwnership(record)
	syscall.Umask(originalUmask)
	if writeErr != nil {
		t.Fatalf("write ownership with restrictive umask: %v", writeErr)
	}

	parentInfo, err := os.Lstat(ownershipParent)
	if err != nil {
		t.Fatal(err)
	}
	if got := parentInfo.Mode().Perm(); got != 0o755 {
		t.Fatalf("ownership parent mode = %04o, want 0755", got)
	}
	if parentInfo.Mode().Perm()&0o005 != 0o005 {
		t.Fatalf("ownership parent is not world-readable and searchable: %04o", parentInfo.Mode().Perm())
	}
	ownershipInfo, err := os.Lstat(ownershipPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := ownershipInfo.Mode().Perm(); got != 0o644 {
		t.Fatalf("ownership file mode = %04o, want 0644", got)
	}
	if _, err := os.ReadFile(ownershipPath); err != nil {
		t.Fatalf("read ownership file through new parent: %v", err)
	}
}

func TestEnsureLinuxSystemDirectoryRefusesToWidenExistingDirectory(t *testing.T) {
	newLinuxTrustTestEnv(t, "rhel")
	ownershipParent := filepath.Dir(linuxTrustPath(linuxCATrustOwnershipFile))
	if err := os.Mkdir(ownershipParent, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(ownershipParent, "foreign-state")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ensureLinuxSystemDirectory(ownershipParent, 0o755)
	if err == nil || !strings.Contains(err.Error(), "refusing to change it") {
		t.Fatalf("existing protected directory error = %v", err)
	}
	info, statErr := os.Lstat(ownershipParent)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Fatalf("existing directory mode changed to %04o", got)
	}
	data, readErr := os.ReadFile(sentinel)
	if readErr != nil || string(data) != "preserve" {
		t.Fatalf("existing directory contents changed: data=%q err=%v", data, readErr)
	}
}

func TestDeleteLinuxCATrustOwnershipRecoversPrivateParent(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "rhel")
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	record := linuxOwnershipForRequest(linuxCATrustRequest{
		OwnerUID: os.Getuid(),
		StateDir: testEnv.stateDir,
		Identity: linuxCATrustRequestIdentity(identity),
	}, testEnv.backend)
	ownershipParent := filepath.Dir(linuxTrustPath(linuxCATrustOwnershipFile))
	if err := writeLinuxCATrustOwnership(record); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ownershipParent, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := deleteLinuxCATrustOwnership(record); err != nil {
		t.Fatalf("delete ownership from legacy private parent: %v", err)
	}
	if _, err := os.Lstat(ownershipParent); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty legacy private ownership parent remains: %v", err)
	}
	if err := writeLinuxCATrustOwnership(record); err != nil {
		t.Fatalf("recreate ownership after cleanup: %v", err)
	}
	info, err := os.Lstat(ownershipParent)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o755 {
		t.Fatalf("recreated ownership parent mode = %04o, want 0755", got)
	}
}

func TestDeleteLinuxCATrustOwnershipPreservesForeignSibling(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "rhel")
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	record := linuxOwnershipForRequest(linuxCATrustRequest{
		OwnerUID: os.Getuid(),
		StateDir: testEnv.stateDir,
		Identity: linuxCATrustRequestIdentity(identity),
	}, testEnv.backend)
	ownershipParent := filepath.Dir(linuxTrustPath(linuxCATrustOwnershipFile))
	if err := writeLinuxCATrustOwnership(record); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(ownershipParent, "foreign-state")
	if err := os.WriteFile(sentinel, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := deleteLinuxCATrustOwnership(record); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(linuxTrustPath(linuxCATrustOwnershipFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ownership record remains: %v", err)
	}
	data, err := os.ReadFile(sentinel)
	if err != nil || string(data) != "preserve" {
		t.Fatalf("foreign sibling changed: data=%q err=%v", data, err)
	}
}

func TestLinuxCATrustRHELUsesExtract(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "rhel")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install trust: %v", err)
	}
	if !reflect.DeepEqual(testEnv.lastArgs, []string{"extract"}) {
		t.Fatalf("update-ca-trust args = %#v", testEnv.lastArgs)
	}
	if !isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("RHEL exact CA is not trusted")
	}
}

func TestLinuxCATrustRHELIgnoresUnsupportedDebianCompatibilitySymlink(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "rhel")
	linkDir := linuxTrustPath(linuxDebianCATrustLinkDir)
	if err := os.MkdirAll(filepath.Dir(linkDir), 0o755); err != nil {
		t.Fatal(err)
	}
	const fedoraTarget = "/etc/pki/tls/certs"
	if err := os.MkdirAll(linuxTrustPath(fedoraTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fedoraTarget, linkDir); err != nil {
		t.Fatal(err)
	}

	if isCATrustCleanupRequired() {
		t.Fatal("Fedora compatibility symlink for an unavailable Debian backend requires cleanup")
	}
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	if err := persistLinuxCATrustCleanupMarker(identity); err != nil {
		t.Fatal(err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove local cleanup evidence on Fedora path layout: %v", err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("Fedora compatibility symlink remains cleanup-required after local reconciliation")
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("install RHEL trust with Fedora compatibility symlink: %v", err)
	}
	if !isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("RHEL exact CA is not trusted with Fedora compatibility symlink")
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove RHEL trust with Fedora compatibility symlink: %v", err)
	}
	target, err := os.Readlink(linkDir)
	if err != nil || target != fedoraTarget {
		t.Fatalf("Fedora compatibility symlink changed: target=%q err=%v", target, err)
	}
}

func TestLinuxCATrustAvailableDebianBackendRefusesSymlinkedLinkDirectory(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	linkDir := linuxTrustPath(linuxDebianCATrustLinkDir)
	if err := os.RemoveAll(linkDir); err != nil {
		t.Fatal(err)
	}
	const fedoraTarget = "/etc/pki/tls/certs"
	if err := os.MkdirAll(linuxTrustPath(fedoraTarget), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fedoraTarget, linkDir); err != nil {
		t.Fatal(err)
	}

	if !isCATrustCleanupRequired() {
		t.Fatal("available Debian backend accepted a symlinked trust link directory")
	}
	err := removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode ||
		!strings.Contains(err.Error(), "not a real directory") {
		t.Fatalf("symlinked Debian link directory removal = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	target, readErr := os.Readlink(linkDir)
	if readErr != nil || target != fedoraTarget {
		t.Fatalf("symlinked Debian link directory changed: target=%q err=%v", target, readErr)
	}
}

func TestLinuxCATrustRHELRefusesDebianResidueWithUnsafeUpdater(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "rhel")
	debianBackend, err := linuxTrustBackendDefinition("debian")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linuxTrustPath(debianBackend.AnchorDir), 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := linuxTrustPath(linuxDebianCATrustLinkDir)
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := testEnv.namedLinkPath()
	linkTarget := filepath.Join(debianBackend.AnchorDir, linuxCATrustAnchorFileName)
	if err := os.Symlink(linkTarget, linkPath); err != nil {
		t.Fatal(err)
	}
	linuxTrustLookPath = func(name string) (string, error) {
		switch filepath.Base(name) {
		case "update-ca-certificates":
			return "relative/update-ca-certificates", nil
		case "update-ca-trust":
			return "/fake/update-ca-trust", nil
		default:
			return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
		}
	}

	identity := caIdentityForCertificate(testEnv.ca.caCert)
	if !isCATrustCleanupRequired() {
		t.Fatal("unsafe Debian updater hid reserved trust link residue")
	}
	if err := persistCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		t.Fatal(err)
	}
	if err := persistLinuxCATrustCleanupMarker(identity); err != nil {
		t.Fatal(err)
	}
	err = removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode ||
		!strings.Contains(err.Error(), "privileged executable path is not absolute") {
		t.Fatalf("cleanup with unsafe Debian updater = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if persisted, loadErr := loadPersistedCATrustIdentity(localCATrustIdentityPath()); loadErr != nil || persisted != identity {
		t.Fatalf("local cleanup identity changed: identity=%#v err=%v", persisted, loadErr)
	}
	if marker, loadErr := loadPersistedCATrustIdentity(localLinuxCATrustCleanupMarkerPath()); loadErr != nil || marker != identity {
		t.Fatalf("local cleanup marker changed: identity=%#v err=%v", marker, loadErr)
	}
	target, readErr := os.Readlink(linkPath)
	if readErr != nil || target != linkTarget {
		t.Fatalf("reserved Debian trust link changed: target=%q err=%v", target, readErr)
	}
}

func TestLinuxCATrustRHELSkipsConclusiveAbsentDebianUpdater(t *testing.T) {
	_ = newLinuxTrustTestEnv(t, "rhel")
	debianBackend, err := linuxTrustBackendDefinition("debian")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linuxTrustPath(debianBackend.AnchorDir), 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := linuxTrustPath(linuxDebianCATrustLinkDir)
	if err := os.MkdirAll(filepath.Dir(linkDir), 0o755); err != nil {
		t.Fatal(err)
	}
	const fedoraTarget = "/etc/pki/tls/certs"
	if err := os.Symlink(fedoraTarget, linkDir); err != nil {
		t.Fatal(err)
	}
	linuxTrustLookPath = func(name string) (string, error) {
		switch filepath.Base(name) {
		case "update-ca-certificates":
			return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
		case "update-ca-trust":
			return "/fake/update-ca-trust", nil
		default:
			return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
		}
	}

	if isCATrustCleanupRequired() {
		t.Fatal("conclusively unavailable Debian updater made Fedora compatibility path actionable")
	}
	target, readErr := os.Readlink(linkDir)
	if readErr != nil || target != fedoraTarget {
		t.Fatalf("Fedora compatibility symlink changed: target=%q err=%v", target, readErr)
	}
}

func TestLinuxCATrustCommandResolutionAcceptsLaterSafeCandidate(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	calls := 0
	linuxTrustLookPath = func(name string) (string, error) {
		calls++
		if calls == 1 {
			return "relative/update-ca-certificates", nil
		}
		return "/fake/update-ca-certificates", nil
	}
	resolved, err := linuxResolvedTrustCommand(testEnv.backend)
	if err != nil {
		t.Fatalf("resolve later safe candidate: %v", err)
	}
	if resolved != "/fake/update-ca-certificates" || calls != 2 {
		t.Fatalf("resolved command = %q after %d calls", resolved, calls)
	}
}

func TestLinuxCATrustCommandResolutionPropagatesUnexpectedLookupError(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	lookupErr := errors.New("injected executable lookup failure")
	linuxTrustLookPath = func(string) (string, error) {
		return "", lookupErr
	}
	_, err := linuxResolvedTrustCommand(testEnv.backend)
	if !errors.Is(err, lookupErr) {
		t.Fatalf("unexpected lookup error was not preserved: %v", err)
	}
	if errors.Is(err, errLinuxCATrustCommandUnavailable) {
		t.Fatalf("unexpected lookup error was misclassified as unavailable: %v", err)
	}
}

func TestLinuxCATrustRotationUpdatesExactIdentity(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	oldIdentity := caIdentityForCertificate(testEnv.ca.caCert)
	for _, name := range []string{"wfca.crt", "wfca.key"} {
		if err := os.Remove(filepath.Join(testEnv.stateDir, "ca", name)); err != nil {
			t.Fatal(err)
		}
	}
	replacement, err := LoadOrCreateCA(testEnv.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	newIdentity := caIdentityForCertificate(replacement.caCert)
	if newIdentity == oldIdentity {
		t.Fatal("replacement CA identity did not rotate")
	}
	if err := installCATrust(replacement.CertPath()); err != nil {
		t.Fatalf("rotate trust: %v", err)
	}
	record, exists, err := loadLinuxCATrustOwnership()
	if err != nil || !exists || record.caIdentity() != newIdentity {
		t.Fatalf("rotated ownership = %#v, %v, %v", record, exists, err)
	}
	oldPresent, _, err := linuxTrustBundleContainsIdentity(testEnv.bundlePath(), oldIdentity)
	if err != nil || oldPresent || !isCATrusted(replacement.CertPath()) {
		t.Fatalf("rotation exactness: old=%v trusted=%v err=%v", oldPresent, isCATrusted(replacement.CertPath()), err)
	}
}

func TestLinuxCATrustRefusesForeignAnchor(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	foreignDir := filepath.Join(testEnv.home, "foreign")
	foreign, err := LoadOrCreateCA(foreignDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(testEnv.anchorPath(), foreign.CertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := installCATrust(testEnv.ca.CertPath()); err == nil {
		t.Fatal("foreign fixed anchor was overwritten")
	}
	identity, exists, err := linuxAnchorIdentity(testEnv.backend)
	if err != nil || !exists || identity != caIdentityForCertificate(foreign.caCert) {
		t.Fatalf("foreign anchor changed: %v, %v, %v", identity, exists, err)
	}
	if _, exists, err := loadLinuxCATrustOwnership(); err != nil || exists {
		t.Fatalf("foreign anchor acquired ownership: exists=%v err=%v", exists, err)
	}
}

func TestLinuxCATrustRefreshFailureRollsBack(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	linuxTrustRunCommand = func(_ context.Context, _ string, _ ...string) error {
		testEnv.refreshes++
		if testEnv.refreshes == 1 {
			return errors.New("injected refresh failure")
		}
		return testEnv.syncBundle()
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustInstallFailedCode {
		t.Fatalf("install error = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, statErr := os.Lstat(testEnv.anchorPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("anchor was not rolled back: %v", statErr)
	}
	if _, exists, loadErr := loadLinuxCATrustOwnership(); loadErr != nil || exists {
		t.Fatalf("ownership was not rolled back: exists=%v err=%v", exists, loadErr)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("fully rolled-back install incorrectly requires cleanup")
	}
	if _, err := os.Lstat(localCATrustIdentityPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("conclusive trust rollback left local identity evidence: %v", err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove after conclusive rollback: %v", err)
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("idempotent remove after conclusive rollback: %v", err)
	}
}

func TestLinuxCATrustRollbackRejectsLateBundleMutation(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	linuxTrustRunCommand = func(_ context.Context, _ string, _ ...string) error {
		testEnv.refreshes++
		if testEnv.refreshes == 1 {
			return errors.New("injected refresh failure")
		}
		if err := os.MkdirAll(filepath.Dir(testEnv.bundlePath()), 0o755); err != nil {
			return err
		}
		// Simulate a timed-out descendant republishing the failed transaction's
		// target after the anchor itself was restored.
		return os.WriteFile(testEnv.bundlePath(), testEnv.ca.CertPEM(), 0o644)
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode ||
		!strings.Contains(err.Error(), "bundle rollback postcondition changed") {
		t.Fatalf("late bundle mutation error = %v (%q)", err, caTrustOperationErrorCode(err))
	}
}

func TestRunLinuxTrustCommandTimeoutKillsDescendantTree(t *testing.T) {
	directory := t.TempDir()
	marker := filepath.Join(directory, "late-child-write")
	script := filepath.Join(directory, "refresh-tree")
	payload := []byte("#!/bin/sh\n(sleep 0.35; printf residue >\"$1\") &\nwait\n")
	if err := os.WriteFile(script, payload, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := runLinuxTrustCommand(ctx, script, marker)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}
	time.Sleep(450 * time.Millisecond)
	if _, statErr := os.Lstat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("timed-out descendant survived and wrote %s: %v", marker, statErr)
	}
}

func TestLinuxCATrustApprovalCancelRestoresIdentityAndRemoveIsIdempotent(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	linuxInvokeCATrustHelper = func(string, string, caCertificateIdentity) error {
		return &caTrustOperationError{Code: caTrustApprovalCanceledCode, Err: errLinuxCATrustApprovalCanceled}
	}
	err := installCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustApprovalCanceledCode {
		t.Fatalf("canceled trust install = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	if _, err := os.Lstat(localCATrustIdentityPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled trust install left local identity: %v", err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("conclusively canceled trust install requires cleanup")
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
			t.Fatalf("remove attempt %d after cancel: %v", attempt+1, err)
		}
	}
}

func TestLinuxCATrustRecoversExactAnchorWithoutRootOwnership(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	if err := os.WriteFile(testEnv.anchorPath(), testEnv.ca.CertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := testEnv.syncBundle(); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := loadLinuxCATrustOwnership(); err != nil || exists {
		t.Fatalf("test unexpectedly has root ownership: exists=%v err=%v", exists, err)
	}
	if !isCATrustCleanupRequired() {
		t.Fatal("orphan exact fixed anchor was not reported cleanup-required")
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("recover exact orphan anchor: %v", err)
	}
	if _, err := os.Lstat(testEnv.anchorPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("orphan exact anchor remains: %v", err)
	}
	if contains, _, err := linuxTrustBundleContainsIdentity(testEnv.bundlePath(), identity); err != nil || contains {
		t.Fatalf("orphan exact CA remains in bundle: contains=%v err=%v", contains, err)
	}
	if isCATrustCleanupRequired() {
		t.Fatal("exact orphan anchor recovery remains cleanup-required")
	}
}

func TestLinuxCATrustOrphanRecoveryRefusesDifferentAnchor(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	foreign, err := LoadOrCreateCA(filepath.Join(testEnv.home, "foreign-orphan"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(testEnv.anchorPath(), foreign.CertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := persistCATrustIdentity(localCATrustIdentityPath(), caIdentityForCertificate(testEnv.ca.caCert)); err != nil {
		t.Fatal(err)
	}
	err = removeCATrust(testEnv.ca.CertPath())
	if caTrustOperationErrorCode(err) != caTrustCleanupRequiredCode {
		t.Fatalf("different orphan anchor cleanup = %v (%q)", err, caTrustOperationErrorCode(err))
	}
	anchorIdentity, exists, err := linuxAnchorIdentity(testEnv.backend)
	if err != nil || !exists || anchorIdentity != caIdentityForCertificate(foreign.caCert) {
		t.Fatalf("foreign orphan anchor changed: %v, %v, %v", anchorIdentity, exists, err)
	}
}

func TestLinuxCATrustRemovalSurvivesMissingLocalCA(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"wfca.crt", "wfca.key"} {
		if err := os.Remove(filepath.Join(testEnv.stateDir, "ca", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("remove exact trust after local CA loss: %v", err)
	}
	if _, exists, err := loadLinuxCATrustOwnership(); err != nil || exists || isCATrustCleanupRequired() {
		t.Fatalf("cleanup after local CA loss: record=%v cleanup=%v err=%v", exists, isCATrustCleanupRequired(), err)
	}
}

func TestLinuxCATrustHelperRejectsTamperingAndNonRoot(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	identity := caIdentityForCertificate(testEnv.ca.caCert)
	if err := persistCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		t.Fatal(err)
	}
	encoded, err := buildEncodedLinuxCATrustRequest(linuxCATrustOperationInstall, testEnv.stateDir, identity)
	if err != nil {
		t.Fatal(err)
	}
	request, err := decodeLinuxCATrustRequest(encoded)
	if err != nil {
		t.Fatal(err)
	}
	request.OwnerUID++
	if err := validateElevatedLinuxCATrustRequest(request); err == nil {
		t.Fatal("tampered owner UID was accepted")
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"schema_version":1,"action":"install","owner_uid":0,"state_dir":"/tmp/.wcf","backend":"debian","identity":{"sha1":"0000000000000000000000000000000000000000","sha256":"0000000000000000000000000000000000000000000000000000000000000000"},"extra":true}`))
	if _, err := decodeLinuxCATrustRequest(payload); err == nil {
		t.Fatal("unknown request field was accepted")
	}
	linuxEffectiveUID = func() int { return 1000 }
	if err := runLinuxCATrustHelperMode(encoded); err == nil {
		t.Fatal("non-root helper invocation was accepted")
	}
}

func TestLinuxCATrustPkexecPathRunsBoundedHelper(t *testing.T) {
	testEnv := newLinuxTrustTestEnv(t, "debian")
	linuxEffectiveUID = func() int { return 1000 }
	var invocation []string
	linuxRunPrivilegedCommand = func(_ context.Context, name string, args ...string) error {
		invocation = append([]string{name}, args...)
		if len(args) != 2 || !strings.HasPrefix(args[1], "--linux-ca-trust-helper=") {
			return errors.New("unexpected pkexec arguments")
		}
		linuxEffectiveUID = func() int { return 0 }
		defer func() { linuxEffectiveUID = func() int { return 1000 } }()
		return runLinuxCATrustHelperMode(strings.TrimPrefix(args[1], "--linux-ca-trust-helper="))
	}
	if err := installCATrust(testEnv.ca.CertPath()); err != nil {
		t.Fatalf("pkexec install: %v", err)
	}
	if len(invocation) != 3 || invocation[0] != "/fake/pkexec" || invocation[1] != "/fake/wcf-client" {
		t.Fatalf("pkexec invocation = %#v", invocation)
	}
	if !isCATrusted(testEnv.ca.CertPath()) {
		t.Fatal("pkexec helper did not install exact trust")
	}
}

func TestLinuxStaleRootOwnershipCleanupUsesPrivilegedHelper(t *testing.T) {
	env := newLinuxTrustTestEnv(t, "debian")
	if err := installCATrust(env.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	backend, err := linuxTrustBackendByID("debian")
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce an administrator removing the certificate while leaving its
	// protected ownership record behind. Routing is already conclusively off.
	if err := os.Remove(linuxTrustPath(filepath.Join(backend.AnchorDir, linuxCATrustAnchorFileName))); err != nil {
		t.Fatal(err)
	}
	linuxEffectiveUID = func() int { return 1000 }
	calls := 0
	linuxRunPrivilegedCommand = func(_ context.Context, name string, args ...string) error {
		calls++
		if name != "/fake/pkexec" || len(args) != 2 {
			return errors.New("unexpected privilege request")
		}
		linuxEffectiveUID = func() int { return 0 }
		defer func() { linuxEffectiveUID = func() int { return 1000 } }()
		return runLinuxCATrustHelperMode(strings.TrimPrefix(args[1], "--linux-ca-trust-helper="))
	}
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	installLinuxRoutingTestHooks(t, host, "GNOME")
	if err := clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", env.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	health := inspectSystemProxy("127.0.0.1:8400", "127.0.0.1:8401")
	if !routingIsConclusiveWCFInactive(health) {
		t.Fatalf("stale trust record concealed inactive routing: %+v", health)
	}
	if err := removeCATrust(env.ca.CertPath()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("privileged cleanup calls = %d", calls)
	}
	if _, exists, err := loadLinuxCATrustOwnership(); err != nil || exists {
		t.Fatalf("ownership residue: exists=%v err=%v", exists, err)
	}
}
