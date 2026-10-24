//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	linuxNSSOwnershipSchema       = 2
	linuxNSSTransactionSchema     = 2
	linuxNSSOwnershipFileName     = "linux-nss-ca-trust-ownership.json"
	linuxNSSTransactionFileName   = "linux-nss-ca-trust-transaction.json"
	linuxNSSStoreNative           = "native"
	linuxNSSStoreSnap             = "snap"
	linuxNSSChromiumSnap          = "chromium"
	linuxNSSCurrentLink           = "current"
	linuxNSSPreferredTrust        = "C,,"
	linuxNSSCreatedDirectory      = "directory"
	linuxNSSCreatedFile           = "file"
	linuxNSSCreatedSymlink        = "symlink"
	linuxNSSCommandTimeout        = 10 * time.Second
	linuxNSSCommandOutputBytes    = 512 * 1024
	linuxNSSDatabaseSnapshotBytes = 128 * 1024 * 1024
	maxLinuxNSSOwnershipBytes     = 1024 * 1024
	maxLinuxNSSTransactionBytes   = 2 * 1024 * 1024
	maxLinuxNSSCertificates       = 2048
	maxLinuxNSSNicknameBytes      = 512
	maxLinuxNSSNicknameCollisions = 100
	linuxSQLitePendingByte        = int64(0x40000000)
	linuxSQLiteLockByteCount      = int64(512)
)

var (
	linuxNSSCertutilCandidates = []string{
		"/usr/bin/certutil",
		"/usr/sbin/certutil",
	}
	linuxNSSNativeBrowserCandidates = []string{
		"/usr/bin/google-chrome",
		"/usr/bin/google-chrome-stable",
		"/usr/bin/google-chrome-beta",
		"/usr/bin/google-chrome-unstable",
		"/opt/google/chrome/chrome",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/lib/chromium/chromium",
	}
	linuxNSSSnapMountRoot = "/snap"
	linuxNSSCurrentUID    = os.Getuid
	linuxNSSCurrentEUID   = os.Geteuid
	linuxNSSCurrentHome   = os.UserHomeDir
	linuxNSSRunCommand    = runLinuxNSSCommand
)

var linuxNSSRevisionPattern = regexp.MustCompile(`^(?:[0-9]+|x[0-9]+)$`)

type linuxNSSStore struct {
	ID           string
	Kind         string
	Root         string
	DatabaseDir  string
	Revision     string
	Current      bool
	MissingRoot  bool
	MissingAlias bool
}

type linuxNSSOwnedCertificate struct {
	StoreID     string                   `json:"store_id"`
	Kind        string                   `json:"kind"`
	Root        string                   `json:"root"`
	DatabaseDir string                   `json:"database_dir"`
	Revision    string                   `json:"revision,omitempty"`
	Nickname    string                   `json:"nickname"`
	Identity    persistedCATrustIdentity `json:"identity"`
}

func (record linuxNSSOwnedCertificate) caIdentity() caCertificateIdentity {
	return caCertificateIdentity{SHA1: record.Identity.SHA1, SHA256: record.Identity.SHA256}
}

type linuxNSSOwnership struct {
	SchemaVersion int                        `json:"schema_version"`
	OwnerUID      int                        `json:"owner_uid"`
	StateDir      string                     `json:"state_dir"`
	Identity      persistedCATrustIdentity   `json:"identity"`
	Certificates  []linuxNSSOwnedCertificate `json:"certificates"`
	CreatedPaths  []linuxNSSCreatedPath      `json:"created_paths,omitempty"`
}

func (record linuxNSSOwnership) caIdentity() caCertificateIdentity {
	return caCertificateIdentity{SHA1: record.Identity.SHA1, SHA256: record.Identity.SHA256}
}

type linuxNSSRemovedCertificate struct {
	Record linuxNSSOwnedCertificate `json:"record"`
	PEM    []byte                   `json:"pem"`
	Trust  string                   `json:"trust"`
}

type linuxNSSTransaction struct {
	SchemaVersion int                          `json:"schema_version"`
	OwnerUID      int                          `json:"owner_uid"`
	StateDir      string                       `json:"state_dir"`
	Target        persistedCATrustIdentity     `json:"target"`
	Previous      *linuxNSSOwnership           `json:"previous,omitempty"`
	Next          *linuxNSSOwnership           `json:"next,omitempty"`
	Added         []linuxNSSOwnedCertificate   `json:"added,omitempty"`
	Removed       []linuxNSSRemovedCertificate `json:"removed,omitempty"`
	// CreatedPaths contains only filesystem objects first created by this
	// transaction. Previous/Next carry the complete committed provenance.
	CreatedPaths    []linuxNSSCreatedPath `json:"created_paths,omitempty"`
	CleanupPrepared bool                  `json:"cleanup_prepared,omitempty"`
	Finalizing      bool                  `json:"finalizing,omitempty"`
}

// linuxNSSCreatedPath is exact provenance for an object that did not exist
// before WCF initialized an NSS database. A planned entry is persisted before
// creation. Captured device/inode metadata is persisted immediately after the
// object appears; an existing but uncaptured planned path is intentionally
// cleanup-required because ownership cannot be proven after an interruption.
type linuxNSSCreatedPath struct {
	StoreID     string `json:"store_id"`
	Kind        string `json:"kind"`
	Root        string `json:"root"`
	DatabaseDir string `json:"database_dir"`
	Revision    string `json:"revision,omitempty"`
	Path        string `json:"path"`
	ObjectType  string `json:"object_type"`
	Captured    bool   `json:"captured"`
	Device      uint64 `json:"device,omitempty"`
	Inode       uint64 `json:"inode,omitempty"`
	Mode        uint32 `json:"mode,omitempty"`
	LinkTarget  string `json:"link_target,omitempty"`
	InitialSHA  string `json:"initial_sha256,omitempty"`
}

type linuxNSSPreparedMutation struct {
	transaction linuxNSSTransaction
	active      bool
}

type linuxNSSCertificate struct {
	Nickname string
	Trust    string
	PEM      []byte
	Identity caCertificateIdentity
}

type linuxNSSBoundedOutput struct {
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (output *linuxNSSBoundedOutput) Write(p []byte) (int, error) {
	remaining := output.limit - output.buffer.Len()
	if output.limit-output.buffer.Len() > 0 {
		if remaining > len(p) {
			remaining = len(p)
		}
		_, _ = output.buffer.Write(p[:remaining])
	}
	if len(p) > remaining {
		output.truncated = true
	}
	return len(p), nil
}

func linuxNSSOwnershipPath(stateDir string) string {
	return filepath.Join(stateDir, linuxNSSOwnershipFileName)
}

func linuxNSSTransactionPath(stateDir string) string {
	return filepath.Join(stateDir, linuxNSSTransactionFileName)
}

func discoverLinuxNSSStores() ([]linuxNSSStore, error) {
	home, err := linuxNSSValidatedHome()
	if err != nil {
		return nil, err
	}
	stores := make([]linuxNSSStore, 0, 3)
	nativeInstalled, err := linuxNSSNativeBrowserInstalled()
	if err != nil {
		return nil, err
	}
	if nativeInstalled {
		databaseDir, err := linuxNSSNativeDatabaseDir(home)
		if err != nil {
			return nil, err
		}
		stores = append(stores, linuxNSSStore{
			ID:          linuxNSSStoreNative,
			Kind:        linuxNSSStoreNative,
			Root:        home,
			DatabaseDir: databaseDir,
		})
	}
	snapStores, err := discoverLinuxNSSChromiumSnapStores(home)
	if err != nil {
		return nil, err
	}
	stores = append(stores, snapStores...)
	sort.Slice(stores, func(i, j int) bool { return stores[i].ID < stores[j].ID })
	for i := 1; i < len(stores); i++ {
		if stores[i-1].ID == stores[i].ID || stores[i-1].DatabaseDir != "" && stores[i-1].DatabaseDir == stores[i].DatabaseDir {
			return nil, errors.New("duplicate Linux Chromium NSS trust store")
		}
	}
	return stores, nil
}

func linuxNSSValidatedHome() (string, error) {
	home, err := linuxNSSCurrentHome()
	if err != nil {
		return "", fmt.Errorf("resolve Linux browser trust home: %w", err)
	}
	home, err = filepath.Abs(filepath.Clean(home))
	if err != nil || home == string(filepath.Separator) {
		return "", errors.Join(err, errors.New("invalid Linux browser trust home"))
	}
	if err := validateLinuxNSSOwnedDirectory(home, linuxNSSCurrentUID(), false); err != nil {
		return "", fmt.Errorf("validate Linux browser trust home: %w", err)
	}
	return home, nil
}

func linuxNSSNativeBrowserInstalled() (bool, error) {
	for _, candidate := range linuxNSSNativeBrowserCandidates {
		if !filepath.IsAbs(candidate) || filepath.Clean(candidate) != candidate {
			return false, errors.New("linux browser candidate is not an absolute canonical path")
		}
		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		resolved := candidate
		if info.Mode()&os.ModeSymlink != 0 {
			resolved, err = filepath.EvalSymlinks(candidate)
			if err != nil {
				return false, err
			}
			info, err = os.Stat(resolved)
			if err != nil {
				return false, err
			}
		}
		if linuxNSSPathWithin(filepath.Clean(linuxNSSSnapMountRoot), resolved) {
			continue
		}
		if info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return true, nil
		}
	}
	return false, nil
}

func linuxNSSNativeDatabaseDir(home string) (string, error) {
	classic := filepath.Join(home, ".pki", "nssdb")
	if info, err := os.Lstat(classic); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", errors.New("classic Chromium NSS path is not a real directory")
		}
		return classic, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Chromium M146+ uses the XDG database only when it already exists (or
	// when Chromium creates a fresh store itself). Preserve such an existing
	// database. When neither location exists, create the classic path: older
	// supported Chromium releases require it and current Chromium deliberately
	// prefers it when present.
	dataHome := strings.TrimSpace(os.Getenv("XDG_DATA_HOME"))
	if dataHome == "" {
		dataHome = filepath.Join(home, ".local", "share")
	} else if !filepath.IsAbs(dataHome) || filepath.Clean(dataHome) != dataHome || !linuxNSSPathWithin(home, dataHome) {
		return "", errors.New("the XDG_DATA_HOME path is outside the supported current-user home")
	}
	xdg := filepath.Join(dataHome, "pki", "nssdb")
	if info, err := os.Lstat(xdg); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", errors.New("the XDG Chromium NSS path is not a real directory")
		}
		return xdg, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return classic, nil
}

func discoverLinuxNSSChromiumSnapStores(home string) ([]linuxNSSStore, error) {
	mountDir := filepath.Join(filepath.Clean(linuxNSSSnapMountRoot), linuxNSSChromiumSnap)
	info, err := os.Lstat(mountDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("chromium snap mount root is not a real directory")
	}
	currentLink := filepath.Join(mountDir, linuxNSSCurrentLink)
	currentRevision, err := linuxNSSSnapCurrentRevision(currentLink, mountDir)
	if err != nil {
		return nil, err
	}
	strict, err := linuxNSSSnapRevisionIsStrict(filepath.Join(mountDir, currentRevision))
	if err != nil {
		return nil, err
	}
	if !strict {
		return nil, nil
	}
	entries, err := os.ReadDir(mountDir)
	if err != nil {
		return nil, err
	}
	installed := make(map[string]bool)
	for _, entry := range entries {
		if !linuxNSSRevisionPattern.MatchString(entry.Name()) {
			continue
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !entryInfo.IsDir() || entryInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}
		strict, err := linuxNSSSnapRevisionIsStrict(filepath.Join(mountDir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("validate Chromium snap revision %s: %w", entry.Name(), err)
		}
		if strict {
			installed[entry.Name()] = true
		}
	}
	if !installed[currentRevision] {
		return nil, errors.New("current Chromium snap revision is not installed")
	}
	revisions := make([]string, 0, len(installed))
	for revision := range installed {
		revisions = append(revisions, revision)
	}
	sort.Strings(revisions)
	stores := make([]linuxNSSStore, 0, len(revisions))
	missingAlias, err := linuxNSSInspectSnapUserCurrentAlias(home, currentRevision)
	if err != nil {
		return nil, err
	}
	for _, revision := range revisions {
		root := filepath.Join(home, "snap", linuxNSSChromiumSnap, revision)
		rootInfo, statErr := os.Lstat(root)
		if errors.Is(statErr, os.ErrNotExist) {
			if revision == currentRevision {
				stores = append(stores, linuxNSSStore{
					ID:           linuxNSSSnapStoreID(revision),
					Kind:         linuxNSSStoreSnap,
					Root:         root,
					DatabaseDir:  filepath.Join(root, ".pki", "nssdb"),
					Revision:     revision,
					Current:      true,
					MissingRoot:  true,
					MissingAlias: missingAlias,
				})
			}
			continue
		}
		if statErr != nil {
			return nil, statErr
		}
		if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
			return nil, fmt.Errorf("chromium snap user revision %s is not a real directory", revision)
		}
		if err := validateLinuxNSSOwnedDirectory(root, linuxNSSCurrentUID(), true); err != nil {
			return nil, fmt.Errorf("validate Chromium snap user revision %s: %w", revision, err)
		}
		databaseDir := filepath.Join(root, ".pki", "nssdb")
		if classicInfo, classicErr := os.Lstat(databaseDir); classicErr == nil {
			if classicInfo.Mode()&os.ModeSymlink != 0 || !classicInfo.IsDir() {
				return nil, fmt.Errorf("chromium snap classic NSS path for revision %s is not a real directory", revision)
			}
		} else if !errors.Is(classicErr, os.ErrNotExist) {
			return nil, classicErr
		} else {
			xdg := filepath.Join(root, ".local", "share", "pki", "nssdb")
			if xdgInfo, xdgErr := os.Lstat(xdg); xdgErr == nil {
				if xdgInfo.Mode()&os.ModeSymlink != 0 || !xdgInfo.IsDir() {
					return nil, fmt.Errorf("chromium snap XDG NSS path for revision %s is not a real directory", revision)
				}
				databaseDir = xdg
			} else if !errors.Is(xdgErr, os.ErrNotExist) {
				return nil, xdgErr
			}
		}
		stores = append(stores, linuxNSSStore{
			ID:           linuxNSSSnapStoreID(revision),
			Kind:         linuxNSSStoreSnap,
			Root:         root,
			DatabaseDir:  databaseDir,
			Revision:     revision,
			Current:      revision == currentRevision,
			MissingAlias: revision == currentRevision && missingAlias,
		})
	}
	return stores, nil
}

func linuxNSSInspectSnapUserCurrentAlias(home, revision string) (bool, error) {
	alias := filepath.Join(home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
	info, err := os.Lstat(alias)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return false, errors.New("current Chromium snap user alias is not a symbolic link")
	}
	target, err := os.Readlink(alias)
	if err != nil {
		return false, err
	}
	if target != revision {
		return false, errors.New("current Chromium snap user alias names a different revision")
	}
	return false, nil
}

func linuxNSSSnapCurrentRevision(currentLink, mountDir string) (string, error) {
	info, err := os.Lstat(currentLink)
	if err != nil {
		return "", fmt.Errorf("inspect current Chromium snap revision: %w", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", errors.New("current Chromium snap revision is not a symbolic link")
	}
	target, err := os.Readlink(currentLink)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(mountDir, target)
	}
	target = filepath.Clean(target)
	if filepath.Dir(target) != filepath.Clean(mountDir) || !linuxNSSRevisionPattern.MatchString(filepath.Base(target)) {
		return "", errors.New("current Chromium snap revision link escapes its mount root")
	}
	return filepath.Base(target), nil
}

func linuxNSSSnapRevisionIsStrict(revisionRoot string) (bool, error) {
	data, exists, err := readBoundedRegularFile(filepath.Join(revisionRoot, "meta", "snap.yaml"), 1024*1024)
	if err != nil || !exists {
		return false, errors.Join(err, errors.New("chromium snap metadata is unavailable"))
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "confinement: strict" {
			return true, nil
		}
	}
	return false, nil
}

func linuxNSSSnapStoreID(revision string) string {
	return linuxNSSStoreSnap + ":" + linuxNSSChromiumSnap + ":" + revision
}

func linuxNSSPathWithin(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func resolveLinuxNSSCertutil() (string, error) {
	for _, candidate := range linuxNSSCertutilCandidates {
		if !filepath.IsAbs(candidate) || filepath.Clean(candidate) != candidate {
			continue
		}
		if err := validateLinuxNSSRootExecutable(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", errors.New("a root-owned absolute certutil is required (install libnss3-tools or nss-tools)")
}

func validateLinuxNSSRootExecutable(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("certutil is not a real executable file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("certutil is not protected by root ownership")
	}
	return nil
}

func runLinuxNSSCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	command := exec.CommandContext(ctx, name, args...)
	command.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	stdout := &linuxNSSBoundedOutput{limit: linuxNSSCommandOutputBytes}
	stderr := &linuxNSSBoundedOutput{limit: linuxNSSCommandOutputBytes}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	if stdout.truncated || stderr.truncated {
		return nil, errors.New("certutil output exceeded the supported limit")
	}
	if err != nil && stderr.buffer.Len() != 0 {
		return stderr.buffer.Bytes(), err
	}
	return stdout.buffer.Bytes(), err
}

func invokeLinuxNSSCertutil(args ...string) ([]byte, error) {
	if linuxNSSCurrentEUID() == 0 {
		return nil, errors.New("refusing to run certutil as root for a user NSS database")
	}
	certutil, err := resolveLinuxNSSCertutil()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), linuxNSSCommandTimeout)
	defer cancel()
	output, err := linuxNSSRunCommand(ctx, certutil, args...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, fmt.Errorf("certutil timed out: %w", context.DeadlineExceeded)
	}
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			return nil, fmt.Errorf("certutil failed: %w", err)
		}
		return nil, fmt.Errorf("certutil failed: %s: %w", message, err)
	}
	return output, nil
}

func ensureLinuxNSSDatabase(store linuxNSSStore) error {
	if store.MissingRoot {
		if store.Kind != linuxNSSStoreSnap || !store.Current || !linuxNSSRevisionPattern.MatchString(store.Revision) {
			return errors.New("refusing to create an ambiguous Chromium snap user data root")
		}
		if err := ensureLinuxNSSCurrentSnapRoot(store); err != nil {
			return err
		}
		store.MissingRoot = false
	}
	if store.Kind == linuxNSSStoreSnap && store.Current {
		if err := ensureLinuxNSSCurrentSnapRoot(store); err != nil {
			return err
		}
		store.MissingAlias = false
	}
	if err := validateLinuxNSSStore(store); err != nil {
		return err
	}
	initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
	if err != nil {
		return err
	}
	if initialized {
		return nil
	}
	if err := ensureLinuxNSSOwnedPath(store.Root, store.DatabaseDir, linuxNSSCurrentUID()); err != nil {
		return err
	}
	if _, err := invokeLinuxNSSCertutil("-N", "-d", "sql:"+store.DatabaseDir, "--empty-password"); err != nil {
		return fmt.Errorf("initialize Chromium NSS database %s: %w", store.ID, err)
	}
	initialized, err = linuxNSSDatabaseInitialized(store.DatabaseDir)
	if err != nil || !initialized {
		return errors.Join(err, fmt.Errorf("certutil did not initialize Chromium NSS database %s", store.ID))
	}
	return nil
}

func planLinuxNSSStoreInitialization(store linuxNSSStore) ([]linuxNSSCreatedPath, error) {
	home, err := linuxNSSValidatedHome()
	if err != nil {
		return nil, err
	}
	if store.Kind == linuxNSSStoreSnap {
		expectedRoot := filepath.Join(home, "snap", linuxNSSChromiumSnap, store.Revision)
		if store.Root != expectedRoot || !linuxNSSRevisionPattern.MatchString(store.Revision) {
			return nil, errors.New("refusing to initialize an ambiguous Chromium snap store")
		}
	}
	if store.Kind == linuxNSSStoreNative && store.Root != home {
		return nil, errors.New("native Chromium NSS store is outside the current-user home")
	}
	if !linuxNSSPathWithin(home, store.DatabaseDir) {
		return nil, errors.New("chromium NSS database is outside the current-user home")
	}

	created := make([]linuxNSSCreatedPath, 0, 8)
	relative, err := filepath.Rel(home, store.DatabaseDir)
	if err != nil {
		return nil, err
	}
	current := home
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			return nil, errors.New("invalid Chromium NSS database path component")
		}
		current = filepath.Join(current, component)
		info, statErr := os.Lstat(current)
		switch {
		case errors.Is(statErr, os.ErrNotExist):
			if store.Kind == linuxNSSStoreSnap && !store.Current {
				return nil, errors.New("refusing to create state for a non-current Chromium snap revision")
			}
			created = append(created, newLinuxNSSCreatedPath(store, current, linuxNSSCreatedDirectory))
		case statErr != nil:
			return nil, statErr
		case info.Mode()&os.ModeSymlink != 0 || !info.IsDir():
			return nil, fmt.Errorf("the NSS database ancestor is not a private real directory: %s", current)
		default:
			if err := validateLinuxNSSFileOwner(info, linuxNSSCurrentUID()); err != nil {
				return nil, err
			}
			if err := hardenLinuxNSSOwnedDirectory(current, info, linuxNSSCurrentUID()); err != nil {
				return nil, err
			}
		}
	}

	if store.Kind == linuxNSSStoreSnap && store.Current {
		alias := filepath.Join(home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
		info, statErr := os.Lstat(alias)
		switch {
		case errors.Is(statErr, os.ErrNotExist):
			created = append(created, newLinuxNSSCreatedPath(store, alias, linuxNSSCreatedSymlink))
		case statErr != nil:
			return nil, statErr
		case info.Mode()&os.ModeSymlink == 0:
			return nil, errors.New("current Chromium snap user alias is not a symbolic link")
		default:
			target, readErr := os.Readlink(alias)
			if readErr != nil || target != store.Revision {
				return nil, errors.Join(readErr, errors.New("current Chromium snap user alias names a different revision"))
			}
		}
	}

	initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
	if err != nil {
		return nil, err
	}
	if initialized {
		return created, nil
	}
	if store.Kind == linuxNSSStoreSnap && !store.Current {
		return nil, errors.New("refusing to initialize a non-current Chromium snap revision")
	}
	for _, name := range linuxNSSDatabaseFileNames() {
		path := filepath.Join(store.DatabaseDir, name)
		if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
			return nil, errors.Join(statErr, fmt.Errorf("uninitialized Chromium NSS database file already exists: %s", path))
		}
		created = append(created, newLinuxNSSCreatedPath(store, path, linuxNSSCreatedFile))
	}
	return created, nil
}

func newLinuxNSSCreatedPath(store linuxNSSStore, path, objectType string) linuxNSSCreatedPath {
	return linuxNSSCreatedPath{
		StoreID:     store.ID,
		Kind:        store.Kind,
		Root:        store.Root,
		DatabaseDir: store.DatabaseDir,
		Revision:    store.Revision,
		Path:        path,
		ObjectType:  objectType,
	}
}

func linuxNSSDatabaseFileNames() []string {
	return []string{"cert9.db", "key4.db", "pkcs11.txt"}
}

func ensureLinuxNSSDatabaseTransactional(stateDir string, transaction *linuxNSSTransaction, store linuxNSSStore) error {
	for index := range transaction.CreatedPaths {
		record := &transaction.CreatedPaths[index]
		if record.StoreID != store.ID || record.ObjectType != linuxNSSCreatedDirectory || record.Captured {
			continue
		}
		if err := os.Mkdir(record.Path, 0o700); err != nil {
			return fmt.Errorf("create Chromium NSS directory %s: %w", record.Path, err)
		}
		if err := captureLinuxNSSCreatedPath(record); err != nil {
			return err
		}
		if err := updateLinuxNSSTransaction(stateDir, *transaction); err != nil {
			return fmt.Errorf("persist Chromium NSS directory provenance: %w", err)
		}
	}
	for index := range transaction.CreatedPaths {
		record := &transaction.CreatedPaths[index]
		if record.StoreID != store.ID || record.ObjectType != linuxNSSCreatedSymlink || record.Captured {
			continue
		}
		if err := os.Symlink(store.Revision, record.Path); err != nil {
			return fmt.Errorf("create current Chromium snap user alias: %w", err)
		}
		if err := captureLinuxNSSCreatedPath(record); err != nil {
			return err
		}
		if err := updateLinuxNSSTransaction(stateDir, *transaction); err != nil {
			return fmt.Errorf("persist Chromium snap alias provenance: %w", err)
		}
	}
	store.MissingRoot = false
	store.MissingAlias = false
	if err := validateLinuxNSSStore(store); err != nil {
		return err
	}
	initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
	if err != nil {
		return err
	}
	if initialized {
		return nil
	}
	if _, err := invokeLinuxNSSCertutil("-N", "-d", "sql:"+store.DatabaseDir, "--empty-password"); err != nil {
		return fmt.Errorf("initialize Chromium NSS database %s: %w", store.ID, err)
	}
	for index := range transaction.CreatedPaths {
		record := &transaction.CreatedPaths[index]
		if record.StoreID != store.ID || record.ObjectType != linuxNSSCreatedFile || record.Captured {
			continue
		}
		if err := captureLinuxNSSCreatedPath(record); err != nil {
			return err
		}
	}
	if err := updateLinuxNSSTransaction(stateDir, *transaction); err != nil {
		return fmt.Errorf("persist Chromium NSS database provenance: %w", err)
	}
	initialized, err = linuxNSSDatabaseInitialized(store.DatabaseDir)
	if err != nil || !initialized {
		return errors.Join(err, fmt.Errorf("certutil did not initialize Chromium NSS database %s", store.ID))
	}
	return nil
}

func updateLinuxNSSTransaction(stateDir string, next linuxNSSTransaction) error {
	current, exists, err := loadLinuxNSSTransaction(stateDir)
	if err != nil || !exists {
		return errors.Join(err, errors.New("linux NSS transaction disappeared while recording filesystem provenance"))
	}
	if len(current.CreatedPaths) != len(next.CreatedPaths) {
		return errors.New("linux NSS creation plan changed while recording filesystem provenance")
	}
	for index := range current.CreatedPaths {
		before := current.CreatedPaths[index]
		after := next.CreatedPaths[index]
		beforeCapture := before
		afterCapture := after
		beforeCapture.Captured, afterCapture.Captured = false, false
		beforeCapture.Device, afterCapture.Device = 0, 0
		beforeCapture.Inode, afterCapture.Inode = 0, 0
		beforeCapture.Mode, afterCapture.Mode = 0, 0
		beforeCapture.LinkTarget, afterCapture.LinkTarget = "", ""
		beforeCapture.InitialSHA, afterCapture.InitialSHA = "", ""
		if beforeCapture != afterCapture || before.Captured && before != after || !before.Captured && !after.Captured && before != after {
			return errors.New("linux NSS filesystem provenance changed unexpectedly")
		}
	}
	current.CreatedPaths = nil
	nextWithoutCreated := next
	nextWithoutCreated.CreatedPaths = nil
	if !equalLinuxNSSTransaction(current, nextWithoutCreated) {
		return errors.New("linux NSS transaction changed while recording filesystem provenance")
	}
	return writeLinuxNSSTransaction(stateDir, next)
}

func captureLinuxNSSCreatedPath(record *linuxNSSCreatedPath) error {
	info, err := os.Lstat(record.Path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Ino == 0 {
		return errors.New("capture Chromium NSS filesystem identity")
	}
	switch record.ObjectType {
	case linuxNSSCreatedDirectory:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("created Chromium NSS directory changed type")
		}
	case linuxNSSCreatedFile:
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("created Chromium NSS database file changed type")
		}
		contents, exists, readErr := readBoundedRegularFile(record.Path, linuxNSSDatabaseSnapshotBytes)
		if readErr != nil || !exists {
			return errors.Join(readErr, errors.New("read created Chromium NSS database file"))
		}
		digest := sha256.Sum256(contents)
		record.InitialSHA = hex.EncodeToString(digest[:])
	case linuxNSSCreatedSymlink:
		if info.Mode()&os.ModeSymlink == 0 {
			return errors.New("created Chromium snap alias changed type")
		}
		target, readErr := os.Readlink(record.Path)
		if readErr != nil {
			return readErr
		}
		record.LinkTarget = target
	default:
		return errors.New("unsupported created Chromium NSS object type")
	}
	record.Captured = true
	record.Device = uint64(stat.Dev)
	record.Inode = uint64(stat.Ino)
	record.Mode = uint32(info.Mode().Perm())
	return nil
}

func ensureLinuxNSSCurrentSnapRoot(store linuxNSSStore) error {
	home, err := linuxNSSValidatedHome()
	if err != nil {
		return err
	}
	expectedRoot := filepath.Join(home, "snap", linuxNSSChromiumSnap, store.Revision)
	xdgDatabase := filepath.Join(expectedRoot, ".local", "share", "pki", "nssdb")
	classicDatabase := filepath.Join(expectedRoot, ".pki", "nssdb")
	if store.Root != expectedRoot || store.DatabaseDir != xdgDatabase && store.DatabaseDir != classicDatabase {
		return errors.New("current Chromium snap store is outside its canonical user root")
	}
	if err := ensureLinuxNSSOwnedPath(home, expectedRoot, linuxNSSCurrentUID()); err != nil {
		return fmt.Errorf("create current Chromium snap user root: %w", err)
	}
	alias := filepath.Join(home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
	aliasInfo, err := os.Lstat(alias)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Symlink(store.Revision, alias); err != nil {
			return fmt.Errorf("create current Chromium snap user alias: %w", err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	if aliasInfo.Mode()&os.ModeSymlink == 0 {
		return errors.New("current Chromium snap user alias is not a symbolic link")
	}
	target, err := os.Readlink(alias)
	if err != nil {
		return err
	}
	if target != store.Revision {
		return errors.New("current Chromium snap user alias names a different revision")
	}
	return nil
}

func linuxNSSDatabaseInitialized(databaseDir string) (bool, error) {
	info, err := os.Lstat(databaseDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false, errors.New("chromium NSS database path is not a real directory")
	}
	found := 0
	for _, name := range linuxNSSDatabaseFileNames() {
		path := filepath.Join(databaseDir, name)
		fileInfo, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return false, statErr
		}
		found++
		if fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() {
			return false, fmt.Errorf("chromium NSS database file %s is not regular", name)
		}
		if err := validateLinuxNSSFileOwner(fileInfo, linuxNSSCurrentUID()); err != nil || fileInfo.Mode().Perm()&0o022 != 0 {
			return false, errors.Join(err, fmt.Errorf("chromium NSS database file %s is not privately controlled", name))
		}
	}
	if found == 0 {
		entries, readErr := os.ReadDir(databaseDir)
		if readErr != nil {
			return false, readErr
		}
		if len(entries) != 0 {
			return false, errors.New("refusing to initialize a non-empty unsupported Chromium NSS directory")
		}
		return false, nil
	}
	if found != 3 {
		return false, errors.New("chromium NSS SQL database is incomplete")
	}
	return true, nil
}

func validateLinuxNSSStore(store linuxNSSStore) error {
	if store.ID == "" || store.Root == "" || store.DatabaseDir == "" || !filepath.IsAbs(store.Root) || !filepath.IsAbs(store.DatabaseDir) ||
		filepath.Clean(store.Root) != store.Root || filepath.Clean(store.DatabaseDir) != store.DatabaseDir || !linuxNSSPathWithin(store.Root, store.DatabaseDir) {
		return errors.New("invalid Linux Chromium NSS store path")
	}
	if store.Kind != linuxNSSStoreNative && store.Kind != linuxNSSStoreSnap {
		return errors.New("invalid Linux Chromium NSS store kind")
	}
	if err := validateLinuxNSSOwnedDirectory(store.Root, linuxNSSCurrentUID(), store.Kind == linuxNSSStoreSnap); err != nil {
		return err
	}
	return nil
}

func validateLinuxNSSOwnedDirectory(path string, ownerUID int, privateWrite bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("path is not a real directory")
	}
	if err := validateLinuxNSSFileOwner(info, ownerUID); err != nil {
		return err
	}
	if privateWrite && info.Mode().Perm()&0o022 != 0 {
		return errors.New("directory is writable by another user")
	}
	return nil
}

func validateLinuxNSSFileOwner(info fs.FileInfo, ownerUID int) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != ownerUID {
		return fmt.Errorf("path is not owned by current UID %d", ownerUID)
	}
	return nil
}

func ensureLinuxNSSOwnedPath(root, target string, ownerUID int) error {
	if !linuxNSSPathWithin(root, target) {
		return errors.New("the NSS database path escapes its browser data root")
	}
	relative, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	current := root
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			return errors.New("invalid NSS database path component")
		}
		current = filepath.Join(current, component)
		info, statErr := os.Lstat(current)
		if errors.Is(statErr, os.ErrNotExist) {
			if err := os.Mkdir(current, 0o700); err != nil {
				return err
			}
			info, statErr = os.Lstat(current)
		}
		if statErr != nil {
			return statErr
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("the NSS database ancestor is not a private real directory: %s", current)
		}
		if err := validateLinuxNSSFileOwner(info, ownerUID); err != nil {
			return err
		}
		if err := hardenLinuxNSSOwnedDirectory(current, info, ownerUID); err != nil {
			return err
		}
	}
	return nil
}

func inspectLinuxNSSDatabase(store linuxNSSStore) ([]linuxNSSCertificate, error) {
	if err := validateLinuxNSSStore(store); err != nil {
		return nil, err
	}
	initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
	if err != nil || !initialized {
		return nil, errors.Join(err, errors.New("chromium NSS database is not initialized"))
	}
	output, err := invokeLinuxNSSCertutil("-L", "-d", "sql:"+store.DatabaseDir)
	if err != nil {
		return nil, err
	}
	listed, err := parseLinuxNSSCertificateList(output)
	if err != nil {
		return nil, err
	}
	type pendingCertificate struct {
		listed   linuxNSSListedCertificate
		exported map[caCertificateIdentity]linuxNSSExportedCertificate
	}
	pending := make([]pendingCertificate, 0, len(listed))
	groups := make(map[string][]int)
	for _, item := range listed {
		exportedBytes, err := invokeLinuxNSSCertutil("-L", "-d", "sql:"+store.DatabaseDir, "-n", linuxNSSCertificateURI(item.Nickname), "-a")
		if err != nil {
			return nil, fmt.Errorf("export NSS certificate %q: %w", item.Nickname, err)
		}
		exported, err := decodeLinuxNSSCertificateExport(exportedBytes)
		if err != nil {
			return nil, fmt.Errorf("parse NSS certificate %q: %w", item.Nickname, err)
		}
		exportedByIdentity := make(map[caCertificateIdentity]linuxNSSExportedCertificate, len(exported))
		for _, certificate := range exported {
			if _, duplicate := exportedByIdentity[certificate.Identity]; duplicate {
				return nil, fmt.Errorf("certutil returned duplicate certificate identity for nickname %q", item.Nickname)
			}
			exportedByIdentity[certificate.Identity] = certificate
		}
		index := len(pending)
		pending = append(pending, pendingCertificate{listed: item, exported: exportedByIdentity})
		groups[linuxNSSIdentitySetKey(exportedByIdentity)] = append(groups[linuxNSSIdentitySetKey(exportedByIdentity)], index)
	}

	certificates := make([]linuxNSSCertificate, len(pending))
	ambiguous := false
	for _, indexes := range groups {
		first := pending[indexes[0]].exported
		if len(indexes) != len(first) {
			return nil, errors.New("the NSS nickname and same-subject certificate counts do not match")
		}
		if len(indexes) == 1 {
			for _, exported := range first {
				certificates[indexes[0]] = linuxNSSCertificate{
					Nickname: pending[indexes[0]].listed.Nickname,
					Trust:    pending[indexes[0]].listed.Trust,
					PEM:      append([]byte(nil), exported.PEM...),
					Identity: exported.Identity,
				}
			}
			continue
		}
		ambiguous = true
	}
	if !ambiguous {
		return certificates, nil
	}

	scratch, err := cloneLinuxNSSDatabase(store, listed)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	for _, indexes := range groups {
		if len(indexes) == 1 {
			continue
		}
		remaining := cloneLinuxNSSExportedSet(pending[indexes[0]].exported)
		for position, index := range indexes {
			nickname := pending[index].listed.Nickname
			if _, err := invokeLinuxNSSCertutil("-D", "-d", "sql:"+scratch, "-n", linuxNSSCertificateURI(nickname)); err != nil {
				return nil, fmt.Errorf("resolve exact NSS certificate %q in private database clone: %w", nickname, err)
			}
			after := make(map[caCertificateIdentity]linuxNSSExportedCertificate)
			if position+1 < len(indexes) {
				nextNickname := pending[indexes[position+1]].listed.Nickname
				exportedBytes, err := invokeLinuxNSSCertutil("-L", "-d", "sql:"+scratch, "-n", linuxNSSCertificateURI(nextNickname), "-a")
				if err != nil {
					return nil, fmt.Errorf("inspect private NSS database clone after resolving %q: %w", nickname, err)
				}
				exported, err := decodeLinuxNSSCertificateExport(exportedBytes)
				if err != nil {
					return nil, err
				}
				for _, certificate := range exported {
					after[certificate.Identity] = certificate
				}
			}
			removed, err := linuxNSSRemovedExport(remaining, after)
			if err != nil {
				return nil, fmt.Errorf("resolve exact NSS certificate %q: %w", nickname, err)
			}
			certificates[index] = linuxNSSCertificate{
				Nickname: nickname,
				Trust:    pending[index].listed.Trust,
				PEM:      append([]byte(nil), removed.PEM...),
				Identity: removed.Identity,
			}
			remaining = after
		}
	}
	return certificates, nil
}

type linuxNSSExportedCertificate struct {
	PEM      []byte
	Identity caCertificateIdentity
}

func linuxNSSIdentitySetKey(certificates map[caCertificateIdentity]linuxNSSExportedCertificate) string {
	identities := make([]string, 0, len(certificates))
	for identity := range certificates {
		identities = append(identities, identity.SHA256+":"+identity.SHA1)
	}
	sort.Strings(identities)
	return strings.Join(identities, ",")
}

func cloneLinuxNSSExportedSet(source map[caCertificateIdentity]linuxNSSExportedCertificate) map[caCertificateIdentity]linuxNSSExportedCertificate {
	cloned := make(map[caCertificateIdentity]linuxNSSExportedCertificate, len(source))
	for identity, certificate := range source {
		cloned[identity] = certificate
	}
	return cloned
}

func linuxNSSRemovedExport(before, after map[caCertificateIdentity]linuxNSSExportedCertificate) (linuxNSSExportedCertificate, error) {
	if len(before) != len(after)+1 {
		return linuxNSSExportedCertificate{}, errors.New("private NSS database clone did not lose exactly one certificate")
	}
	for identity := range after {
		if _, exists := before[identity]; !exists {
			return linuxNSSExportedCertificate{}, errors.New("private NSS database clone gained an unexpected certificate")
		}
	}
	var removed linuxNSSExportedCertificate
	found := false
	for identity, certificate := range before {
		if _, exists := after[identity]; exists {
			continue
		}
		if found {
			return linuxNSSExportedCertificate{}, errors.New("private NSS database clone lost multiple certificates")
		}
		removed = certificate
		found = true
	}
	if !found {
		return linuxNSSExportedCertificate{}, errors.New("private NSS database clone did not identify a removed certificate")
	}
	return removed, nil
}

func cloneLinuxNSSDatabase(store linuxNSSStore, expected []linuxNSSListedCertificate) (string, error) {
	directory, err := os.MkdirTemp("", ".wcf-linux-nss-inspect-*")
	if err != nil {
		return "", err
	}
	failed := true
	defer func() {
		if failed {
			_ = os.RemoveAll(directory)
		}
	}()
	if _, err := invokeLinuxNSSCertutil("-N", "-d", "sql:"+directory, "--empty-password"); err != nil {
		return "", fmt.Errorf("initialize private NSS database clone: %w", err)
	}
	// certutil --merge would also duplicate private keys. Snapshot only cert9.db
	// while holding SQLite's complete lock-byte range, leaving the clone's newly
	// initialized key4.db empty.
	if err := copyLinuxNSSCertificateDatabaseSnapshot(
		filepath.Join(store.DatabaseDir, "cert9.db"),
		filepath.Join(directory, "cert9.db"),
	); err != nil {
		return "", fmt.Errorf("clone NSS certificate database for exact inspection: %w", err)
	}
	output, err := invokeLinuxNSSCertutil("-L", "-d", "sql:"+directory)
	if err != nil {
		return "", err
	}
	actual, err := parseLinuxNSSCertificateList(output)
	if err != nil || !equalLinuxNSSCertificateLists(expected, actual) {
		return "", errors.Join(err, errors.New("private NSS database clone does not match its source"))
	}
	failed = false
	return directory, nil
}

func copyLinuxNSSCertificateDatabaseSnapshot(sourcePath, destinationPath string) error {
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil {
		return err
	}
	if sourceInfo.Mode()&os.ModeSymlink != 0 || !sourceInfo.Mode().IsRegular() || sourceInfo.Mode().Perm()&0o022 != 0 {
		return errors.New("the NSS certificate database is not a privately controlled regular file")
	}
	if err := validateLinuxNSSFileOwner(sourceInfo, linuxNSSCurrentUID()); err != nil {
		return err
	}
	if sourceInfo.Size() <= 0 || sourceInfo.Size() > linuxNSSDatabaseSnapshotBytes {
		return errors.New("the NSS certificate database size is outside the supported limit")
	}

	sourceFD, err := unix.Open(sourcePath, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	source := os.NewFile(uintptr(sourceFD), sourcePath)
	if source == nil {
		_ = unix.Close(sourceFD)
		return errors.New("create NSS certificate database snapshot handle")
	}
	defer source.Close()
	openedInfo, err := source.Stat()
	if err != nil || !os.SameFile(sourceInfo, openedInfo) {
		return errors.Join(err, errors.New("the NSS certificate database changed while opening it"))
	}

	lock := unix.Flock_t{
		Type:   unix.F_WRLCK,
		Whence: int16(io.SeekStart),
		Start:  linuxSQLitePendingByte,
		Len:    linuxSQLiteLockByteCount,
	}
	deadline := time.Now().Add(linuxNSSCommandTimeout)
	for {
		err = unix.FcntlFlock(uintptr(sourceFD), unix.F_SETLK, &lock)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EWOULDBLOCK) {
			return err
		}
		if !time.Now().Before(deadline) {
			return errors.New("timed out waiting for a consistent NSS certificate database snapshot")
		}
		time.Sleep(25 * time.Millisecond)
	}
	defer func() {
		lock.Type = unix.F_UNLCK
		_ = unix.FcntlFlock(uintptr(sourceFD), unix.F_SETLK, &lock)
	}()

	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(sourcePath + suffix); err == nil {
			return errors.New("the NSS certificate database has an unsupported active SQLite sidecar")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	lockedInfo, err := source.Stat()
	if err != nil || lockedInfo.Size() != sourceInfo.Size() {
		return errors.Join(err, errors.New("the NSS certificate database changed before its snapshot"))
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return err
	}

	destinationFD, err := unix.Open(destinationPath, unix.O_WRONLY|unix.O_TRUNC|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	destination := os.NewFile(uintptr(destinationFD), destinationPath)
	if destination == nil {
		_ = unix.Close(destinationFD)
		return errors.New("create private NSS snapshot destination handle")
	}
	destinationInfo, err := destination.Stat()
	if err != nil || !destinationInfo.Mode().IsRegular() || destinationInfo.Mode().Perm()&0o077 != 0 {
		destination.Close()
		return errors.Join(err, errors.New("private NSS snapshot destination is invalid"))
	}
	if err := validateLinuxNSSFileOwner(destinationInfo, linuxNSSCurrentUID()); err != nil {
		destination.Close()
		return err
	}
	written, copyErr := io.Copy(destination, io.LimitReader(source, sourceInfo.Size()+1))
	if copyErr == nil && written != sourceInfo.Size() {
		copyErr = errors.New("the NSS certificate database snapshot size changed")
	}
	if copyErr == nil {
		copyErr = destination.Sync()
	}
	closeErr := destination.Close()
	return errors.Join(copyErr, closeErr)
}

func equalLinuxNSSCertificateLists(left, right []linuxNSSListedCertificate) bool {
	if len(left) != len(right) {
		return false
	}
	// The clone intentionally has a new empty key database, so NSS may report
	// neutral trust there. Nickname membership must still match exactly; trust
	// is always read from the original database.
	leftByNickname := make(map[string]bool, len(left))
	for _, certificate := range left {
		leftByNickname[certificate.Nickname] = true
	}
	for _, certificate := range right {
		if !leftByNickname[certificate.Nickname] {
			return false
		}
	}
	return true
}

func linuxNSSCertificateURI(nickname string) string {
	const hexadecimal = "0123456789ABCDEF"
	var encoded strings.Builder
	encoded.Grow(len(nickname) * 3)
	for index := 0; index < len(nickname); index++ {
		character := nickname[index]
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("-._~", rune(character)) {
			encoded.WriteByte(character)
			continue
		}
		encoded.WriteByte('%')
		encoded.WriteByte(hexadecimal[character>>4])
		encoded.WriteByte(hexadecimal[character&0x0f])
	}
	return "pkcs11:token=NSS%20Certificate%20DB;object=" + encoded.String()
}

// certutil deliberately exports every certificate sharing the requested
// certificate's subject. Preserve the complete set; ambiguous nickname-to-DER
// mappings are resolved by deleting each nickname in a private merged clone.
func decodeLinuxNSSCertificateExport(contents []byte) ([]linuxNSSExportedCertificate, error) {
	remaining := bytes.TrimSpace(contents)
	certificates := make([]linuxNSSExportedCertificate, 0, 1)
	for len(remaining) != 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("certutil returned non-PEM certificate data")
		}
		block, trailing := pem.Decode(remaining)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("certutil returned an invalid PEM certificate")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certutil returned invalid certificate DER: %w", err)
		}
		certificates = append(certificates, linuxNSSExportedCertificate{
			PEM:      pem.EncodeToMemory(block),
			Identity: caIdentityForCertificate(certificate),
		})
		if len(certificates) > maxLinuxNSSCertificates {
			return nil, errors.New("certutil returned too many PEM certificates")
		}
		remaining = bytes.TrimSpace(trailing)
	}
	if len(certificates) == 0 {
		return nil, errors.New("certutil returned no PEM certificate")
	}
	return certificates, nil
}

type linuxNSSListedCertificate struct {
	Nickname string
	Trust    string
}

func parseLinuxNSSCertificateList(output []byte) ([]linuxNSSListedCertificate, error) {
	lines := strings.Split(strings.ReplaceAll(string(output), "\r\n", "\n"), "\n")
	certificates := make([]linuxNSSListedCertificate, 0)
	seen := make(map[string]bool)
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "Certificate Nickname") || strings.HasPrefix(trimmed, "SSL,S/MIME") {
			continue
		}
		end := len(line)
		for end > 0 && (line[end-1] == ' ' || line[end-1] == '\t') {
			end--
		}
		line = line[:end]
		separator := strings.LastIndexAny(line, " \t")
		if separator < 0 {
			return nil, errors.New("certutil returned an unparseable certificate list")
		}
		trust := strings.TrimSpace(line[separator+1:])
		nickname := strings.TrimRight(line[:separator], " \t")
		if nickname == "" || len(nickname) > maxLinuxNSSNicknameBytes || strings.ContainsAny(nickname, "\x00\r\n") || !linuxNSSValidTrustString(trust) || seen[nickname] {
			return nil, errors.New("certutil returned an invalid certificate list entry")
		}
		seen[nickname] = true
		certificates = append(certificates, linuxNSSListedCertificate{Nickname: nickname, Trust: trust})
		if len(certificates) > maxLinuxNSSCertificates {
			return nil, errors.New("chromium NSS database contains too many certificates")
		}
	}
	return certificates, nil
}

func linuxNSSValidTrustString(trust string) bool {
	parts := strings.Split(trust, ",")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		for _, character := range part {
			if character < 'A' || character > 'z' || character > 'Z' && character < 'a' {
				return false
			}
		}
	}
	return true
}

func linuxNSSPersistedIdentity(identity caCertificateIdentity) persistedCATrustIdentity {
	return persistedCATrustIdentity{
		SchemaVersion: caTrustIdentitySchemaVersion,
		SHA1:          identity.SHA1,
		SHA256:        identity.SHA256,
	}
}

func loadLinuxNSSOwnership(stateDir string) (linuxNSSOwnership, bool, error) {
	path := linuxNSSOwnershipPath(stateDir)
	data, exists, err := readLinuxNSSPrivateFile(path, maxLinuxNSSOwnershipBytes)
	if err != nil || !exists {
		return linuxNSSOwnership{}, exists, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var record linuxNSSOwnership
	if err := decoder.Decode(&record); err != nil {
		return linuxNSSOwnership{}, true, fmt.Errorf("decode Linux NSS trust ownership: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return linuxNSSOwnership{}, true, fmt.Errorf("decode Linux NSS trust ownership: %w", err)
	}
	if err := validateLinuxNSSOwnership(record, stateDir); err != nil {
		return linuxNSSOwnership{}, true, err
	}
	return record, true, nil
}

func writeLinuxNSSOwnership(stateDir string, record linuxNSSOwnership) error {
	if err := validateLinuxNSSOwnership(record, stateDir); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxLinuxNSSOwnershipBytes {
		return errors.New("linux NSS trust ownership is too large")
	}
	return atomicWriteLinuxNSSPrivateFile(linuxNSSOwnershipPath(stateDir), payload)
}

func removeLinuxNSSOwnership(stateDir string) error {
	path := linuxNSSOwnershipPath(stateDir)
	if _, exists, err := readLinuxNSSPrivateFile(path, maxLinuxNSSOwnershipBytes); err != nil {
		return err
	} else if !exists {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func loadLinuxNSSTransaction(stateDir string) (linuxNSSTransaction, bool, error) {
	path := linuxNSSTransactionPath(stateDir)
	data, exists, err := readLinuxNSSPrivateFile(path, maxLinuxNSSTransactionBytes)
	if err != nil || !exists {
		return linuxNSSTransaction{}, exists, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var transaction linuxNSSTransaction
	if err := decoder.Decode(&transaction); err != nil {
		return linuxNSSTransaction{}, true, fmt.Errorf("decode Linux NSS trust transaction: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return linuxNSSTransaction{}, true, fmt.Errorf("decode Linux NSS trust transaction: %w", err)
	}
	if err := validateLinuxNSSTransaction(transaction, stateDir); err != nil {
		return linuxNSSTransaction{}, true, err
	}
	return transaction, true, nil
}

func writeLinuxNSSTransaction(stateDir string, transaction linuxNSSTransaction) error {
	if err := validateLinuxNSSTransaction(transaction, stateDir); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(transaction, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > maxLinuxNSSTransactionBytes {
		return errors.New("linux NSS trust transaction is too large")
	}
	return atomicWriteLinuxNSSPrivateFile(linuxNSSTransactionPath(stateDir), payload)
}

func removeLinuxNSSTransaction(stateDir string) error {
	path := linuxNSSTransactionPath(stateDir)
	if _, exists, err := readLinuxNSSPrivateFile(path, maxLinuxNSSTransactionBytes); err != nil {
		return err
	} else if !exists {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func readLinuxNSSPrivateFile(path string, maximum int64) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, true, errors.New("linux NSS trust state is not a private regular file")
	}
	if err := validateLinuxNSSFileOwner(info, linuxNSSCurrentUID()); err != nil {
		return nil, true, err
	}
	return readBoundedRegularFile(path, maximum)
}

func atomicWriteLinuxNSSPrivateFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := validateLinuxNSSOwnedDirectory(directory, linuxNSSCurrentUID(), true); err != nil {
		return fmt.Errorf("validate Linux NSS trust state directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("refusing to replace non-regular Linux NSS trust state")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".linux-nss-trust-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(temporaryPath, path)
}

func validateLinuxNSSOwnership(record linuxNSSOwnership, stateDir string) error {
	if record.SchemaVersion != linuxNSSOwnershipSchema || record.OwnerUID != linuxNSSCurrentUID() || record.StateDir != stateDir ||
		!filepath.IsAbs(record.StateDir) || filepath.Clean(record.StateDir) != record.StateDir || len(record.Certificates)+len(record.CreatedPaths) == 0 {
		return errors.New("invalid Linux NSS trust ownership binding")
	}
	if err := validateCACertificateIdentity(record.caIdentity()); err != nil {
		return err
	}
	home, err := linuxNSSValidatedHome()
	if err != nil {
		return err
	}
	seenStores := make(map[string]bool)
	for _, certificate := range record.Certificates {
		if certificate.caIdentity() != record.caIdentity() {
			return errors.New("linux NSS ownership contains a different CA identity")
		}
		if err := validateLinuxNSSOwnedCertificate(certificate, home); err != nil {
			return err
		}
		if seenStores[certificate.StoreID] {
			return errors.New("linux NSS ownership contains duplicate stores")
		}
		seenStores[certificate.StoreID] = true
	}
	seenPaths := make(map[string]bool)
	for _, created := range record.CreatedPaths {
		if err := validateLinuxNSSCreatedPath(created, home, false); err != nil {
			return err
		}
		if seenPaths[created.Path] {
			return errors.New("linux NSS ownership contains duplicate created paths")
		}
		seenPaths[created.Path] = true
	}
	return nil
}

func validateLinuxNSSTransaction(transaction linuxNSSTransaction, stateDir string) error {
	if transaction.SchemaVersion != linuxNSSTransactionSchema || transaction.OwnerUID != linuxNSSCurrentUID() || transaction.StateDir != stateDir ||
		!filepath.IsAbs(transaction.StateDir) || filepath.Clean(transaction.StateDir) != transaction.StateDir ||
		len(transaction.Added)+len(transaction.Removed)+len(transaction.CreatedPaths) == 0 && (transaction.Previous == nil || len(transaction.Previous.CreatedPaths) == 0 || transaction.Next != nil) {
		return errors.New("invalid Linux NSS trust transaction binding")
	}
	target := caCertificateIdentity{SHA1: transaction.Target.SHA1, SHA256: transaction.Target.SHA256}
	if transaction.Target.SchemaVersion != caTrustIdentitySchemaVersion {
		return errors.New("unsupported Linux NSS trust transaction identity schema")
	}
	if err := validateCACertificateIdentity(target); err != nil {
		return err
	}
	if transaction.Previous != nil {
		if err := validateLinuxNSSOwnership(*transaction.Previous, stateDir); err != nil {
			return err
		}
	}
	if transaction.Next != nil {
		if err := validateLinuxNSSOwnership(*transaction.Next, stateDir); err != nil {
			return err
		}
		if transaction.Next.caIdentity() != target {
			return errors.New("linux NSS transaction target does not match its next ownership")
		}
	}
	if transaction.Finalizing && (!transaction.CleanupPrepared || transaction.Previous == nil || transaction.Next != nil || len(transaction.Added) != 0 || len(transaction.CreatedPaths) != 0) {
		return errors.New("invalid finalizing Linux NSS trust transaction")
	}
	home, err := linuxNSSValidatedHome()
	if err != nil {
		return err
	}
	seen := make(map[string]bool)
	for _, added := range transaction.Added {
		if added.caIdentity() != target {
			return errors.New("linux NSS transaction addition has the wrong identity")
		}
		if err := validateLinuxNSSOwnedCertificate(added, home); err != nil {
			return err
		}
		key := added.StoreID + "\x00" + added.Nickname
		if seen[key] {
			return errors.New("linux NSS transaction contains duplicate mutations")
		}
		seen[key] = true
	}
	for _, removed := range transaction.Removed {
		if err := validateLinuxNSSOwnedCertificate(removed.Record, home); err != nil {
			return err
		}
		if removed.Trust != linuxNSSPreferredTrust || len(removed.PEM) == 0 || len(removed.PEM) > maxCACertificatePEMBytes {
			return errors.New("linux NSS transaction has an invalid removal snapshot")
		}
		certificate, err := parseCACertificatePEM(removed.PEM)
		if err != nil || caIdentityForCertificate(certificate) != removed.Record.caIdentity() {
			return errors.Join(err, errors.New("linux NSS removal snapshot does not match its ownership"))
		}
		key := removed.Record.StoreID + "\x00" + removed.Record.Nickname
		if seen[key] {
			return errors.New("linux NSS transaction contains duplicate mutations")
		}
		seen[key] = true
	}
	seenPaths := make(map[string]bool)
	for _, created := range transaction.CreatedPaths {
		if err := validateLinuxNSSCreatedPath(created, home, true); err != nil {
			return err
		}
		if seenPaths[created.Path] {
			return errors.New("linux NSS transaction contains duplicate created paths")
		}
		seenPaths[created.Path] = true
	}
	return nil
}

func validateLinuxNSSCreatedPath(record linuxNSSCreatedPath, home string, allowPlanned bool) error {
	store := linuxNSSStore{
		ID:          record.StoreID,
		Kind:        record.Kind,
		Root:        record.Root,
		DatabaseDir: record.DatabaseDir,
		Revision:    record.Revision,
	}
	if err := validateLinuxNSSStoreBinding(store, home); err != nil {
		return err
	}
	allowed := make(map[string]string)
	relative, err := filepath.Rel(home, record.DatabaseDir)
	if err != nil {
		return err
	}
	current := home
	for _, component := range strings.Split(relative, string(filepath.Separator)) {
		if component == "" || component == "." || component == ".." {
			return errors.New("invalid Linux NSS created path component")
		}
		current = filepath.Join(current, component)
		allowed[current] = linuxNSSCreatedDirectory
	}
	for _, name := range linuxNSSDatabaseFileNames() {
		allowed[filepath.Join(record.DatabaseDir, name)] = linuxNSSCreatedFile
	}
	if record.Kind == linuxNSSStoreSnap {
		allowed[filepath.Join(home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)] = linuxNSSCreatedSymlink
	}
	if expected, exists := allowed[record.Path]; !exists || expected != record.ObjectType || !filepath.IsAbs(record.Path) || filepath.Clean(record.Path) != record.Path {
		return errors.New("invalid Linux NSS created filesystem path")
	}
	if !record.Captured {
		if !allowPlanned || record.Device != 0 || record.Inode != 0 || record.Mode != 0 || record.LinkTarget != "" || record.InitialSHA != "" {
			return errors.New("invalid planned Linux NSS filesystem provenance")
		}
		return nil
	}
	if record.Device == 0 || record.Inode == 0 || record.Mode > 0o7777 {
		return errors.New("invalid captured Linux NSS filesystem identity")
	}
	switch record.ObjectType {
	case linuxNSSCreatedDirectory:
		if record.LinkTarget != "" || record.InitialSHA != "" {
			return errors.New("invalid Linux NSS directory provenance")
		}
	case linuxNSSCreatedFile:
		if record.LinkTarget != "" || len(record.InitialSHA) != sha256.Size*2 {
			return errors.New("invalid Linux NSS database file provenance")
		}
		if _, err := hex.DecodeString(record.InitialSHA); err != nil {
			return errors.New("invalid Linux NSS database file digest")
		}
	case linuxNSSCreatedSymlink:
		if record.Kind != linuxNSSStoreSnap || record.LinkTarget != record.Revision || record.InitialSHA != "" {
			return errors.New("invalid Chromium snap alias provenance")
		}
	default:
		return errors.New("unsupported Linux NSS created object type")
	}
	return nil
}

func validateLinuxNSSStoreBinding(store linuxNSSStore, home string) error {
	if store.ID == "" || store.Root == "" || store.DatabaseDir == "" || !filepath.IsAbs(store.Root) || !filepath.IsAbs(store.DatabaseDir) ||
		filepath.Clean(store.Root) != store.Root || filepath.Clean(store.DatabaseDir) != store.DatabaseDir || !linuxNSSPathWithin(store.Root, store.DatabaseDir) {
		return errors.New("invalid Linux Chromium NSS store path")
	}
	switch store.Kind {
	case linuxNSSStoreNative:
		parentBase := filepath.Base(filepath.Dir(store.DatabaseDir))
		if store.ID != linuxNSSStoreNative || store.Root != home || store.Revision != "" || !linuxNSSPathWithin(home, store.DatabaseDir) ||
			filepath.Base(store.DatabaseDir) != "nssdb" || parentBase != "pki" && parentBase != ".pki" {
			return fmt.Errorf("invalid native Chromium NSS store binding (id=%q root=%q home=%q database=%q revision=%q)", store.ID, store.Root, home, store.DatabaseDir, store.Revision)
		}
	case linuxNSSStoreSnap:
		if !linuxNSSRevisionPattern.MatchString(store.Revision) || store.ID != linuxNSSSnapStoreID(store.Revision) ||
			store.Root != filepath.Join(home, "snap", linuxNSSChromiumSnap, store.Revision) {
			return errors.New("invalid snap Chromium NSS store binding")
		}
		classic := filepath.Join(store.Root, ".pki", "nssdb")
		xdg := filepath.Join(store.Root, ".local", "share", "pki", "nssdb")
		if store.DatabaseDir != classic && store.DatabaseDir != xdg {
			return errors.New("invalid snap Chromium NSS database path")
		}
	default:
		return errors.New("unsupported Linux NSS store kind")
	}
	return nil
}

func validateLinuxNSSOwnedCertificate(record linuxNSSOwnedCertificate, home string) error {
	if record.Identity.SchemaVersion != caTrustIdentitySchemaVersion {
		return errors.New("unsupported Linux NSS owned certificate identity schema")
	}
	if err := validateCACertificateIdentity(record.caIdentity()); err != nil {
		return err
	}
	if record.Nickname == "" || len(record.Nickname) > maxLinuxNSSNicknameBytes || strings.ContainsAny(record.Nickname, "\x00\r\n") ||
		!filepath.IsAbs(record.Root) || !filepath.IsAbs(record.DatabaseDir) || filepath.Clean(record.Root) != record.Root || filepath.Clean(record.DatabaseDir) != record.DatabaseDir {
		return errors.New("invalid Linux NSS owned certificate path or nickname")
	}
	return validateLinuxNSSStoreBinding(linuxNSSStoreForRecord(record), home)
}

func linuxNSSOwnershipFor(identity caCertificateIdentity, stateDir string, certificates []linuxNSSOwnedCertificate, createdPaths []linuxNSSCreatedPath) *linuxNSSOwnership {
	if len(certificates)+len(createdPaths) == 0 {
		return nil
	}
	sort.Slice(certificates, func(i, j int) bool {
		if certificates[i].StoreID == certificates[j].StoreID {
			return certificates[i].Nickname < certificates[j].Nickname
		}
		return certificates[i].StoreID < certificates[j].StoreID
	})
	sort.Slice(createdPaths, func(i, j int) bool { return createdPaths[i].Path < createdPaths[j].Path })
	return &linuxNSSOwnership{
		SchemaVersion: linuxNSSOwnershipSchema,
		OwnerUID:      linuxNSSCurrentUID(),
		StateDir:      stateDir,
		Identity:      linuxNSSPersistedIdentity(identity),
		Certificates:  append([]linuxNSSOwnedCertificate(nil), certificates...),
		CreatedPaths:  append([]linuxNSSCreatedPath(nil), createdPaths...),
	}
}

func linuxNSSStoreForRecord(record linuxNSSOwnedCertificate) linuxNSSStore {
	return linuxNSSStore{
		ID:          record.StoreID,
		Kind:        record.Kind,
		Root:        record.Root,
		DatabaseDir: record.DatabaseDir,
		Revision:    record.Revision,
	}
}

func linuxNSSStoreForCreatedPath(record linuxNSSCreatedPath) linuxNSSStore {
	return linuxNSSStore{
		ID:          record.StoreID,
		Kind:        record.Kind,
		Root:        record.Root,
		DatabaseDir: record.DatabaseDir,
		Revision:    record.Revision,
	}
}

func linuxNSSCATrustStatus(stateDir string, identity caCertificateIdentity) (bool, error) {
	if _, exists, err := loadLinuxNSSTransaction(stateDir); err != nil || exists {
		return false, errors.Join(err, errorIf(exists, "Linux NSS trust transaction is incomplete"))
	}
	ownership, owned, err := loadLinuxNSSOwnership(stateDir)
	if err != nil {
		return false, err
	}
	if owned {
		if err := verifyLinuxNSSOwnedCertificates(ownership); err != nil {
			return false, err
		}
		if ownership.caIdentity() != identity {
			return false, nil
		}
	}
	stores, err := discoverLinuxNSSStores()
	if err != nil {
		return false, err
	}
	for _, store := range stores {
		if store.MissingRoot || store.MissingAlias {
			return false, nil
		}
		initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
		if err != nil || !initialized {
			return false, err
		}
		certificates, err := inspectLinuxNSSDatabase(store)
		if err != nil {
			return false, err
		}
		if !linuxNSSCertificatesTrustIdentity(certificates, identity) {
			return false, nil
		}
	}
	return true, nil
}

func linuxNSSCATrustCleanupRequired(stateDir string) bool {
	if _, exists, err := loadLinuxNSSTransaction(stateDir); err != nil || exists {
		return true
	}
	ownership, exists, err := loadLinuxNSSOwnership(stateDir)
	if err != nil {
		return true
	}
	if !exists {
		return false
	}
	return verifyLinuxNSSOwnedCertificates(ownership) != nil
}

func linuxNSSOwnedIdentity(stateDir string) (caCertificateIdentity, bool, error) {
	ownership, exists, err := loadLinuxNSSOwnership(stateDir)
	if err != nil || !exists {
		return caCertificateIdentity{}, exists, err
	}
	return ownership.caIdentity(), true, nil
}

func reconcileLinuxNSSSupersededSnapAlias(stateDir string) error {
	if _, exists, err := loadLinuxNSSTransaction(stateDir); err != nil || exists {
		// The normal prepare path owns recovery of an incomplete transaction.
		// Do not rewrite committed alias provenance around it.
		return err
	}
	ownership, exists, err := loadLinuxNSSOwnership(stateDir)
	if err != nil || !exists {
		return err
	}
	hasOwnedAlias := false
	for _, created := range ownership.CreatedPaths {
		if created.ObjectType == linuxNSSCreatedSymlink {
			hasOwnedAlias = true
			break
		}
	}
	if !hasOwnedAlias {
		return nil
	}
	home, err := linuxNSSValidatedHome()
	if err != nil {
		return err
	}
	mountDir := filepath.Join(filepath.Clean(linuxNSSSnapMountRoot), linuxNSSChromiumSnap)
	currentRevision, err := linuxNSSSnapCurrentRevision(filepath.Join(mountDir, linuxNSSCurrentLink), mountDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	alias := filepath.Join(home, "snap", linuxNSSChromiumSnap, linuxNSSCurrentLink)
	next := make([]linuxNSSCreatedPath, 0, len(ownership.CreatedPaths))
	changed := false
	for _, created := range ownership.CreatedPaths {
		if created.ObjectType != linuxNSSCreatedSymlink || created.Path != alias {
			next = append(next, created)
			continue
		}
		if verifyLinuxNSSCreatedPath(created) == nil {
			next = append(next, created)
			continue
		}
		info, statErr := os.Lstat(alias)
		if errors.Is(statErr, os.ErrNotExist) {
			// The exact WCF-created inode is conclusively gone. A later prepare
			// may recreate an alias for the authoritative current revision.
			changed = true
			continue
		}
		if statErr != nil {
			return statErr
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return errors.New("changed Chromium snap current alias is not a symbolic link")
		}
		target, readErr := os.Readlink(alias)
		if readErr != nil || target != currentRevision {
			return errors.Join(readErr, errors.New("changed Chromium snap current alias is not the authoritative mounted revision"))
		}
		// snap replaced the exact inode with its authoritative alias. Preserve
		// the snap-owned replacement and stop claiming it as WCF-created.
		changed = true
	}
	if !changed {
		return nil
	}
	ownership.CreatedPaths = next
	if len(ownership.Certificates)+len(ownership.CreatedPaths) == 0 {
		return errors.New("cannot relinquish the only Linux NSS ownership evidence")
	}
	return writeLinuxNSSOwnership(stateDir, ownership)
}

func verifyLinuxNSSOwnedCertificates(ownership linuxNSSOwnership) error {
	for _, created := range ownership.CreatedPaths {
		if err := verifyLinuxNSSCreatedPath(created); err != nil {
			return fmt.Errorf("verify owned Chromium NSS filesystem state: %w", err)
		}
	}
	cache := make(map[string][]linuxNSSCertificate)
	for _, record := range ownership.Certificates {
		certificates, ok := cache[record.DatabaseDir]
		if !ok {
			store := linuxNSSStoreForRecord(record)
			if err := validateLinuxNSSStore(store); err != nil {
				return fmt.Errorf("validate owned Chromium NSS store %s: %w", record.StoreID, err)
			}
			initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
			if err != nil || !initialized {
				return errors.Join(err, fmt.Errorf("owned Chromium NSS database %s is missing", record.StoreID))
			}
			certificates, err = inspectLinuxNSSDatabase(store)
			if err != nil {
				return err
			}
			cache[record.DatabaseDir] = certificates
		}
		certificate, exists := linuxNSSCertificateByNickname(certificates, record.Nickname)
		if !exists || certificate.Identity != record.caIdentity() || certificate.Trust != linuxNSSPreferredTrust {
			return fmt.Errorf("owned Chromium NSS certificate %s changed or is missing", record.StoreID)
		}
	}
	return nil
}

func verifyLinuxNSSCreatedPath(record linuxNSSCreatedPath) error {
	if !record.Captured {
		return errors.New("chromium NSS filesystem ownership was not captured")
	}
	info, err := os.Lstat(record.Path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Dev) != record.Device || uint64(stat.Ino) != record.Inode || uint32(info.Mode().Perm()) != record.Mode {
		return fmt.Errorf("owned Chromium NSS path changed: %s", record.Path)
	}
	switch record.ObjectType {
	case linuxNSSCreatedDirectory:
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("owned Chromium NSS directory changed type: %s", record.Path)
		}
	case linuxNSSCreatedFile:
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("owned Chromium NSS database file changed type: %s", record.Path)
		}
	case linuxNSSCreatedSymlink:
		if info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("owned Chromium snap alias changed type: %s", record.Path)
		}
		target, readErr := os.Readlink(record.Path)
		if readErr != nil || target != record.LinkTarget {
			return errors.Join(readErr, fmt.Errorf("owned Chromium snap alias changed target: %s", record.Path))
		}
	default:
		return errors.New("unsupported owned Chromium NSS object type")
	}
	return nil
}

func linuxNSSCertificatesTrustIdentity(certificates []linuxNSSCertificate, identity caCertificateIdentity) bool {
	for _, certificate := range certificates {
		if certificate.Identity == identity && certificate.Trust == linuxNSSPreferredTrust {
			return true
		}
	}
	return false
}

func linuxNSSCertificateByNickname(certificates []linuxNSSCertificate, nickname string) (linuxNSSCertificate, bool) {
	for _, certificate := range certificates {
		if certificate.Nickname == nickname {
			return certificate, true
		}
	}
	return linuxNSSCertificate{}, false
}

func errorIf(condition bool, message string) error {
	if !condition {
		return nil
	}
	return errors.New(message)
}

func prepareLinuxNSSCATrustInstall(stateDir, certPath string, identity caCertificateIdentity) (*linuxNSSPreparedMutation, error) {
	if err := recoverLinuxNSSTransaction(stateDir); err != nil {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	previous, previousExists, err := loadLinuxNSSOwnership(stateDir)
	if err != nil {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	if previousExists {
		if err := verifyLinuxNSSOwnedCertificates(previous); err != nil {
			return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}
	}
	discovered, err := discoverLinuxNSSStores()
	if err != nil {
		return nil, &caTrustOperationError{Code: caTrustInstallFailedCode, Err: err}
	}
	if len(discovered) > 0 && (linuxNSSCurrentUID() == 0 || linuxNSSCurrentEUID() == 0) {
		return nil, &caTrustOperationError{Code: caTrustInstallFailedCode, Err: errors.New("chromium NSS trust must be installed from the owning non-root desktop session")}
	}
	storesByID := make(map[string]linuxNSSStore)
	for _, store := range discovered {
		storesByID[store.ID] = store
	}
	if previousExists {
		for _, record := range previous.Certificates {
			if _, exists := storesByID[record.StoreID]; exists {
				continue
			}
			store := linuxNSSStoreForRecord(record)
			if err := validateLinuxNSSStore(store); err != nil {
				return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
			}
			initialized, err := linuxNSSDatabaseInitialized(store.DatabaseDir)
			if err != nil || !initialized {
				return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(err, fmt.Errorf("owned Chromium NSS database %s is missing", store.ID))}
			}
			storesByID[store.ID] = store
		}
		for _, created := range previous.CreatedPaths {
			if _, exists := storesByID[created.StoreID]; exists {
				continue
			}
			store := linuxNSSStoreForCreatedPath(created)
			if err := validateLinuxNSSStore(store); err != nil {
				return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
			}
			storesByID[store.ID] = store
		}
	}

	createdPaths := make([]linuxNSSCreatedPath, 0)
	for _, store := range discovered {
		planned, planErr := planLinuxNSSStoreInitialization(store)
		if planErr != nil {
			return nil, &caTrustOperationError{Code: caTrustInstallFailedCode, Err: planErr}
		}
		createdPaths = append(createdPaths, planned...)
	}
	transaction := linuxNSSTransaction{
		SchemaVersion: linuxNSSTransactionSchema,
		OwnerUID:      linuxNSSCurrentUID(),
		StateDir:      stateDir,
		Target:        linuxNSSPersistedIdentity(identity),
		CreatedPaths:  createdPaths,
	}
	if previousExists {
		copyOfPrevious := previous
		transaction.Previous = &copyOfPrevious
	}
	mutation := &linuxNSSPreparedMutation{}
	if len(createdPaths) != 0 {
		if err := writeLinuxNSSTransaction(stateDir, transaction); err != nil {
			return nil, &caTrustOperationError{Code: caTrustInstallFailedCode, Err: err}
		}
		mutation = &linuxNSSPreparedMutation{transaction: transaction, active: true}
		for _, store := range discovered {
			if err := ensureLinuxNSSDatabaseTransactional(stateDir, &mutation.transaction, store); err != nil {
				return nil, mutation.failAndRollback(stateDir, caTrustInstallFailedCode, err)
			}
			store.MissingRoot = false
			store.MissingAlias = false
			storesByID[store.ID] = store
		}
		transaction = mutation.transaction
	} else {
		for _, store := range discovered {
			if store.MissingRoot || store.MissingAlias {
				return nil, &caTrustOperationError{Code: caTrustInstallFailedCode, Err: errors.New("chromium NSS creation plan did not cover a missing store path")}
			}
			initialized, initErr := linuxNSSDatabaseInitialized(store.DatabaseDir)
			if initErr != nil || !initialized {
				return nil, &caTrustOperationError{Code: caTrustInstallFailedCode, Err: errors.Join(initErr, errors.New("chromium NSS database is not initialized"))}
			}
		}
	}
	fail := func(code string, cause error) (*linuxNSSPreparedMutation, error) {
		if mutation.active {
			return nil, mutation.failAndRollback(stateDir, code, cause)
		}
		return nil, &caTrustOperationError{Code: code, Err: cause}
	}

	storeIDs := make([]string, 0, len(storesByID))
	for storeID := range storesByID {
		storeIDs = append(storeIDs, storeID)
	}
	sort.Strings(storeIDs)
	inspected := make(map[string][]linuxNSSCertificate, len(storeIDs))
	for _, storeID := range storeIDs {
		certificates, err := inspectLinuxNSSDatabase(storesByID[storeID])
		if err != nil {
			return fail(caTrustInstallFailedCode, err)
		}
		inspected[storeID] = certificates
	}
	retained := make([]linuxNSSOwnedCertificate, 0)
	removed := make([]linuxNSSRemovedCertificate, 0)
	if previousExists {
		for _, record := range previous.Certificates {
			certificate, exists := linuxNSSCertificateByNickname(inspected[record.StoreID], record.Nickname)
			if !exists || certificate.Identity != record.caIdentity() || certificate.Trust != linuxNSSPreferredTrust {
				return fail(caTrustCleanupRequiredCode, fmt.Errorf("owned Chromium NSS certificate %s changed during rotation", record.StoreID))
			}
			if record.caIdentity() == identity {
				retained = append(retained, record)
			} else {
				removed = append(removed, linuxNSSRemovedCertificate{
					Record: record,
					PEM:    append([]byte(nil), certificate.PEM...),
					Trust:  certificate.Trust,
				})
			}
		}
	}
	added := make([]linuxNSSOwnedCertificate, 0)
	for _, storeID := range storeIDs {
		certificates := inspected[storeID]
		if linuxNSSCertificatesTrustIdentity(certificates, identity) {
			continue
		}
		for _, certificate := range certificates {
			if certificate.Identity == identity {
				return fail(caTrustInstallFailedCode, fmt.Errorf("the exact WCF CA already exists in Chromium NSS store %s without trust %s", storeID, linuxNSSPreferredTrust))
			}
		}
		nickname, err := chooseLinuxNSSNickname(certificates, identity)
		if err != nil {
			return fail(caTrustInstallFailedCode, err)
		}
		store := storesByID[storeID]
		added = append(added, linuxNSSOwnedCertificate{
			StoreID:     store.ID,
			Kind:        store.Kind,
			Root:        store.Root,
			DatabaseDir: store.DatabaseDir,
			Revision:    store.Revision,
			Nickname:    nickname,
			Identity:    linuxNSSPersistedIdentity(identity),
		})
	}
	nextCertificates := append(append([]linuxNSSOwnedCertificate(nil), retained...), added...)
	var nextCreatedPaths []linuxNSSCreatedPath
	if previousExists {
		nextCreatedPaths = append(append([]linuxNSSCreatedPath(nil), previous.CreatedPaths...), transaction.CreatedPaths...)
	} else {
		nextCreatedPaths = append([]linuxNSSCreatedPath(nil), transaction.CreatedPaths...)
	}
	next := linuxNSSOwnershipFor(identity, stateDir, nextCertificates, nextCreatedPaths)
	if len(added) == 0 && len(removed) == 0 && len(transaction.CreatedPaths) == 0 {
		return &linuxNSSPreparedMutation{}, nil
	}
	transaction.Next = next
	transaction.Added = added
	transaction.Removed = removed
	if err := writeLinuxNSSTransaction(stateDir, transaction); err != nil {
		return fail(caTrustCleanupRequiredCode, err)
	}
	mutation = &linuxNSSPreparedMutation{transaction: transaction, active: true}
	for _, record := range transaction.Added {
		if err := importLinuxNSSCertificateFromPath(linuxNSSStoreForRecord(record), record.Nickname, linuxNSSPreferredTrust, certPath); err != nil {
			return nil, mutation.failAndRollback(stateDir, caTrustInstallFailedCode, err)
		}
		if err := verifyLinuxNSSOwnedRecord(record); err != nil {
			return nil, mutation.failAndRollback(stateDir, caTrustInstallFailedCode, err)
		}
	}
	for _, snapshot := range transaction.Removed {
		if err := deleteLinuxNSSOwnedRecord(snapshot.Record); err != nil {
			return nil, mutation.failAndRollback(stateDir, caTrustInstallFailedCode, err)
		}
	}
	return mutation, nil
}

func prepareLinuxNSSCATrustRemoval(stateDir string, identity caCertificateIdentity) (*linuxNSSPreparedMutation, error) {
	if err := recoverLinuxNSSTransaction(stateDir); err != nil {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	previous, exists, err := loadLinuxNSSOwnership(stateDir)
	if err != nil {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	if !exists {
		return &linuxNSSPreparedMutation{}, nil
	}
	if previous.caIdentity() != identity {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.New("linux NSS trust ownership does not match the requested cleanup identity")}
	}
	if err := verifyLinuxNSSOwnedCertificates(previous); err != nil {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	removed := make([]linuxNSSRemovedCertificate, 0, len(previous.Certificates))
	for _, record := range previous.Certificates {
		store := linuxNSSStoreForRecord(record)
		certificates, err := inspectLinuxNSSDatabase(store)
		if err != nil {
			return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}
		certificate, exists := linuxNSSCertificateByNickname(certificates, record.Nickname)
		if !exists || certificate.Identity != record.caIdentity() || certificate.Trust != linuxNSSPreferredTrust {
			return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: fmt.Errorf("owned Chromium NSS certificate %s changed before removal", record.StoreID)}
		}
		removed = append(removed, linuxNSSRemovedCertificate{Record: record, PEM: append([]byte(nil), certificate.PEM...), Trust: certificate.Trust})
	}
	copyOfPrevious := previous
	transaction := linuxNSSTransaction{
		SchemaVersion: linuxNSSTransactionSchema,
		OwnerUID:      linuxNSSCurrentUID(),
		StateDir:      stateDir,
		Target:        linuxNSSPersistedIdentity(identity),
		Previous:      &copyOfPrevious,
		Removed:       removed,
	}
	if err := writeLinuxNSSTransaction(stateDir, transaction); err != nil {
		return nil, &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}
	mutation := &linuxNSSPreparedMutation{transaction: transaction, active: true}
	for _, snapshot := range removed {
		if err := deleteLinuxNSSOwnedRecord(snapshot.Record); err != nil {
			return nil, mutation.failAndRollback(stateDir, caTrustCleanupRequiredCode, err)
		}
	}
	return mutation, nil
}

func chooseLinuxNSSNickname(certificates []linuxNSSCertificate, identity caCertificateIdentity) (string, error) {
	base := "WebCook Firewall CA [" + identity.SHA256 + "]"
	occupied := make(map[string]bool, len(certificates))
	for _, certificate := range certificates {
		occupied[certificate.Nickname] = true
	}
	for suffix := 1; suffix <= maxLinuxNSSNicknameCollisions; suffix++ {
		candidate := base
		if suffix > 1 {
			candidate += " #" + strconv.Itoa(suffix)
		}
		if len(candidate) <= maxLinuxNSSNicknameBytes && !occupied[candidate] {
			return candidate, nil
		}
	}
	return "", errors.New("no collision-free client CA nickname is available in the Chromium NSS database")
}

func importLinuxNSSCertificateFromPath(store linuxNSSStore, nickname, trust, certPath string) error {
	if trust != linuxNSSPreferredTrust || nickname == "" || strings.ContainsAny(nickname, "\x00\r\n") {
		return errors.New("invalid Chromium NSS import request")
	}
	if _, err := invokeLinuxNSSCertutil("-A", "-d", "sql:"+store.DatabaseDir, "-n", nickname, "-t", trust, "-i", certPath); err != nil {
		return fmt.Errorf("import WCF CA into Chromium NSS store %s: %w", store.ID, err)
	}
	return nil
}

func importLinuxNSSCertificateFromPEM(stateDir string, snapshot linuxNSSRemovedCertificate) error {
	temporary, err := os.CreateTemp(stateDir, ".linux-nss-ca-restore-*")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(snapshot.PEM); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return importLinuxNSSCertificateFromPath(linuxNSSStoreForRecord(snapshot.Record), snapshot.Record.Nickname, snapshot.Trust, temporaryPath)
}

func verifyLinuxNSSOwnedRecord(record linuxNSSOwnedCertificate) error {
	certificates, err := inspectLinuxNSSDatabase(linuxNSSStoreForRecord(record))
	if err != nil {
		return err
	}
	certificate, exists := linuxNSSCertificateByNickname(certificates, record.Nickname)
	if !exists || certificate.Identity != record.caIdentity() || certificate.Trust != linuxNSSPreferredTrust {
		return fmt.Errorf("certutil did not install the exact WCF CA in Chromium NSS store %s (nickname %q, expected %s, found %s with trust %q)", record.StoreID, record.Nickname, record.Identity.SHA256, certificate.Identity.SHA256, certificate.Trust)
	}
	return nil
}

func deleteLinuxNSSOwnedRecord(record linuxNSSOwnedCertificate) error {
	store := linuxNSSStoreForRecord(record)
	certificates, err := inspectLinuxNSSDatabase(store)
	if err != nil {
		return err
	}
	certificate, exists := linuxNSSCertificateByNickname(certificates, record.Nickname)
	if !exists || certificate.Identity != record.caIdentity() || certificate.Trust != linuxNSSPreferredTrust {
		return fmt.Errorf("refusing to remove changed or foreign Chromium NSS certificate %s (nickname %q, expected %s, found %s with trust %q)", record.StoreID, record.Nickname, record.Identity.SHA256, certificate.Identity.SHA256, certificate.Trust)
	}
	if _, err := invokeLinuxNSSCertutil("-D", "-d", "sql:"+store.DatabaseDir, "-n", linuxNSSCertificateURI(record.Nickname)); err != nil {
		return fmt.Errorf("remove WCF CA from Chromium NSS store %s: %w", record.StoreID, err)
	}
	certificates, err = inspectLinuxNSSDatabase(store)
	if err != nil {
		return err
	}
	if _, exists := linuxNSSCertificateByNickname(certificates, record.Nickname); exists {
		return fmt.Errorf("owned WCF CA remains in Chromium NSS store %s", record.StoreID)
	}
	return nil
}

func preflightLinuxNSSCreatedPaths(created []linuxNSSCreatedPath) error {
	if len(created) == 0 {
		return nil
	}
	byPath := make(map[string]linuxNSSCreatedPath, len(created))
	byStore := make(map[string][]linuxNSSCreatedPath)
	exists := make(map[string]bool, len(created))
	for _, record := range created {
		if _, duplicate := byPath[record.Path]; duplicate {
			return errors.New("duplicate Chromium NSS cleanup path")
		}
		byPath[record.Path] = record
		byStore[record.StoreID] = append(byStore[record.StoreID], record)
		_, statErr := os.Lstat(record.Path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			return statErr
		}
		if !record.Captured {
			return fmt.Errorf("chromium NSS path appeared before ownership was captured: %s", record.Path)
		}
		if err := verifyLinuxNSSCreatedPath(record); err != nil {
			return err
		}
		exists[record.Path] = true
	}

	for _, records := range byStore {
		var store linuxNSSStore
		createdDatabaseFiles := make(map[string]linuxNSSCreatedPath)
		for _, record := range records {
			store = linuxNSSStoreForCreatedPath(record)
			if record.ObjectType == linuxNSSCreatedFile {
				createdDatabaseFiles[filepath.Base(record.Path)] = record
			}
		}
		if len(createdDatabaseFiles) == 0 {
			continue
		}
		present := 0
		for _, record := range createdDatabaseFiles {
			if exists[record.Path] {
				present++
			}
		}
		if present == 0 {
			continue
		}
		if present != len(linuxNSSDatabaseFileNames()) || len(createdDatabaseFiles) != len(linuxNSSDatabaseFileNames()) {
			return fmt.Errorf("product-created Chromium NSS database %s is only partially present", store.ID)
		}
		entries, err := os.ReadDir(store.DatabaseDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if _, owned := createdDatabaseFiles[entry.Name()]; !owned {
				return fmt.Errorf("product-created Chromium NSS database %s contains concurrent file state: %s", store.ID, entry.Name())
			}
		}
		certificates, err := inspectLinuxNSSDatabase(store)
		if err != nil {
			return fmt.Errorf("inspect product-created Chromium NSS database %s before cleanup: %w", store.ID, err)
		}
		if len(certificates) != 0 {
			return fmt.Errorf("product-created Chromium NSS database %s now contains foreign certificates", store.ID)
		}
		if err := verifyLinuxNSSDatabaseHasNoPrivateKeys(store); err != nil {
			return err
		}
		for _, name := range []string{"pkcs11.txt"} {
			record := createdDatabaseFiles[name]
			contents, fileExists, err := readBoundedRegularFile(record.Path, linuxNSSDatabaseSnapshotBytes)
			if err != nil || !fileExists {
				return errors.Join(err, fmt.Errorf("read product-created Chromium NSS file %s", record.Path))
			}
			digest := sha256.Sum256(contents)
			if hex.EncodeToString(digest[:]) != record.InitialSHA {
				return fmt.Errorf("product-created Chromium NSS file contains concurrent state: %s", record.Path)
			}
		}
	}

	// Every entry below a directory WCF created must itself be one of the
	// captured objects. This preserves browser profiles, modules, certificates,
	// or any other concurrent state rather than recursively deleting it.
	for _, record := range created {
		if record.ObjectType != linuxNSSCreatedDirectory || !exists[record.Path] {
			continue
		}
		entries, err := os.ReadDir(record.Path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			child := filepath.Join(record.Path, entry.Name())
			if _, owned := byPath[child]; !owned {
				return fmt.Errorf("product-created Chromium NSS directory contains concurrent state: %s", child)
			}
		}
	}

	return nil
}

func removeLinuxNSSCreatedPaths(created []linuxNSSCreatedPath) error {
	ordered := append([]linuxNSSCreatedPath(nil), created...)
	sort.Slice(ordered, func(i, j int) bool {
		leftDepth := strings.Count(ordered[i].Path, string(filepath.Separator))
		rightDepth := strings.Count(ordered[j].Path, string(filepath.Separator))
		if leftDepth != rightDepth {
			return leftDepth > rightDepth
		}
		return ordered[i].Path > ordered[j].Path
	})
	for _, record := range ordered {
		if _, err := os.Lstat(record.Path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if !record.Captured {
			return fmt.Errorf("chromium NSS path appeared before ownership was captured: %s", record.Path)
		}
		if err := verifyLinuxNSSCreatedPath(record); err != nil {
			return err
		}
		if err := os.Remove(record.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove product-created Chromium NSS path %s: %w", record.Path, err)
		}
	}
	return nil
}

func verifyLinuxNSSDatabaseHasNoPrivateKeys(store linuxNSSStore) error {
	certutil, err := resolveLinuxNSSCertutil()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), linuxNSSCommandTimeout)
	defer cancel()
	output, commandErr := linuxNSSRunCommand(ctx, certutil, "-K", "-d", "sql:"+store.DatabaseDir)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("certutil private-key inspection timed out: %w", context.DeadlineExceeded)
	}
	if commandErr == nil {
		return fmt.Errorf("product-created Chromium NSS database %s now contains private keys", store.ID)
	}
	if !strings.Contains(strings.ToLower(string(output)), "no keys found") {
		return fmt.Errorf("inspect product-created Chromium NSS private keys in %s: %s: %w", store.ID, strings.TrimSpace(string(output)), commandErr)
	}
	return nil
}

func (mutation *linuxNSSPreparedMutation) commit(stateDir string) error {
	if mutation == nil || !mutation.active {
		return nil
	}
	current, exists, err := loadLinuxNSSTransaction(stateDir)
	if err != nil || !exists || !equalLinuxNSSTransaction(current, mutation.transaction) {
		return errors.Join(err, errors.New("linux NSS trust transaction changed before commit"))
	}
	if mutation.transaction.Next == nil {
		if mutation.transaction.Previous == nil {
			return errors.New("linux NSS removal transaction lacks previous ownership")
		}
		if err := preflightLinuxNSSCreatedPaths(current.Previous.CreatedPaths); err != nil {
			return err
		}
		current.CleanupPrepared = true
		current.Finalizing = true
		if err := writeLinuxNSSTransaction(stateDir, current); err != nil {
			return err
		}
		mutation.transaction = current
		if err := removeLinuxNSSCreatedPaths(current.Previous.CreatedPaths); err != nil {
			return err
		}
		if err := removeLinuxNSSOwnership(stateDir); err != nil {
			return err
		}
	} else if err := writeLinuxNSSOwnership(stateDir, *mutation.transaction.Next); err != nil {
		return err
	}
	if err := removeLinuxNSSTransaction(stateDir); err != nil {
		return err
	}
	mutation.active = false
	return nil
}

func (mutation *linuxNSSPreparedMutation) rollback(stateDir string) error {
	if mutation == nil || !mutation.active {
		return nil
	}
	if err := rollbackLinuxNSSTransaction(stateDir, mutation.transaction); err != nil {
		return err
	}
	mutation.active = false
	return nil
}

func (mutation *linuxNSSPreparedMutation) failAndRollback(stateDir, code string, cause error) error {
	rollbackErr := mutation.rollback(stateDir)
	if rollbackErr != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(cause, fmt.Errorf("roll back Chromium NSS trust: %w", rollbackErr))}
	}
	return &caTrustOperationError{Code: code, Err: cause}
}

func recoverLinuxNSSTransaction(stateDir string) error {
	transaction, exists, err := loadLinuxNSSTransaction(stateDir)
	if err != nil || !exists {
		return err
	}
	if transaction.Finalizing {
		return finalizeLinuxNSSTransaction(stateDir, transaction)
	}
	return rollbackLinuxNSSTransaction(stateDir, transaction)
}

func finalizeLinuxNSSTransaction(stateDir string, expected linuxNSSTransaction) error {
	current, exists, err := loadLinuxNSSTransaction(stateDir)
	if err != nil || !exists || !equalLinuxNSSTransaction(current, expected) || !current.Finalizing || !current.CleanupPrepared || current.Previous == nil {
		return errors.Join(err, errors.New("linux NSS trust finalization changed before recovery"))
	}
	if err := removeLinuxNSSCreatedPaths(current.Previous.CreatedPaths); err != nil {
		return err
	}
	if err := removeLinuxNSSOwnership(stateDir); err != nil {
		return err
	}
	return removeLinuxNSSTransaction(stateDir)
}

func rollbackLinuxNSSTransaction(stateDir string, expected linuxNSSTransaction) error {
	current, exists, err := loadLinuxNSSTransaction(stateDir)
	if err != nil || !exists || !equalLinuxNSSTransaction(current, expected) {
		return errors.Join(err, errors.New("linux NSS trust transaction changed before rollback"))
	}
	if !current.CleanupPrepared {
		for _, snapshot := range current.Removed {
			store := linuxNSSStoreForRecord(snapshot.Record)
			certificates, err := inspectLinuxNSSDatabase(store)
			if err != nil {
				return err
			}
			certificate, exists := linuxNSSCertificateByNickname(certificates, snapshot.Record.Nickname)
			switch {
			case exists && certificate.Identity == snapshot.Record.caIdentity() && certificate.Trust == snapshot.Trust:
				continue
			case exists:
				return fmt.Errorf("foreign certificate occupies rollback nickname in Chromium NSS store %s", snapshot.Record.StoreID)
			default:
				if err := importLinuxNSSCertificateFromPEM(stateDir, snapshot); err != nil {
					return err
				}
				if err := verifyLinuxNSSOwnedRecord(snapshot.Record); err != nil {
					return err
				}
			}
		}
		for _, record := range current.Added {
			store := linuxNSSStoreForRecord(record)
			certificates, err := inspectLinuxNSSDatabase(store)
			if err != nil {
				return err
			}
			certificate, exists := linuxNSSCertificateByNickname(certificates, record.Nickname)
			if !exists {
				continue
			}
			if certificate.Identity != record.caIdentity() || certificate.Trust != linuxNSSPreferredTrust {
				return fmt.Errorf("foreign certificate occupies added rollback nickname in Chromium NSS store %s", record.StoreID)
			}
			if err := deleteLinuxNSSOwnedRecord(record); err != nil {
				return err
			}
		}
		if err := preflightLinuxNSSCreatedPaths(current.CreatedPaths); err != nil {
			return err
		}
		if len(current.CreatedPaths) != 0 {
			current.CleanupPrepared = true
			if err := writeLinuxNSSTransaction(stateDir, current); err != nil {
				return err
			}
		}
	}
	if err := removeLinuxNSSCreatedPaths(current.CreatedPaths); err != nil {
		return err
	}
	if current.Previous == nil {
		if err := removeLinuxNSSOwnership(stateDir); err != nil {
			return err
		}
	} else if err := writeLinuxNSSOwnership(stateDir, *current.Previous); err != nil {
		return err
	}
	return removeLinuxNSSTransaction(stateDir)
}

func equalLinuxNSSTransaction(left, right linuxNSSTransaction) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

// Explicit trust setup makes current-user NSS ancestors private before opening
// the database. Existing umask-0002 directories are common on Ubuntu. Never
// follow symlinks, change another user's directories, or restore unsafe modes.
func hardenLinuxNSSOwnedDirectory(path string, before fs.FileInfo, ownerUID int) error {
	if err := validateLinuxNSSFileOwner(before, ownerUID); err != nil {
		return err
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return errors.New("NSS ancestor is not a real directory")
	}
	if before.Mode().Perm()&0o022 == 0 {
		return nil
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	current, err := file.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, current) {
		return errors.New("NSS ancestor changed during permission repair")
	}
	if err := validateLinuxNSSFileOwner(current, ownerUID); err != nil {
		return err
	}
	return file.Chmod(current.Mode().Perm() &^ 0o022)
}
