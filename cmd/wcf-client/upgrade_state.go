package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	upgradeStateSchema       = 1
	upgradeBackupSuffix      = "-upgrade-backup"
	upgradeStagingMarker     = "-upgrade-staging-"
	maxUpgradeManifestBytes  = 16 * 1024
	maxUpgradeConfigBytes    = 1024 * 1024
	maxUpgradeCAMaterialSize = 1024 * 1024
)

type upgradeStateFileSpec struct {
	path    string
	mode    fs.FileMode
	maxSize int64
}

var upgradeStateFileSpecs = []upgradeStateFileSpec{
	{path: "client-config.json", mode: 0o600, maxSize: maxUpgradeConfigBytes},
	{path: "policy-v2-lkg.json", mode: 0o600, maxSize: maxPersistedPolicyBytes},
	{path: roleQuotaStateFile, mode: 0o600, maxSize: maxRoleQuotaBytes},
	{path: caTrustIdentityFileName, mode: 0o600, maxSize: maxCATrustIdentityBytes},
	{path: "ca/wfca.crt", mode: 0o644, maxSize: maxUpgradeCAMaterialSize},
	{path: "ca/wfca.key", mode: 0o600, maxSize: maxUpgradeCAMaterialSize},
}

type upgradeStateManifest struct {
	SchemaVersion int                         `json:"schema_version"`
	Files         []upgradeStateManifestEntry `json:"files"`
}

type upgradeStateManifestEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type upgradeStatePayload struct {
	spec upgradeStateFileSpec
	data []byte
}

// clientUpgradeBackupDir is deliberately a sibling of the live WCF state
// directory. Older MSI packages delete the live directory during a major
// upgrade, but do not know about this bridge directory.
func clientUpgradeBackupDir(stateDir string) string {
	clean := filepath.Clean(stateDir)
	return filepath.Join(filepath.Dir(clean), filepath.Base(clean)+upgradeBackupSuffix)
}

func prepareClientUpgradeState(stateDir string) error {
	if err := removeStaleUpgradeStaging(stateDir); err != nil {
		return err
	}
	backupDir := clientUpgradeBackupDir(stateDir)
	if _, err := os.Lstat(backupDir); err == nil {
		// A rollback can leave the snapshot beside a fully intact live profile.
		// Refresh that stale snapshot so a later retry cannot roll credentials,
		// policy, or quota usage back. If any snapshotted live file is missing,
		// retain the backup as the recovery source for an interrupted cleanup.
		payloads, err := loadClientUpgradeBackup(backupDir)
		if err != nil {
			return fmt.Errorf("validate existing upgrade backup: %w", err)
		}
		intact, err := liveUpgradeStateIntact(stateDir, payloads)
		if err != nil {
			return fmt.Errorf("inspect live state beside upgrade backup: %w", err)
		}
		if !intact {
			return nil
		}
		if err := os.RemoveAll(backupDir); err != nil {
			return fmt.Errorf("remove stale upgrade backup: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect upgrade backup: %w", err)
	}

	payloads, err := readLiveUpgradeState(stateDir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(backupDir)
	if err := ensureUpgradeBackupParent(parent); err != nil {
		return fmt.Errorf("prepare upgrade backup parent: %w", err)
	}
	stage, err := os.MkdirTemp(parent, "."+filepath.Base(stateDir)+upgradeStagingMarker)
	if err != nil {
		return fmt.Errorf("create upgrade backup staging directory: %w", err)
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o700); err != nil {
		return fmt.Errorf("secure upgrade backup staging directory: %w", err)
	}
	if err := writeUpgradeBackup(stage, payloads); err != nil {
		return err
	}
	if err := os.Rename(stage, backupDir); err != nil {
		return fmt.Errorf("publish upgrade backup: %w", err)
	}
	return nil
}

func restoreClientUpgradeState(stateDir string) error {
	backupDir := clientUpgradeBackupDir(stateDir)
	payloads, err := loadClientUpgradeBackup(backupDir)
	if err != nil {
		return fmt.Errorf("validate upgrade backup: %w", err)
	}
	return restoreLoadedClientUpgradeState(stateDir, backupDir, payloads)
}

func restoreLoadedClientUpgradeState(stateDir, backupDir string, payloads []upgradeStatePayload) error {
	// Validate the complete backup before creating or replacing any live file.
	// Each destination file is then published by a same-directory rename.
	for _, payload := range payloads {
		destination := filepath.Join(stateDir, filepath.FromSlash(payload.spec.path))
		if err := atomicWriteUpgradeFile(destination, payload.data, payload.spec.mode); err != nil {
			return fmt.Errorf("restore %s: %w", payload.spec.path, err)
		}
	}
	if err := removeStaleUpgradeStaging(stateDir); err != nil {
		return err
	}
	if err := os.RemoveAll(backupDir); err != nil {
		return fmt.Errorf("remove completed upgrade backup: %w", err)
	}
	return nil
}

func recoverClientUpgradeStateIfPresent(stateDir string) (bool, error) {
	backupDir := clientUpgradeBackupDir(stateDir)
	if _, err := os.Lstat(backupDir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect upgrade recovery state: %w", err)
	}
	payloads, err := loadClientUpgradeBackup(backupDir)
	if err != nil {
		return true, fmt.Errorf("validate upgrade recovery state: %w", err)
	}
	intact, err := liveUpgradeStateIntact(stateDir, payloads)
	if err != nil {
		return true, fmt.Errorf("inspect live upgrade state: %w", err)
	}
	if intact {
		// The MSI transaction rolled back before removing live state. The live
		// profile may have advanced since then and is authoritative.
		if err := removeClientUpgradeArtifacts(stateDir); err != nil {
			return true, fmt.Errorf("discard stale upgrade recovery state: %w", err)
		}
		return true, nil
	}
	if err := restoreMissingClientUpgradeState(stateDir, payloads); err != nil {
		return true, err
	}
	if err := removeStaleUpgradeStaging(stateDir); err != nil {
		return true, err
	}
	if err := os.RemoveAll(backupDir); err != nil {
		return true, fmt.Errorf("remove completed upgrade backup: %w", err)
	}
	return true, nil
}

// restoreMissingClientUpgradeState preserves valid live files that may have
// advanced after an MSI rollback. A validated snapshot supplies only files
// that disappeared during interrupted cleanup, plus a semantically invalid
// client configuration that cannot safely remain authoritative.
func restoreMissingClientUpgradeState(stateDir string, payloads []upgradeStatePayload) error {
	for _, payload := range payloads {
		destination := filepath.Join(stateDir, filepath.FromSlash(payload.spec.path))
		data, exists, err := readBoundedRegularFile(destination, payload.spec.maxSize)
		if err != nil {
			return fmt.Errorf("inspect %s before recovery: %w", payload.spec.path, err)
		}
		restore := !exists
		if exists && payload.spec.path == "client-config.json" {
			_, configErr := decodePersistedClientConfig(data)
			restore = configErr != nil
		}
		if !restore {
			continue
		}
		if err := atomicWriteUpgradeFile(destination, payload.data, payload.spec.mode); err != nil {
			return fmt.Errorf("restore %s: %w", payload.spec.path, err)
		}
	}
	return nil
}

func liveUpgradeStateIntact(stateDir string, payloads []upgradeStatePayload) (bool, error) {
	for _, payload := range payloads {
		path := filepath.Join(stateDir, filepath.FromSlash(payload.spec.path))
		data, exists, err := readBoundedRegularFile(path, payload.spec.maxSize)
		if err != nil {
			return false, fmt.Errorf("inspect %s: %w", payload.spec.path, err)
		}
		if !exists {
			return false, nil
		}
		// File existence alone is not recovery. A torn or manually damaged
		// configuration must not cause a valid snapshot to be discarded.
		if payload.spec.path == "client-config.json" {
			if _, err := decodePersistedClientConfig(data); err != nil {
				return false, nil
			}
		}
	}
	return true, nil
}

func shouldBypassLegacyUpgradeCleanup(stateDir string, removeUpgradeState bool) (bool, error) {
	if removeUpgradeState {
		return false, nil
	}
	backupDir := clientUpgradeBackupDir(stateDir)
	if _, err := os.Lstat(backupDir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("inspect upgrade backup before cleanup: %w", err)
	}
	if _, err := loadClientUpgradeBackup(backupDir); err != nil {
		return false, fmt.Errorf("validate upgrade backup before cleanup: %w", err)
	}
	return true, nil
}

func readLiveUpgradeState(stateDir string) ([]upgradeStatePayload, error) {
	payloads := make([]upgradeStatePayload, 0, len(upgradeStateFileSpecs))
	for _, spec := range upgradeStateFileSpecs {
		path := filepath.Join(stateDir, filepath.FromSlash(spec.path))
		data, exists, err := readBoundedRegularFile(path, spec.maxSize)
		if err != nil {
			return nil, fmt.Errorf("read upgrade state %s: %w", spec.path, err)
		}
		if exists {
			payloads = append(payloads, upgradeStatePayload{spec: spec, data: data})
		}
	}
	return payloads, nil
}

func writeUpgradeBackup(stage string, payloads []upgradeStatePayload) error {
	manifest := upgradeStateManifest{SchemaVersion: upgradeStateSchema}
	for _, payload := range payloads {
		destination := filepath.Join(stage, filepath.FromSlash(payload.spec.path))
		if err := atomicWriteUpgradeFile(destination, payload.data, 0o600); err != nil {
			return fmt.Errorf("stage upgrade state %s: %w", payload.spec.path, err)
		}
		digest := sha256.Sum256(payload.data)
		manifest.Files = append(manifest.Files, upgradeStateManifestEntry{
			Path: payload.spec.path, Size: int64(len(payload.data)), SHA256: hex.EncodeToString(digest[:]),
		})
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode upgrade manifest: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := atomicWriteUpgradeFile(filepath.Join(stage, "manifest.json"), encoded, 0o600); err != nil {
		return fmt.Errorf("stage upgrade manifest: %w", err)
	}
	return nil
}

func loadClientUpgradeBackup(backupDir string) ([]upgradeStatePayload, error) {
	info, err := os.Lstat(backupDir)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("upgrade backup is not a real directory")
	}
	manifestData, exists, err := readBoundedRegularFile(filepath.Join(backupDir, "manifest.json"), maxUpgradeManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	if !exists {
		return nil, errors.New("upgrade backup manifest is missing")
	}
	var manifest upgradeStateManifest
	decoder := json.NewDecoder(bytes.NewReader(manifestData))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("upgrade backup manifest contains trailing data")
	}
	if manifest.SchemaVersion != upgradeStateSchema {
		return nil, fmt.Errorf("unsupported upgrade backup schema %d", manifest.SchemaVersion)
	}
	if len(manifest.Files) > len(upgradeStateFileSpecs) {
		return nil, errors.New("upgrade backup contains too many files")
	}

	specs := make(map[string]upgradeStateFileSpec, len(upgradeStateFileSpecs))
	for _, spec := range upgradeStateFileSpecs {
		specs[spec.path] = spec
	}
	payloads := make([]upgradeStatePayload, 0, len(manifest.Files))
	seen := make(map[string]struct{}, len(manifest.Files))
	allowedTreePaths := map[string]bool{"manifest.json": true}
	for _, entry := range manifest.Files {
		spec, ok := specs[entry.Path]
		if !ok {
			return nil, fmt.Errorf("upgrade backup path %q is not allowed", entry.Path)
		}
		if _, duplicate := seen[entry.Path]; duplicate {
			return nil, fmt.Errorf("duplicate upgrade backup path %q", entry.Path)
		}
		seen[entry.Path] = struct{}{}
		if entry.Size <= 0 || entry.Size > spec.maxSize {
			return nil, fmt.Errorf("invalid size for %s", entry.Path)
		}
		if len(entry.SHA256) != sha256.Size*2 {
			return nil, fmt.Errorf("invalid checksum for %s", entry.Path)
		}
		data, exists, err := readBoundedRegularFile(
			filepath.Join(backupDir, filepath.FromSlash(entry.Path)), spec.maxSize,
		)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", entry.Path, err)
		}
		if !exists || int64(len(data)) != entry.Size {
			return nil, fmt.Errorf("upgrade backup file %s is missing or has the wrong size", entry.Path)
		}
		digest := sha256.Sum256(data)
		if !strings.EqualFold(hex.EncodeToString(digest[:]), entry.SHA256) {
			return nil, fmt.Errorf("upgrade backup checksum mismatch for %s", entry.Path)
		}
		allowedTreePaths[entry.Path] = true
		payloads = append(payloads, upgradeStatePayload{spec: spec, data: data})
	}

	if err := validateUpgradeBackupTree(backupDir, allowedTreePaths); err != nil {
		return nil, err
	}
	sort.Slice(payloads, func(i, j int) bool { return payloads[i].spec.path < payloads[j].spec.path })
	return payloads, nil
}

func validateUpgradeBackupTree(root string, allowedFiles map[string]bool) error {
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == root {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("upgrade backup contains symlink %s", relative)
		}
		if entry.IsDir() {
			if relative != "ca" {
				return fmt.Errorf("upgrade backup contains unexpected directory %s", relative)
			}
			return nil
		}
		if !entry.Type().IsRegular() || !allowedFiles[relative] {
			return fmt.Errorf("upgrade backup contains unexpected file %s", relative)
		}
		return nil
	})
}

func readBoundedRegularFile(path string, maxSize int64) ([]byte, bool, error) {
	before, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, false, errors.New("path is not a regular file")
	}
	if before.Size() <= 0 || before.Size() > maxSize {
		return nil, false, fmt.Errorf("file size %d is outside the supported range", before.Size())
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return nil, false, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, false, errors.New("file changed while it was being inspected")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) == 0 || int64(len(data)) > maxSize || int64(len(data)) != after.Size() {
		return nil, false, errors.New("file changed size while it was being read")
	}
	return data, true, nil
}

func atomicWriteUpgradeFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := ensureUpgradeDirectory(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".wcf-upgrade-file-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return nil
}

func ensureUpgradeDirectory(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("upgrade state parent is not a real directory")
		}
		return os.Chmod(path, 0o700)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	return os.Chmod(path, 0o700)
}

func ensureUpgradeBackupParent(path string) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("upgrade backup parent is not a real directory")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(path, 0o700)
}

func removeClientUpgradeArtifacts(stateDir string) error {
	var cleanupErrs []error
	backupDir := clientUpgradeBackupDir(stateDir)
	if err := os.RemoveAll(backupDir); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("remove upgrade backup: %w", err))
	}
	if err := removeStaleUpgradeStaging(stateDir); err != nil {
		cleanupErrs = append(cleanupErrs, err)
	}
	return errors.Join(cleanupErrs...)
}

func removeStaleUpgradeStaging(stateDir string) error {
	parent := filepath.Dir(filepath.Clean(stateDir))
	prefix := "." + filepath.Base(filepath.Clean(stateDir)) + upgradeStagingMarker
	entries, err := os.ReadDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list upgrade staging directories: %w", err)
	}
	var cleanupErrs []error
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(parent, entry.Name())); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("remove stale upgrade staging %s: %w", entry.Name(), err))
		}
	}
	return errors.Join(cleanupErrs...)
}
