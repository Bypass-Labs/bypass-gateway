package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	uninstallStateSchema        = 2
	uninstallBackupSuffix       = "-uninstall-backup"
	uninstallTransactionFile    = "transaction.json"
	uninstallStateDirectory     = "state"
	maxUninstallRecordBytes     = 16 * 1024
	uninstallPhasePrepared      = "prepared"
	uninstallPhaseCleaned       = "cleaned"
	uninstallPhaseCommitStarted = "commit-started"
	uninstallPhaseCommitted     = "committed"
)

// Keep OS ownership checks as the production defaults while allowing transaction
// tests to model routing and trust without reading or changing the host profile.
var (
	uninstallCaptureRoutingSnapshot    = captureOwnedRoutingSnapshot
	uninstallCaptureCATrustSnapshot    = captureOwnedCATrustSnapshot
	uninstallValidateNoOrphanedRouting = validateNoOrphanedWindowsRouting
)

type ownedRoutingSnapshot struct {
	PAC            bool `json:"pac,omitempty"`
	HTTPProxy      bool `json:"http_proxy,omitempty"`
	HTTPSProxy     bool `json:"https_proxy,omitempty"`
	NodeCA         bool `json:"node_ca,omitempty"`
	RequestsCA     bool `json:"requests_ca,omitempty"`
	SSLCertFile    bool `json:"ssl_cert_file,omitempty"`
	LegacyManual   bool `json:"legacy_manual,omitempty"`
	LegacyOverride bool `json:"legacy_override,omitempty"`
}

type uninstallCATrustIdentity struct {
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

type ownedCATrustSnapshot struct {
	MachineRoot           []uninstallCATrustIdentity `json:"machine_root,omitempty"`
	LegacyCurrentUserRoot []uninstallCATrustIdentity `json:"legacy_current_user_root,omitempty"`
}

type uninstallTransactionRecord struct {
	SchemaVersion int                  `json:"schema_version"`
	Phase         string               `json:"phase"`
	ProxyAddr     string               `json:"proxy_addr"`
	DashboardAddr string               `json:"dashboard_addr"`
	Trust         ownedCATrustSnapshot `json:"trust"`
	Routing       ownedRoutingSnapshot `json:"routing"`
}

type committedUninstallCleanupError struct{ err error }

func (e *committedUninstallCleanupError) Error() string { return e.err.Error() }
func (e *committedUninstallCleanupError) Unwrap() error { return e.err }

func clientUninstallBackupDir(stateDir string) string {
	clean := filepath.Clean(stateDir)
	return filepath.Join(filepath.Dir(clean), filepath.Base(clean)+uninstallBackupSuffix)
}

func decodePersistedClientConfig(data []byte) (*Config, error) {
	if len(data) == 0 || int64(len(data)) > maxUpgradeConfigBytes {
		return nil, fmt.Errorf("client configuration size is invalid")
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode client configuration: %w", err)
	}
	cfg.ApplyDefaults()
	if err := validatePersistedClientAddresses(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func validateClientUninstallState(stateDir string) error {
	backupDir := clientUninstallBackupDir(stateDir)
	if record, _, err := loadClientUninstallBackup(backupDir); err == nil {
		if record.Phase == uninstallPhaseCommitted {
			return nil
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("validate existing uninstall transaction: %w", err)
	}
	cfg, fromUpgrade, err := effectiveUninstallConfig(stateDir)
	if err != nil {
		return err
	}
	payloads, err := effectiveUninstallPayloads(stateDir, fromUpgrade)
	if err != nil {
		return err
	}
	if _, err := uninstallCaptureRoutingSnapshot(cfg.GetProxyAddr(), cfg.GetDashboardAddr(), localCACertPath()); err != nil {
		return err
	}
	trust, err := uninstallCaptureCATrustSnapshot(localCACertPath())
	if err != nil {
		return err
	}
	return validateRestorableTLSState(trust, payloads)
}

// effectiveUninstallConfig returns a validated current-user configuration. A
// valid upgrade snapshot may supply it when an interrupted legacy upgrade
// removed or damaged the live copy. Missing state is accepted only for a truly
// unused installation with no WCF-looking routing left in the current user.
func effectiveUninstallConfig(stateDir string) (*Config, bool, error) {
	livePath := filepath.Join(stateDir, "client-config.json")
	liveData, liveExists, liveErr := readBoundedRegularFile(livePath, maxUpgradeConfigBytes)
	if liveErr == nil && liveExists {
		cfg, err := decodePersistedClientConfig(liveData)
		if err == nil {
			return cfg, false, nil
		}
		liveErr = err
	}

	backupDir := clientUpgradeBackupDir(stateDir)
	if _, statErr := os.Lstat(backupDir); statErr == nil {
		payloads, err := loadClientUpgradeBackup(backupDir)
		if err != nil {
			return nil, false, fmt.Errorf("validate MSI upgrade recovery state: %w", err)
		}
		for _, payload := range payloads {
			if payload.spec.path != "client-config.json" {
				continue
			}
			cfg, err := decodePersistedClientConfig(payload.data)
			if err != nil {
				return nil, false, fmt.Errorf("validate recovered client configuration: %w", err)
			}
			return cfg, true, nil
		}
		return nil, false, fmt.Errorf("MSI upgrade recovery state has no client ownership configuration")
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, false, fmt.Errorf("inspect MSI upgrade recovery state: %w", statErr)
	}

	if liveErr != nil {
		return nil, false, fmt.Errorf("client ownership configuration is unreadable and no validated recovery state exists: %w", liveErr)
	}
	if liveExists {
		return nil, false, fmt.Errorf("client ownership configuration is invalid and no validated recovery state exists")
	}
	entries, err := os.ReadDir(stateDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("inspect WCF profile before uninstall: %w", err)
	}
	if err := uninstallValidateNoOrphanedRouting(); err != nil {
		return nil, false, err
	}
	if err == nil && len(entries) > 0 {
		if treeErr := validateUnusedClientStateTree(stateDir); treeErr != nil {
			return nil, false, treeErr
		}
		trust, trustErr := uninstallCaptureCATrustSnapshot(localCACertPath())
		if trustErr != nil {
			return nil, false, trustErr
		}
		if trust.any() {
			return nil, false, fmt.Errorf("WCF CA trust is active but client ownership configuration is missing")
		}
	}
	cfg := &Config{}
	cfg.ApplyDefaults()
	return cfg, false, nil
}

func prepareClientUninstallState(stateDir string) error {
	backupDir := clientUninstallBackupDir(stateDir)
	if _, err := os.Lstat(backupDir); err == nil {
		record, _, loadErr := loadClientUninstallBackup(backupDir)
		if loadErr != nil {
			return fmt.Errorf("validate existing uninstall transaction: %w", loadErr)
		}
		if record.Phase == uninstallPhaseCommitStarted {
			if err := commitClientUninstallState(stateDir); err != nil {
				return fmt.Errorf("resume interrupted uninstall commit: %w", err)
			}
			record.Phase = uninstallPhaseCommitted
		}
		if record.Phase == uninstallPhaseCommitted {
			complete, err := clientMachineTrustFinalizationComplete(stateDir, record.Trust)
			if err != nil {
				return fmt.Errorf("inspect committed uninstall residue: %w", err)
			}
			if !complete {
				// The elevated commit action later in this same sequence owns the
				// remaining protected record. Preserve its exact committed witness.
				return nil
			}
			if err := finalizeClientUninstallState(stateDir); err != nil {
				return fmt.Errorf("finalize previous committed uninstall: %w", err)
			}
		} else {
			if err := rollbackClientUninstallState(stateDir); err != nil {
				return fmt.Errorf("recover previous uninstall transaction: %w", err)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect uninstall transaction: %w", err)
	}

	_, recoverFromUpgrade, err := effectiveUninstallConfig(stateDir)
	if err != nil {
		return err
	}
	// Always resolve an upgrade snapshot before publishing the uninstall
	// snapshot. A stale but valid upgrade backup beside newer live state would
	// otherwise run first during startup recovery and could make uninstall
	// rollback retain the older credentials.
	recovered, err := recoverClientUpgradeStateIfPresent(stateDir)
	if err != nil {
		return fmt.Errorf("resolve client upgrade state before uninstall: %w", err)
	}
	if recoverFromUpgrade && !recovered {
		return fmt.Errorf("recover client state before uninstall: recovery snapshot disappeared")
	}
	cfg, _, err := effectiveUninstallConfig(stateDir)
	if err != nil {
		return err
	}
	payloads, err := readLiveUpgradeState(stateDir)
	if err != nil {
		return err
	}
	routing, err := uninstallCaptureRoutingSnapshot(cfg.GetProxyAddr(), cfg.GetDashboardAddr(), localCACertPath())
	if err != nil {
		return err
	}
	trust, err := uninstallCaptureCATrustSnapshot(localCACertPath())
	if err != nil {
		return err
	}
	record := uninstallTransactionRecord{
		SchemaVersion: uninstallStateSchema,
		Phase:         uninstallPhasePrepared,
		ProxyAddr:     cfg.GetProxyAddr(), DashboardAddr: cfg.GetDashboardAddr(),
		Trust: trust, Routing: routing,
	}
	if err := validateRestorableTLSState(trust, payloads); err != nil {
		return err
	}
	return writeClientUninstallBackup(stateDir, backupDir, record, payloads)
}

func effectiveUninstallPayloads(stateDir string, fromUpgrade bool) ([]upgradeStatePayload, error) {
	if fromUpgrade {
		return loadClientUpgradeBackup(clientUpgradeBackupDir(stateDir))
	}
	return readLiveUpgradeState(stateDir)
}

func validateRestorableTLSState(trust ownedCATrustSnapshot, payloads []upgradeStatePayload) error {
	if err := validateOwnedCATrustSnapshot(trust); err != nil {
		return err
	}
	// Legacy physical CurrentUser trust is left in place until the commit action,
	// so rollback never needs certificate material to recreate that scope.
	if len(trust.MachineRoot) == 0 {
		return nil
	}
	var certData, keyData []byte
	for _, payload := range payloads {
		switch payload.spec.path {
		case "ca/wfca.crt":
			certData = payload.data
		case "ca/wfca.key":
			keyData = payload.data
		}
	}
	if len(certData) == 0 || len(keyData) == 0 {
		return fmt.Errorf("trusted WCF CA cannot be transactionally removed because its restorable certificate pair is incomplete")
	}
	certBlock, certTrailing := pem.Decode(certData)
	keyBlock, keyTrailing := pem.Decode(keyData)
	if certBlock == nil || certBlock.Type != "CERTIFICATE" || len(bytes.TrimSpace(certTrailing)) != 0 ||
		keyBlock == nil || keyBlock.Type != "EC PRIVATE KEY" || len(bytes.TrimSpace(keyTrailing)) != 0 {
		return fmt.Errorf("trusted WCF CA rollback material is not a valid certificate pair")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil || !cert.IsCA {
		return fmt.Errorf("trusted WCF CA rollback certificate is invalid")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return fmt.Errorf("trusted WCF CA rollback private key is invalid")
	}
	publicKey, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !publicKey.Equal(&key.PublicKey) {
		return fmt.Errorf("trusted WCF CA rollback certificate and private key do not match")
	}
	identity := caIdentityForCertificate(cert)
	for _, serialized := range trust.MachineRoot {
		trustedIdentity := serialized.caIdentity()
		if trustedIdentity != identity {
			return fmt.Errorf("trusted WCF CA rollback identity is not recoverable from the transaction certificate")
		}
	}
	return nil
}

func (snapshot ownedCATrustSnapshot) any() bool {
	return len(snapshot.MachineRoot) != 0 || len(snapshot.LegacyCurrentUserRoot) != 0
}

func (identity uninstallCATrustIdentity) caIdentity() caCertificateIdentity {
	return caCertificateIdentity(identity)
}

func serializeUninstallCATrustIdentity(identity caCertificateIdentity) uninstallCATrustIdentity {
	return uninstallCATrustIdentity(identity)
}

func validateOwnedCATrustSnapshot(snapshot ownedCATrustSnapshot) error {
	for store, identities := range map[string][]uninstallCATrustIdentity{
		"LocalMachine Root":       snapshot.MachineRoot,
		"legacy CurrentUser Root": snapshot.LegacyCurrentUserRoot,
	} {
		if len(identities) > 3 {
			return fmt.Errorf("uninstall trust snapshot contains too many %s identities", store)
		}
		seen := make(map[caCertificateIdentity]struct{}, len(identities))
		for _, serialized := range identities {
			identity := serialized.caIdentity()
			if err := validateCACertificateIdentity(identity); err != nil {
				return fmt.Errorf("invalid %s uninstall trust identity: %w", store, err)
			}
			if _, exists := seen[identity]; exists {
				return fmt.Errorf("duplicate %s uninstall trust identity", store)
			}
			seen[identity] = struct{}{}
		}
	}
	return nil
}

func validateUnusedClientStateTree(stateDir string) error {
	allowedFiles := map[string]bool{
		"wcf-client.log": true,
		"ca/wfca.crt":    true,
		"ca/wfca.key":    true,
	}
	return filepath.WalkDir(stateDir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path == stateDir {
			return nil
		}
		relative, err := filepath.Rel(stateDir, path)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("WCF profile without ownership configuration contains a symlink")
		}
		if entry.IsDir() {
			if relative != "ca" {
				return fmt.Errorf("client ownership configuration is missing from a non-empty WCF profile")
			}
			return nil
		}
		if !entry.Type().IsRegular() || !allowedFiles[relative] {
			return fmt.Errorf("client ownership configuration is missing from a non-empty WCF profile")
		}
		return nil
	})
}

func writeClientUninstallBackup(stateDir, backupDir string, record uninstallTransactionRecord, payloads []upgradeStatePayload) error {
	parent := filepath.Dir(backupDir)
	if err := ensureUpgradeBackupParent(parent); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(parent, "."+filepath.Base(stateDir)+"-uninstall-staging-")
	if err != nil {
		return fmt.Errorf("create uninstall staging directory: %w", err)
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o700); err != nil {
		return err
	}
	stateBackup := filepath.Join(stage, uninstallStateDirectory)
	if err := os.Mkdir(stateBackup, 0o700); err != nil {
		return err
	}
	if err := writeUpgradeBackup(stateBackup, payloads); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if err := atomicWriteUpgradeFile(filepath.Join(stage, uninstallTransactionFile), encoded, 0o600); err != nil {
		return err
	}
	if err := os.Rename(stage, backupDir); err != nil {
		return fmt.Errorf("publish uninstall transaction: %w", err)
	}
	return nil
}

func loadClientUninstallBackup(backupDir string) (uninstallTransactionRecord, []upgradeStatePayload, error) {
	info, err := os.Lstat(backupDir)
	if err != nil {
		return uninstallTransactionRecord{}, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("uninstall transaction is not a real directory")
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return uninstallTransactionRecord{}, nil, err
	}
	if len(entries) != 2 {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("uninstall transaction contains unexpected entries")
	}
	for _, entry := range entries {
		if entry.Name() != uninstallTransactionFile && entry.Name() != uninstallStateDirectory {
			return uninstallTransactionRecord{}, nil, fmt.Errorf("uninstall transaction contains unexpected entry %s", entry.Name())
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return uninstallTransactionRecord{}, nil, fmt.Errorf("uninstall transaction contains a symlink")
		}
	}
	recordData, exists, err := readBoundedRegularFile(filepath.Join(backupDir, uninstallTransactionFile), maxUninstallRecordBytes)
	if err != nil {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("read uninstall transaction: %w", err)
	}
	if !exists {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("uninstall transaction record is missing")
	}
	decoder := json.NewDecoder(bytes.NewReader(recordData))
	decoder.DisallowUnknownFields()
	var record uninstallTransactionRecord
	if err := decoder.Decode(&record); err != nil {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("decode uninstall transaction: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("decode uninstall transaction: %w", err)
	}
	if record.SchemaVersion != uninstallStateSchema {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("unsupported uninstall transaction schema %d", record.SchemaVersion)
	}
	if record.Phase != uninstallPhasePrepared && record.Phase != uninstallPhaseCleaned &&
		record.Phase != uninstallPhaseCommitStarted && record.Phase != uninstallPhaseCommitted {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("invalid uninstall transaction phase %q", record.Phase)
	}
	cfg := &Config{ProxyAddr: record.ProxyAddr, DashboardAddr: record.DashboardAddr}
	if err := validatePersistedClientAddresses(cfg); err != nil {
		return uninstallTransactionRecord{}, nil, err
	}
	payloads, err := loadClientUpgradeBackup(filepath.Join(backupDir, uninstallStateDirectory))
	if err != nil {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("validate uninstall state snapshot: %w", err)
	}
	if err := validateRestorableTLSState(record.Trust, payloads); err != nil {
		return uninstallTransactionRecord{}, nil, fmt.Errorf("validate uninstall trust snapshot: %w", err)
	}
	return record, payloads, nil
}

func rollbackClientUninstallState(stateDir string) error {
	backupDir := clientUninstallBackupDir(stateDir)
	record, payloads, err := loadClientUninstallBackup(backupDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if record.Phase == uninstallPhaseCommitStarted || record.Phase == uninstallPhaseCommitted {
		return fmt.Errorf("irreversibly committed uninstall transaction cannot be rolled back")
	}
	intact, err := liveUpgradeStateIntact(stateDir, payloads)
	if err != nil {
		return err
	}
	if !intact {
		if err := restoreMissingClientUpgradeState(stateDir, payloads); err != nil {
			return fmt.Errorf("restore uninstall state: %w", err)
		}
	}
	if err := validateOwnedCATrustRollback(stateDir, record.Trust); err != nil {
		return fmt.Errorf("validate CA trust after MSI rollback: %w", err)
	}
	if err := restoreOwnedRoutingSnapshot(record.ProxyAddr, record.DashboardAddr, localCACertPath(), record.Routing); err != nil {
		return fmt.Errorf("restore routing after MSI rollback: %w", err)
	}
	if err := os.RemoveAll(backupDir); err != nil {
		return fmt.Errorf("remove completed uninstall transaction: %w", err)
	}
	return nil
}

func commitClientUninstallState(stateDir string) error {
	backupDir := clientUninstallBackupDir(stateDir)
	record, _, err := loadClientUninstallBackup(backupDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &committedUninstallCleanupError{err: fmt.Errorf("load uninstall finalization state: %w", err)}
	}
	if record.Phase == uninstallPhasePrepared {
		return &committedUninstallCleanupError{err: fmt.Errorf("retain prepared uninstall transaction without completed security cleanup")}
	}
	if record.Phase == uninstallPhaseCleaned {
		if err := updateClientUninstallPhase(backupDir, uninstallPhaseCommitStarted); err != nil {
			return &committedUninstallCleanupError{err: fmt.Errorf("mark uninstall commit started: %w", err)}
		}
		record.Phase = uninstallPhaseCommitStarted
	}
	if err := commitOwnedCATrustForUninstall(stateDir, record.Trust); err != nil {
		return &committedUninstallCleanupError{err: fmt.Errorf("retain uninstall residue after per-user CA trust cleanup: %w", err)}
	}
	if record.Phase == uninstallPhaseCommitStarted {
		if err := updateClientUninstallPhase(backupDir, uninstallPhaseCommitted); err != nil {
			return &committedUninstallCleanupError{err: fmt.Errorf("mark per-user uninstall cleanup committed: %w", err)}
		}
	}
	return nil
}

func finalizeClientUninstallState(stateDir string) error {
	return finalizeClientUninstallStateWithRemove(stateDir, os.RemoveAll)
}

func finalizeClientUninstallStateWithRemove(stateDir string, remove func(string) error) error {
	backupDir := clientUninstallBackupDir(stateDir)
	record, _, err := loadClientUninstallBackup(backupDir)
	if errors.Is(err, os.ErrNotExist) {
		if err := removeClientUpgradeArtifacts(stateDir); err != nil {
			return &committedUninstallCleanupError{err: err}
		}
		return nil
	}
	if err != nil {
		return &committedUninstallCleanupError{err: fmt.Errorf("load uninstall residue: %w", err)}
	}
	if record.Phase != uninstallPhaseCommitted {
		return &committedUninstallCleanupError{err: fmt.Errorf("retain uninstall transaction in phase %q", record.Phase)}
	}
	if err := commitOwnedCATrustForUninstall(stateDir, record.Trust); err != nil {
		return &committedUninstallCleanupError{err: fmt.Errorf("retain uninstall residue after per-user CA trust cleanup: %w", err)}
	}
	machineFinalized, err := clientMachineTrustFinalizationComplete(stateDir, record.Trust)
	if err != nil {
		return &committedUninstallCleanupError{err: fmt.Errorf("retain uninstall recovery state while machine CA cleanup is inconclusive: %w", err)}
	}
	if !machineFinalized {
		return &committedUninstallCleanupError{err: fmt.Errorf("retain uninstall recovery state until machine CA cleanup is finalized")}
	}
	var cleanupErrs []error
	if err := remove(backupDir); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("remove uninstall transaction: %w", err))
	}
	if err := removeClientUpgradeArtifacts(stateDir); err != nil {
		cleanupErrs = append(cleanupErrs, err)
	}
	if err := errors.Join(cleanupErrs...); err != nil {
		return &committedUninstallCleanupError{err: err}
	}
	return nil
}

// finalizeClientUninstallProfile removes only the non-durable runtime shell
// that can remain after a committed uninstall. It deliberately preflights the
// whole directory before deleting anything: unknown files are retained as
// retryable evidence instead of being mistaken for WCF-owned residue.
func finalizeClientUninstallProfile(stateDir string) error {
	entries, err := os.ReadDir(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect finalized client profile: %w", err)
	}
	allowedFiles := map[string]bool{
		".ca-startup.lock":      true,
		".client-instance.lock": true,
		"wcf-client.log":        true,
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("inspect finalized client profile entry %s: %w", entry.Name(), err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("finalized client profile contains a symlink: %s", entry.Name())
		}
		switch {
		case info.Mode().IsRegular() && allowedFiles[entry.Name()]:
		case info.IsDir() && entry.Name() == "ca":
			children, err := os.ReadDir(filepath.Join(stateDir, entry.Name()))
			if err != nil {
				return fmt.Errorf("inspect finalized client CA directory: %w", err)
			}
			if len(children) != 0 {
				return fmt.Errorf("finalized client CA directory is not empty")
			}
		default:
			return fmt.Errorf("finalized client profile contains unexpected entry: %s", entry.Name())
		}
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(stateDir, entry.Name())); err != nil {
			return fmt.Errorf("remove finalized client profile entry %s: %w", entry.Name(), err)
		}
	}
	if err := os.Remove(stateDir); err != nil {
		return fmt.Errorf("remove finalized client profile: %w", err)
	}
	return nil
}

func markClientUninstallCleaned(stateDir string) error {
	return updateClientUninstallPhase(clientUninstallBackupDir(stateDir), uninstallPhaseCleaned)
}

func updateClientUninstallPhase(backupDir, phase string) error {
	record, _, err := loadClientUninstallBackup(backupDir)
	if err != nil {
		return err
	}
	if phase == uninstallPhaseCleaned && record.Phase != uninstallPhasePrepared {
		return fmt.Errorf("cannot mark uninstall transaction cleaned from phase %q", record.Phase)
	}
	if phase == uninstallPhaseCommitStarted && record.Phase != uninstallPhaseCleaned {
		return fmt.Errorf("cannot start uninstall commit from phase %q", record.Phase)
	}
	if phase == uninstallPhaseCommitted && record.Phase != uninstallPhaseCommitStarted {
		return fmt.Errorf("cannot commit uninstall transaction from phase %q", record.Phase)
	}
	record.Phase = phase
	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	return atomicWriteUpgradeFile(filepath.Join(backupDir, uninstallTransactionFile), encoded, 0o600)
}

func recoverClientUninstallStateIfPresent(stateDir string) (bool, error) {
	backupDir := clientUninstallBackupDir(stateDir)
	if _, err := os.Lstat(backupDir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	record, _, err := loadClientUninstallBackup(backupDir)
	if err != nil {
		return true, err
	}
	if record.Phase == uninstallPhaseCommitStarted {
		if err := commitClientUninstallState(stateDir); err != nil {
			return true, err
		}
		record.Phase = uninstallPhaseCommitted
	}
	if record.Phase == uninstallPhaseCommitted {
		return true, finalizeClientUninstallState(stateDir)
	}
	return true, rollbackClientUninstallState(stateDir)
}
