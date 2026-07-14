//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	windowsMachineCATrustRegistryKey = windowsWCFRegistryKey + `\CATrust`
	windowsMachineCATrustRecordValue = "OwnershipRecord"
	windowsMachineCATrustSchema      = 1
	maxWindowsMachineCATrustBytes    = 4 * 1024
	windowsMachineCATrustActive      = "active"
	windowsMachineCATrustMSIPending  = "pending-msi-removal"
)

// windowsMachineCATrustRecord is the privileged ownership boundary for
// LocalMachine Root. Files in the owner's profile remain useful recovery
// evidence, but they cannot authorize a machine-store deletion because the
// owner can modify those files without administrator approval.
type windowsMachineCATrustRecord struct {
	SchemaVersion int                             `json:"schema_version"`
	OwnerSID      string                          `json:"owner_sid"`
	StateDir      string                          `json:"state_dir"`
	Identities    []windowsCATrustRequestIdentity `json:"identities"`
	Phase         string                          `json:"phase"`
}

func machineCATrustRecordForRequest(request windowsCATrustRequest) windowsMachineCATrustRecord {
	return windowsMachineCATrustRecord{
		SchemaVersion: windowsMachineCATrustSchema,
		OwnerSID:      request.OwnerSID,
		StateDir:      request.StateDir,
		Identities:    append([]windowsCATrustRequestIdentity(nil), request.Identities...),
		Phase:         windowsMachineCATrustActive,
	}
}

func loadWindowsMachineCATrustRecord() (windowsMachineCATrustRecord, bool, error) {
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		windowsMachineCATrustRegistryKey,
		registry.QUERY_VALUE|registry.WOW64_64KEY,
	)
	if errors.Is(err, registry.ErrNotExist) {
		return windowsMachineCATrustRecord{}, false, nil
	}
	if err != nil {
		return windowsMachineCATrustRecord{}, false, fmt.Errorf("open Windows machine CA trust ownership record: %w", err)
	}
	defer key.Close()
	payload, _, err := key.GetStringValue(windowsMachineCATrustRecordValue)
	if errors.Is(err, registry.ErrNotExist) {
		return windowsMachineCATrustRecord{}, false, nil
	}
	if err != nil {
		return windowsMachineCATrustRecord{}, false, fmt.Errorf("read Windows machine CA trust ownership record: %w", err)
	}
	if len(payload) == 0 || len(payload) > maxWindowsMachineCATrustBytes {
		return windowsMachineCATrustRecord{}, false, fmt.Errorf("Windows machine CA trust ownership record size is invalid")
	}
	record, err := decodeWindowsMachineCATrustRecord([]byte(payload))
	if err != nil {
		return windowsMachineCATrustRecord{}, false, err
	}
	return record, true, nil
}

func decodeWindowsMachineCATrustRecord(payload []byte) (windowsMachineCATrustRecord, error) {
	if len(payload) == 0 || len(payload) > maxWindowsMachineCATrustBytes {
		return windowsMachineCATrustRecord{}, fmt.Errorf("Windows machine CA trust ownership record size is invalid")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var record windowsMachineCATrustRecord
	if err := decoder.Decode(&record); err != nil {
		return windowsMachineCATrustRecord{}, fmt.Errorf("decode Windows machine CA trust ownership record: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = fmt.Errorf("multiple JSON values")
		}
		return windowsMachineCATrustRecord{}, fmt.Errorf("decode Windows machine CA trust ownership record: %w", err)
	}
	if err := validateWindowsMachineCATrustRecord(record); err != nil {
		return windowsMachineCATrustRecord{}, err
	}
	return record, nil
}

func validateWindowsMachineCATrustRecord(record windowsMachineCATrustRecord) error {
	if record.SchemaVersion != windowsMachineCATrustSchema {
		return fmt.Errorf("unsupported Windows machine CA trust ownership schema")
	}
	request := windowsCATrustRequest{
		SchemaVersion: windowsCATrustRequestSchemaVersion,
		Action:        windowsCATrustActionInstall,
		OwnerSID:      record.OwnerSID,
		StateDir:      record.StateDir,
		Identities:    record.Identities,
	}
	if err := validateWindowsCATrustRequest(request); err != nil {
		return fmt.Errorf("invalid Windows machine CA trust ownership record: %w", err)
	}
	if record.Phase != windowsMachineCATrustActive && record.Phase != windowsMachineCATrustMSIPending {
		return fmt.Errorf("invalid Windows machine CA trust ownership phase")
	}
	return nil
}

func validateWindowsMachineCATrustRecordBinding(record windowsMachineCATrustRecord, ownerSID, stateDir string) error {
	if !strings.EqualFold(record.OwnerSID, ownerSID) {
		return fmt.Errorf("Windows machine CA trust belongs to a different WCF owner")
	}
	expected, err := filepath.Abs(filepath.Clean(record.StateDir))
	if err != nil {
		return fmt.Errorf("resolve protected Windows CA trust state directory: %w", err)
	}
	actual, err := filepath.Abs(filepath.Clean(stateDir))
	if err != nil {
		return fmt.Errorf("resolve requested Windows CA trust state directory: %w", err)
	}
	if !strings.EqualFold(expected, actual) {
		return fmt.Errorf("Windows machine CA trust belongs to a different WCF profile")
	}
	return nil
}

func loadWindowsMachineCATrustRecordFor(ownerSID, stateDir string) (windowsMachineCATrustRecord, bool, error) {
	record, exists, err := loadWindowsMachineCATrustRecord()
	if err != nil || !exists {
		return record, exists, err
	}
	if err := validateWindowsMachineCATrustRecordBinding(record, ownerSID, stateDir); err != nil {
		return windowsMachineCATrustRecord{}, false, err
	}
	return record, true, nil
}

func windowsMachineCATrustRecordForCurrentOwner(stateDir string) (windowsMachineCATrustRecord, error) {
	ownerSID, err := currentWindowsUserSID()
	if err != nil {
		return windowsMachineCATrustRecord{}, err
	}
	record, exists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
	if err != nil {
		return windowsMachineCATrustRecord{}, err
	}
	if !exists {
		return windowsMachineCATrustRecord{}, fmt.Errorf("Windows machine CA trust ownership record is missing")
	}
	return record, nil
}

func loadWindowsMachineCATrustRecordForCurrentOwner(stateDir string) (windowsMachineCATrustRecord, bool, error) {
	ownerSID, err := currentWindowsUserSID()
	if err != nil {
		return windowsMachineCATrustRecord{}, false, err
	}
	return loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
}

func isWindowsMachineCATrustIdentityOwned(stateDir string, identity caCertificateIdentity) (bool, error) {
	record, exists, err := loadWindowsMachineCATrustRecordForCurrentOwner(stateDir)
	if err != nil || !exists {
		return false, err
	}
	return record.Phase == windowsMachineCATrustActive && containsCAIdentity(record.caIdentities(), identity), nil
}

func validateWindowsMachineCATrustRequestAuthorization(request windowsCATrustRequest) error {
	if request.Action != windowsCATrustActionRemove && request.Action != windowsCATrustActionRemovePersisted {
		return fmt.Errorf("Windows machine CA trust ownership cannot authorize this action")
	}
	record, exists, err := loadWindowsMachineCATrustRecordFor(request.OwnerSID, request.StateDir)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("Windows machine CA trust ownership record is missing")
	}
	if record.Phase != windowsMachineCATrustActive {
		return fmt.Errorf("Windows machine CA trust is reserved by an unfinished MSI transaction")
	}
	if !sameCAIdentitySet(record.caIdentities(), request.caIdentities()) {
		return fmt.Errorf("Windows CA trust request is outside the administrator-protected ownership record")
	}
	return nil
}

func persistWindowsMachineCATrustRecord(request windowsCATrustRequest) error {
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("persisting Windows machine CA trust ownership requires elevation")
	}
	record := machineCATrustRecordForRequest(request)
	if err := validateWindowsMachineCATrustRecord(record); err != nil {
		return err
	}
	if existing, exists, err := loadWindowsMachineCATrustRecord(); err != nil {
		return err
	} else if exists && !sameWindowsMachineCATrustRecord(existing, record) {
		return fmt.Errorf("a different Windows machine CA trust ownership record requires cleanup")
	}
	return writeWindowsMachineCATrustRecord(record)
}

func writeWindowsMachineCATrustRecord(record windowsMachineCATrustRecord) error {
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("writing Windows machine CA trust ownership requires elevation")
	}
	if err := validateWindowsMachineCATrustRecord(record); err != nil {
		return err
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode Windows machine CA trust ownership record: %w", err)
	}
	if len(payload) > maxWindowsMachineCATrustBytes {
		return fmt.Errorf("Windows machine CA trust ownership record exceeds %d bytes", maxWindowsMachineCATrustBytes)
	}
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		windowsMachineCATrustRegistryKey,
		registry.QUERY_VALUE|registry.SET_VALUE|registry.WOW64_64KEY,
	)
	if err != nil {
		return fmt.Errorf("create Windows machine CA trust ownership record: %w", err)
	}
	defer key.Close()
	if err := key.SetStringValue(windowsMachineCATrustRecordValue, string(payload)); err != nil {
		return fmt.Errorf("write Windows machine CA trust ownership record: %w", err)
	}
	stored, exists, err := loadWindowsMachineCATrustRecord()
	if err != nil || !exists || !sameWindowsMachineCATrustRecord(stored, record) {
		return errors.Join(err, fmt.Errorf("verify Windows machine CA trust ownership record"))
	}
	return nil
}

func deleteWindowsMachineCATrustRecord(request windowsCATrustRequest) error {
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("removing Windows machine CA trust ownership requires elevation")
	}
	if err := validateWindowsMachineCATrustRequestAuthorization(request); err != nil {
		return err
	}
	record, exists, err := loadWindowsMachineCATrustRecordFor(request.OwnerSID, request.StateDir)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("Windows machine CA trust ownership record is missing")
	}
	return deleteWindowsMachineCATrustRecordExact(record)
}

func deleteWindowsMachineCATrustRecordExact(expected windowsMachineCATrustRecord) error {
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("removing Windows machine CA trust ownership requires elevation")
	}
	current, exists, err := loadWindowsMachineCATrustRecord()
	if err != nil {
		return err
	}
	if !exists || !sameWindowsMachineCATrustRecord(current, expected) {
		return fmt.Errorf("Windows machine CA trust ownership changed before deletion")
	}
	parent, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		windowsWCFRegistryKey,
		registry.ALL_ACCESS|registry.WOW64_64KEY,
	)
	if err != nil {
		return fmt.Errorf("open Windows machine CA trust ownership parent: %w", err)
	}
	defer parent.Close()
	if err := registry.DeleteKey(parent, "CATrust"); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("delete Windows machine CA trust ownership record: %w", err)
	}
	if _, exists, err := loadWindowsMachineCATrustRecord(); err != nil || exists {
		return errors.Join(err, fmt.Errorf("Windows machine CA trust ownership record remained after deletion"))
	}
	return nil
}

// beginWindowsMSIMachineTrust transitions protected machine trust into an MSI
// rollback-capable state before removing the exact LocalMachine roots. It is
// intended for a deferred, non-impersonated custom action and never launches a
// child process or derives deletion authority from the user's profile.
func beginWindowsMSIMachineTrust(stateDir, ownerSID string) error {
	if err := validateElevatedWindowsMSITrustContext(stateDir, ownerSID); err != nil {
		return err
	}
	record, exists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
	if err != nil || !exists {
		return err
	}
	switch record.Phase {
	case windowsMachineCATrustActive:
		for _, identity := range record.caIdentities() {
			present, err := isCAIdentityInMachineRoot(identity)
			if err != nil {
				return fmt.Errorf("inspect MSI-owned machine CA before removal: %w", err)
			}
			if !present {
				return fmt.Errorf("administrator-protected machine CA %s is missing before MSI removal", identity.SHA256)
			}
		}
		pending := record
		pending.Phase = windowsMachineCATrustMSIPending
		if err := transitionWindowsMachineCATrustRecord(record, pending); err != nil {
			return fmt.Errorf("mark Windows machine CA trust pending removal: %w", err)
		}
		record = pending
	case windowsMachineCATrustMSIPending:
		// Retry an interrupted begin without weakening the protected identity.
	default:
		return fmt.Errorf("Windows machine CA trust has an invalid MSI phase")
	}
	for _, identity := range record.caIdentities() {
		if err := deleteCAIdentityFromMachineRoot(identity); err != nil {
			return fmt.Errorf("remove MSI-owned machine CA %s: %w", identity.SHA256, err)
		}
		if present, err := isCAIdentityInMachineRoot(identity); err != nil || present {
			return errors.Join(err, fmt.Errorf("MSI-owned machine CA %s remained after removal", identity.SHA256))
		}
	}
	return nil
}

// recoverInterruptedWindowsMSIMachineTrust restores only the identity retained
// in the protected pending record. It is safe to run before a later uninstall
// prepare: no record and complete active trust are idempotent successes, while
// pending trust requires the exact validated durable uninstall snapshot.
func recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID string) error {
	if err := validateElevatedWindowsPendingTrustContext(stateDir, ownerSID); err != nil {
		return err
	}
	record, exists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
	if err != nil || !exists {
		return err
	}
	if record.Phase == windowsMachineCATrustActive {
		for _, identity := range record.caIdentities() {
			present, err := isCAIdentityInMachineRoot(identity)
			if err != nil || !present {
				return errors.Join(err, fmt.Errorf("active MSI machine CA trust is incomplete"))
			}
		}
		return nil
	}
	if record.Phase != windowsMachineCATrustMSIPending {
		return fmt.Errorf("Windows machine CA trust has an invalid recovery phase")
	}
	backupDir := clientUninstallBackupDir(stateDir)
	transaction, _, err := loadClientUninstallBackup(backupDir)
	if err != nil {
		return fmt.Errorf("load durable MSI CA recovery transaction: %w", err)
	}
	if transaction.Phase != uninstallPhasePrepared && transaction.Phase != uninstallPhaseCleaned {
		return fmt.Errorf("MSI CA recovery transaction phase %q is not recoverable", transaction.Phase)
	}
	expected := make([]caCertificateIdentity, 0, len(transaction.Trust.MachineRoot))
	for _, serialized := range transaction.Trust.MachineRoot {
		expected = append(expected, serialized.caIdentity())
	}
	if !sameCAIdentitySet(expected, record.caIdentities()) {
		return fmt.Errorf("MSI CA recovery transaction is outside the administrator-protected identity")
	}

	backupStateDir := filepath.Join(backupDir, uninstallStateDirectory)
	ca, err := loadExistingCA(backupStateDir)
	if err != nil {
		return fmt.Errorf("load MSI CA rollback pair: %w", err)
	}
	identity := caIdentityForCertificate(ca.caCert)
	identities := record.caIdentities()
	if len(identities) != 1 || identities[0] != identity {
		return fmt.Errorf("MSI CA rollback pair is outside the administrator-protected identity")
	}
	if err := installCAIdentityInMachineRoot(ca.caCert, identity); err != nil {
		return fmt.Errorf("restore MSI-owned machine CA: %w", err)
	}
	if err := verifyWindowsSystemCATrust(backupStateDir); err != nil {
		return fmt.Errorf("verify restored MSI-owned machine CA: %w", err)
	}
	active := record
	active.Phase = windowsMachineCATrustActive
	if err := transitionWindowsMachineCATrustRecord(record, active); err != nil {
		return fmt.Errorf("mark restored Windows machine CA trust active: %w", err)
	}
	return nil
}

// rollbackWindowsMSIMachineTrust and forward interrupted-uninstall recovery use
// one implementation so both enforce the same protected identity and snapshot.
func rollbackWindowsMSIMachineTrust(stateDir, ownerSID string) error {
	return recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID)
}

// commitWindowsMSIMachineTrust drops the protected pending record only after
// every recorded LocalMachine identity is conclusively absent and the user
// transaction has durably committed. Invalid or missing commit evidence leaves
// the protected record available for diagnosis and a later cleanup retry.
func commitWindowsMSIMachineTrust(stateDir, ownerSID string) error {
	if err := validateElevatedWindowsPendingTrustContext(stateDir, ownerSID); err != nil {
		return err
	}
	record, exists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
	if err != nil || !exists {
		return err
	}
	if record.Phase != windowsMachineCATrustMSIPending {
		return fmt.Errorf("Windows machine CA trust is not pending MSI commit")
	}
	backupDir := clientUninstallBackupDir(stateDir)
	transaction, _, err := loadClientUninstallBackup(backupDir)
	if err != nil {
		return fmt.Errorf("retain protected machine CA trust without a valid committed uninstall transaction: %w", err)
	}
	if transaction.Phase != uninstallPhaseCommitted {
		return fmt.Errorf("retain protected machine CA trust while uninstall transaction phase is %q", transaction.Phase)
	}
	expected := make([]caCertificateIdentity, 0, len(transaction.Trust.MachineRoot))
	for _, serialized := range transaction.Trust.MachineRoot {
		expected = append(expected, serialized.caIdentity())
	}
	if !sameCAIdentitySet(expected, record.caIdentities()) {
		return fmt.Errorf("retain protected machine CA trust because committed uninstall ownership changed")
	}
	for _, identity := range record.caIdentities() {
		present, err := isCAIdentityInMachineRoot(identity)
		if err != nil {
			return fmt.Errorf("inspect MSI-owned machine CA before commit: %w", err)
		}
		if present {
			return fmt.Errorf("cannot commit MSI machine CA cleanup while %s remains trusted", identity.SHA256)
		}
	}
	return deleteWindowsMachineCATrustRecordExact(record)
}

func validateElevatedWindowsMSITrustContext(stateDir, ownerSID string) error {
	if err := validateElevatedWindowsPendingTrustContext(stateDir, ownerSID); err != nil {
		return err
	}
	installed, err := currentWindowsMSIInstalled()
	if err != nil {
		return err
	}
	installedOwner, ownerExists, err := installedWindowsOwnerSID()
	if err != nil {
		return err
	}
	if !installed || !ownerExists || !strings.EqualFold(installedOwner, ownerSID) {
		return fmt.Errorf("Windows MSI machine CA trust does not match the installed WCF owner")
	}
	return nil
}

func validateElevatedWindowsPendingTrustContext(stateDir, ownerSID string) error {
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("Windows MSI machine CA trust requires an elevated process")
	}
	if err := validateInstalledWindowsOwnerStateDir(ownerSID, stateDir); err != nil {
		return err
	}
	return nil
}

func transitionWindowsMachineCATrustRecord(before, after windowsMachineCATrustRecord) error {
	current, exists, err := loadWindowsMachineCATrustRecord()
	if err != nil {
		return err
	}
	if !exists || !sameWindowsMachineCATrustRecord(current, before) {
		return fmt.Errorf("Windows machine CA trust ownership changed during the MSI transaction")
	}
	if !strings.EqualFold(before.OwnerSID, after.OwnerSID) ||
		!strings.EqualFold(filepath.Clean(before.StateDir), filepath.Clean(after.StateDir)) ||
		!sameCAIdentitySet(before.caIdentities(), after.caIdentities()) {
		return fmt.Errorf("Windows machine CA trust phase transition changed protected ownership")
	}
	return writeWindowsMachineCATrustRecord(after)
}

func sameWindowsMachineCATrustRecord(first, second windowsMachineCATrustRecord) bool {
	return first.SchemaVersion == second.SchemaVersion &&
		strings.EqualFold(first.OwnerSID, second.OwnerSID) &&
		strings.EqualFold(filepath.Clean(first.StateDir), filepath.Clean(second.StateDir)) &&
		first.Phase == second.Phase &&
		sameCAIdentitySet(first.caIdentities(), second.caIdentities())
}

func containsCAIdentity(identities []caCertificateIdentity, candidate caCertificateIdentity) bool {
	for _, identity := range identities {
		if identity == candidate {
			return true
		}
	}
	return false
}

func (record windowsMachineCATrustRecord) caIdentities() []caCertificateIdentity {
	request := windowsCATrustRequest{Identities: record.Identities}
	return request.caIdentities()
}
