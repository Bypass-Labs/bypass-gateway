//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	darwinSystemKeychainPath        = "/Library/Keychains/System.keychain"
	darwinSecurityInspectionTimeout = 15 * time.Second
	darwinSecurityMutationTimeout   = 5 * time.Minute
	darwinSecurityCommandMaxBytes   = 128 * 1024
)

type darwinCATrustStoreTarget struct {
	Store    darwinCATrustStore
	Keychain string
}

type darwinSecurityCommandResult struct {
	Output    string
	ExitCode  int
	TimedOut  bool
	Truncated bool
	Err       error
}

// darwinRunSecurityCommand is a seam for deterministic transaction tests. The
// production implementation uses an absolute executable, a context deadline,
// and bounded output so a stuck trust evaluation cannot block routing setup.
var darwinRunSecurityCommand = runDarwinSecurityCommand

type darwinBoundedCommandOutput struct {
	buffer    bytes.Buffer
	remaining int
	truncated bool
}

func (output *darwinBoundedCommandOutput) Write(value []byte) (int, error) {
	originalLength := len(value)
	if output.remaining > 0 {
		keep := len(value)
		if keep > output.remaining {
			keep = output.remaining
		}
		_, _ = output.buffer.Write(value[:keep])
		output.remaining -= keep
		value = value[keep:]
	}
	if len(value) != 0 {
		output.truncated = true
	}
	return originalLength, nil
}

func runDarwinSecurityCommand(ctx context.Context, args ...string) darwinSecurityCommandResult {
	output := &darwinBoundedCommandOutput{remaining: darwinSecurityCommandMaxBytes}
	command := exec.CommandContext(ctx, "/usr/bin/security", args...)
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	result := darwinSecurityCommandResult{
		Output:    output.buffer.String(),
		ExitCode:  0,
		Truncated: output.truncated,
	}
	if ctx.Err() != nil {
		result.ExitCode = -1
		result.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		result.Err = ctx.Err()
		return result
	}
	if err == nil {
		return result
	}
	var exitError *exec.ExitError
	if errors.As(err, &exitError) {
		result.ExitCode = exitError.ExitCode()
		return result
	}
	result.ExitCode = -1
	result.Err = err
	return result
}

func executeDarwinSecurityCommand(args ...string) darwinSecurityCommandResult {
	ctx, cancel := context.WithTimeout(context.Background(), darwinSecurityTimeout(args...))
	defer cancel()
	return darwinRunSecurityCommand(ctx, args...)
}

// darwinSecurityTimeout keeps unattended inspection bounded while allowing a
// person enough time to read and answer the login-Keychain authorization UI.
// Mutations are reconciled after the command returns, so a timeout remains an
// ambiguous outcome and retains cleanup evidence rather than being retried.
func darwinSecurityTimeout(args ...string) time.Duration {
	if len(args) != 0 {
		switch args[0] {
		case "add-trusted-cert", "remove-trusted-cert", "delete-certificate":
			return darwinSecurityMutationTimeout
		}
	}
	return darwinSecurityInspectionTimeout
}

func darwinSecurityFailure(operation string, result darwinSecurityCommandResult) error {
	detail := strings.TrimSpace(result.Output)
	if len(detail) > 1024 {
		detail = detail[:1024] + "…"
	}
	if result.TimedOut {
		return &caTrustOperationError{
			Code: caTrustHelperTimeoutCode,
			Err:  fmt.Errorf("macOS security %s timed out after %s", operation, darwinSecurityTimeout(operation)),
		}
	}
	if result.Truncated {
		return fmt.Errorf("macOS security %s exceeded the bounded output limit", operation)
	}
	if result.Err != nil {
		return fmt.Errorf("start macOS security %s: %w", operation, result.Err)
	}
	if result.ExitCode != 0 {
		if detail == "" {
			detail = "no diagnostic output"
		}
		return fmt.Errorf("macOS security %s exited with status %d: %s", operation, result.ExitCode, detail)
	}
	return nil
}

func darwinSecurityApprovalCanceled(result darwinSecurityCommandResult) bool {
	if result.TimedOut || result.ExitCode == 0 {
		return false
	}
	detail := strings.ToLower(result.Output)
	return strings.Contains(detail, "authorization was canceled") ||
		strings.Contains(detail, "authorization was cancelled") ||
		strings.Contains(detail, "user canceled") ||
		strings.Contains(detail, "user cancelled")
}

func darwinSecurityConclusiveNoMutation(result darwinSecurityCommandResult) bool {
	if result.TimedOut || result.Truncated || result.Err != nil {
		return false
	}
	if result.ExitCode == 0 || darwinSecurityApprovalCanceled(result) {
		return true
	}
	detail := strings.ToLower(result.Output)
	// These failures are produced by Authorization Services before trust settings
	// or a keychain item are written. Unknown non-zero failures remain ambiguous.
	return strings.Contains(detail, "authorization denied") ||
		strings.Contains(detail, "authorization was denied") ||
		strings.Contains(detail, "not authorized") ||
		strings.Contains(detail, "permission denied") ||
		strings.Contains(detail, "user interaction is not allowed")
}

func resolveDarwinLoginKeychain() (string, error) {
	result := executeDarwinSecurityCommand("default-keychain", "-d", "user")
	if err := darwinSecurityFailure("default-keychain inspection", result); err != nil {
		return "", err
	}
	value := strings.TrimSpace(result.Output)
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("macOS default login keychain returned an invalid path")
	}
	value = strings.TrimSpace(strings.Trim(value, `"`))
	if value == "" {
		return "", fmt.Errorf("macOS default login keychain returned an empty path")
	}
	if !filepath.IsAbs(value) {
		if filepath.Base(value) != value {
			return "", fmt.Errorf("macOS default login keychain returned an unsafe relative path")
		}
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", fmt.Errorf("resolve current user home for login keychain: %v", err)
		}
		value = filepath.Join(home, "Library", "Keychains", value)
	}
	value = filepath.Clean(value)
	if err := validateDarwinCATrustStore(darwinCATrustLoginStore, value); err != nil {
		return "", err
	}
	return value, nil
}

func darwinCATrustTargets() ([]darwinCATrustStoreTarget, error) {
	loginKeychain, err := resolveDarwinLoginKeychain()
	if err != nil {
		return nil, err
	}
	return []darwinCATrustStoreTarget{
		{Store: darwinCATrustLoginStore, Keychain: loginKeychain},
	}, nil
}

// darwinCATrustInspectionTargets includes every native trust domain in which a
// pre-existing exact certificate could affect this user. Automatic setup is a
// per-user LaunchAgent operation and mutates only darwinCATrustTargets; the
// System keychain is inspected to prevent accidental adoption, but is never an
// unattended fallback when the user's keychain transaction fails.
func darwinCATrustInspectionTargets() ([]darwinCATrustStoreTarget, error) {
	targets, err := darwinCATrustTargets()
	if err != nil {
		return nil, err
	}
	return append(targets, darwinCATrustStoreTarget{
		Store: darwinCATrustSystemStore, Keychain: darwinSystemKeychainPath,
	}), nil
}

func darwinStoreTarget(record darwinCATrustOwnership) darwinCATrustStoreTarget {
	return darwinCATrustStoreTarget{Store: record.Store, Keychain: record.Keychain}
}

func darwinVerificationTargetsForRecord(record darwinCATrustOwnership) ([]darwinCATrustStoreTarget, error) {
	currentLogin, err := resolveDarwinLoginKeychain()
	if err != nil {
		return nil, err
	}
	targets := []darwinCATrustStoreTarget{
		{Store: darwinCATrustSystemStore, Keychain: darwinSystemKeychainPath},
		darwinStoreTarget(record),
		{Store: darwinCATrustLoginStore, Keychain: currentLogin},
	}
	unique := make([]darwinCATrustStoreTarget, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if _, exists := seen[target.Keychain]; exists {
			continue
		}
		seen[target.Keychain] = struct{}{}
		unique = append(unique, target)
	}
	return unique, nil
}

func inspectDarwinCertificatePresence(target darwinCATrustStoreTarget, identity caCertificateIdentity) (bool, error) {
	result := executeDarwinSecurityCommand("find-certificate", "-a", "-Z", target.Keychain)
	if err := darwinSecurityFailure("certificate presence inspection", result); err != nil {
		return false, err
	}
	return securityOutputContainsFingerprint(result.Output, identity.SHA256), nil
}

// verifyDarwinCertificateTrust invokes Security.framework's trust evaluator via
// security(1). A non-zero verify-cert exit is a conclusive "not trusted" result;
// command launch failures, output overflow, and deadlines remain ambiguous
// errors and must never be treated as proof of absence.
func verifyDarwinCertificateTrust(certPath string, targets []darwinCATrustStoreTarget) (bool, error) {
	args := []string{"verify-cert", "-q", "-L", "-l", "-p", "basic", "-c", certPath, "-N"}
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if _, exists := seen[target.Keychain]; exists {
			continue
		}
		seen[target.Keychain] = struct{}{}
		args = append(args, "-k", target.Keychain)
	}
	if len(seen) == 0 {
		return false, fmt.Errorf("macOS trust evaluation requires at least one keychain")
	}
	result := executeDarwinSecurityCommand(args...)
	if result.TimedOut || result.Truncated || result.Err != nil {
		return false, darwinSecurityFailure("certificate trust evaluation", result)
	}
	return result.ExitCode == 0, nil
}

func materializeDarwinCertificate(certificateDER []byte) (string, func(), error) {
	directory := configDir()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", func() {}, fmt.Errorf("create macOS CA trust state directory: %w", err)
	}
	file, err := os.CreateTemp(directory, ".darwin-owned-ca-*.pem")
	if err != nil {
		return "", func() {}, fmt.Errorf("create temporary owned CA certificate: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }
	if err := file.Chmod(0o600); err != nil {
		file.Close()
		cleanup()
		return "", func() {}, fmt.Errorf("secure temporary owned CA certificate: %w", err)
	}
	if err := pem.Encode(file, &pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}); err != nil {
		file.Close()
		cleanup()
		return "", func() {}, fmt.Errorf("write temporary owned CA certificate: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		cleanup()
		return "", func() {}, fmt.Errorf("sync temporary owned CA certificate: %w", err)
	}
	if err := file.Close(); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("close temporary owned CA certificate: %w", err)
	}
	return path, cleanup, nil
}

func materializeDarwinOwnershipCertificate(record darwinCATrustOwnership) (string, func(), error) {
	return materializeDarwinCertificate(record.CertificateDER)
}

func withDarwinOwnershipCertificate(record darwinCATrustOwnership, operation func(string) error) error {
	path, cleanup, err := materializeDarwinOwnershipCertificate(record)
	if err != nil {
		return err
	}
	defer cleanup()
	return operation(path)
}

func ownedDarwinCATrustStatus(record darwinCATrustOwnership) (bool, bool, error) {
	target := darwinStoreTarget(record)
	present, presenceErr := inspectDarwinCertificatePresence(target, record.caIdentity())
	targets, targetsErr := darwinVerificationTargetsForRecord(record)
	var trusted bool
	trustErr := withDarwinOwnershipCertificate(record, func(certPath string) error {
		var err error
		if targetsErr != nil {
			return targetsErr
		}
		trusted, err = verifyDarwinCertificateTrust(certPath, targets)
		return err
	})
	return present, trusted, errors.Join(presenceErr, targetsErr, trustErr)
}

func darwinCleanupRequired(identity caCertificateIdentity, causes ...error) error {
	markerErr := persistDarwinCATrustCleanupMarker(identity)
	causes = append(causes, markerErr)
	cause := errors.Join(causes...)
	if cause == nil {
		cause = errors.New("macOS CA trust cleanup is required")
	}
	return &caTrustOperationError{
		Code: caTrustCleanupRequiredCode,
		Err:  cause,
	}
}

// migrateLegacyDarwinCATrustOwnership recovers the identity-only state emitted
// by the published 1.0.223 macOS client. That client tried System first and
// then the current login keychain, so migration is authorized only when the
// private durable identity matches the exact local CA and exactly one of those
// two stores contains and trusts it. Zero, duplicate, mismatched, marked, or
// ambiguous states remain non-owned and are never mutated.
func migrateLegacyDarwinCATrustOwnership(certPath string) (darwinCATrustOwnership, bool, error) {
	if _, exists, err := loadDarwinCATrustOwnership(); err != nil || exists {
		return darwinCATrustOwnership{}, false, err
	}
	if _, err := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath()); err == nil {
		return darwinCATrustOwnership{}, false, errors.New("legacy macOS CA trust has a cleanup marker")
	} else if !errors.Is(err, os.ErrNotExist) {
		return darwinCATrustOwnership{}, false, err
	}
	persisted, err := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if errors.Is(err, os.ErrNotExist) {
		return darwinCATrustOwnership{}, false, nil
	}
	if err != nil {
		return darwinCATrustOwnership{}, false, err
	}
	certificate, err := loadCACertificate(certPath)
	if err != nil {
		return darwinCATrustOwnership{}, false, fmt.Errorf("load exact legacy macOS CA: %w", err)
	}
	if identity := caIdentityForCertificate(certificate); identity != persisted {
		return darwinCATrustOwnership{}, false, errors.New("legacy macOS CA identity does not match the exact local certificate")
	}
	targets, err := darwinCATrustInspectionTargets()
	if err != nil {
		return darwinCATrustOwnership{}, false, err
	}
	presentTargets := make([]darwinCATrustStoreTarget, 0, 1)
	for _, target := range targets {
		present, inspectErr := inspectDarwinCertificatePresence(target, persisted)
		if inspectErr != nil {
			return darwinCATrustOwnership{}, false, inspectErr
		}
		if present {
			presentTargets = append(presentTargets, target)
		}
	}
	if len(presentTargets) != 1 {
		return darwinCATrustOwnership{}, false,
			fmt.Errorf("legacy macOS CA appears in %d recognized keychains; exact store ownership is ambiguous", len(presentTargets))
	}
	trusted, err := verifyDarwinCertificateTrust(certPath, presentTargets)
	if err != nil || !trusted {
		return darwinCATrustOwnership{}, false, errors.Join(err,
			errors.New("legacy macOS CA is not trusted by its sole recognized keychain"))
	}
	target := presentTargets[0]
	record := newDarwinCATrustOwnership(darwinCATrustActive, target.Store, target.Keychain, certificate)
	if err := persistDarwinCATrustOwnership(record); err != nil {
		return darwinCATrustOwnership{}, false, err
	}
	// Re-read both stores after publishing the record. A concurrent duplicate or
	// disappearance invalidates migration; remove only the record, never native trust.
	for _, candidate := range targets {
		present, inspectErr := inspectDarwinCertificatePresence(candidate, persisted)
		if inspectErr != nil || present != (candidate.Keychain == target.Keychain) {
			removeErr := removeDarwinCATrustOwnership()
			return darwinCATrustOwnership{}, false, errors.Join(inspectErr, removeErr,
				errors.New("legacy macOS CA store changed during ownership migration"))
		}
	}
	trusted, err = verifyDarwinCertificateTrust(certPath, []darwinCATrustStoreTarget{target})
	if err != nil || !trusted {
		removeErr := removeDarwinCATrustOwnership()
		return darwinCATrustOwnership{}, false, errors.Join(err, removeErr,
			errors.New("legacy macOS CA trust changed during ownership migration"))
	}
	slog.Info("legacy_ca_trust_ownership_migrated", "store", target.Store, "keychain", target.Keychain)
	return record, true, nil
}

// installCATrust installs the active WCF CA transactionally. An exact
// certificate found before WCF records a pending mutation is foreign and is
// never adopted, even if macOS already evaluates it as trusted.
func installCATrust(certPath string) error {
	certificate, err := loadCACertificate(certPath)
	if err != nil {
		return err
	}
	identity := caIdentityForCertificate(certificate)
	stableCertPath, removeStableCert, err := materializeDarwinCertificate(certificate.Raw)
	if err != nil {
		return err
	}
	defer removeStableCert()
	// Never pass the mutable source path to native verification or mutation after
	// deriving the ownership identity. The private temporary is built from the
	// exact DER retained by the transaction record.
	certPath = stableCertPath

	if marker, markerErr := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath()); markerErr == nil {
		return &caTrustOperationError{
			Code: caTrustCleanupRequiredCode,
			Err:  fmt.Errorf("macOS CA trust cleanup is required for %s before inspection can be enabled", marker.SHA256),
		}
	} else if !errors.Is(markerErr, os.ErrNotExist) {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: markerErr}
	}

	record, recordExists, recordErr := loadDarwinCATrustOwnership()
	if recordErr != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: recordErr}
	}
	persisted, persistedErr := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	persistedExists := persistedErr == nil
	if persistedErr != nil && !errors.Is(persistedErr, os.ErrNotExist) {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: persistedErr}
	}
	if !recordExists && persistedExists {
		migratedRecord, migrated, migrationErr := migrateLegacyDarwinCATrustOwnership(certPath)
		if migrationErr != nil {
			return darwinCleanupRequired(persisted, migrationErr)
		}
		if migrated {
			record, recordExists = migratedRecord, true
		}
	}
	if recordExists {
		if !persistedExists || persisted != record.caIdentity() || record.caIdentity() != identity {
			return darwinCleanupRequired(record.caIdentity(), errors.New("macOS CA trust ownership does not match the active certificate and durable identity"))
		}
		if record.Phase != darwinCATrustActive {
			return darwinCleanupRequired(identity, fmt.Errorf("macOS CA trust is in phase %q", record.Phase))
		}
		present, trusted, statusErr := ownedDarwinCATrustStatus(record)
		// Tahoe can hide certificate listings while the login keychain is
		// locked even though Security.framework still validates the recorded
		// anchor. Native trust is the routing postcondition; hidden presence is
		// not proof that the owned certificate disappeared.
		if statusErr != nil || !trusted {
			return darwinCleanupRequired(identity, statusErr,
				fmt.Errorf("owned macOS CA trust is not active: present=%t trusted=%t", present, trusted))
		}
		return nil
	}
	if persistedExists {
		// A legacy identity file does not identify which keychain WCF changed. It is
		// cleanup evidence, but never sufficient authority to adopt or delete a cert.
		return darwinCleanupRequired(persisted, errors.New("macOS CA trust identity exists without store ownership; manual reconciliation is required"))
	}

	installTargets, err := darwinCATrustTargets()
	if err != nil {
		if caTrustOperationErrorCode(err) == caTrustHelperTimeoutCode {
			return err
		}
		return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: err}
	}
	inspectionTargets := append(append([]darwinCATrustStoreTarget(nil), installTargets...),
		darwinCATrustStoreTarget{Store: darwinCATrustSystemStore, Keychain: darwinSystemKeychainPath})
	for _, target := range inspectionTargets {
		present, inspectErr := inspectDarwinCertificatePresence(target, identity)
		if inspectErr != nil {
			if caTrustOperationErrorCode(inspectErr) == caTrustHelperTimeoutCode {
				return inspectErr
			}
			return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: inspectErr}
		}
		if present {
			return &caTrustOperationError{
				Code: caTrustInstallFailedCode,
				Err:  fmt.Errorf("the exact CA certificate already exists in the %s keychain without WCF ownership", target.Store),
			}
		}
	}
	preexistingTrust, trustErr := verifyDarwinCertificateTrust(certPath, inspectionTargets)
	if trustErr != nil {
		if caTrustOperationErrorCode(trustErr) == caTrustHelperTimeoutCode {
			return trustErr
		}
		return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: trustErr}
	}
	if preexistingTrust {
		return &caTrustOperationError{
			Code: caTrustInstallFailedCode,
			Err:  errors.New("macOS already trusts the exact CA certificate without WCF ownership"),
		}
	}
	if err := ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
		return fmt.Errorf("persist CA trust cleanup identity: %w", err)
	}

	var attemptErrs []error
	for _, target := range installTargets {
		record = newDarwinCATrustOwnership(darwinCATrustInstallPending, target.Store, target.Keychain, certificate)
		if err := persistDarwinCATrustOwnership(record); err != nil {
			return darwinCleanupRequired(identity, err)
		}
		if err := persistDarwinCATrustCleanupMarker(identity); err != nil {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}

		args := []string{"add-trusted-cert", "-r", "trustRoot", "-k", target.Keychain, certPath}
		result := executeDarwinSecurityCommand(args...)
		mutationErr := darwinSecurityFailure("add-trusted-cert", result)
		present, presenceErr := inspectDarwinCertificatePresence(target, identity)
		trusted, verificationErr := verifyDarwinCertificateTrust(certPath, []darwinCATrustStoreTarget{target})

		if result.TimedOut || result.Truncated || result.Err != nil || presenceErr != nil || verificationErr != nil || present != trusted {
			return darwinCleanupRequired(identity, mutationErr, presenceErr, verificationErr,
				fmt.Errorf("macOS CA trust installation is ambiguous: store=%s present=%t trusted=%t", target.Store, present, trusted))
		}
		if present && trusted {
			record.Phase = darwinCATrustActive
			if err := persistDarwinCATrustOwnership(record); err != nil {
				return darwinCleanupRequired(identity, mutationErr, err)
			}
			if err := removeDarwinCATrustCleanupMarker(); err != nil {
				return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.Join(mutationErr, err)}
			}
			if mutationErr != nil {
				slog.Warn("ca_trust_install_reconciled", "store", target.Store, "err", mutationErr)
			}
			slog.Info("ca_trust_installed", "store", target.Store, "keychain", target.Keychain, "cert", certPath)
			return nil
		}

		attemptErrs = append(attemptErrs, mutationErr)
		if darwinSecurityApprovalCanceled(result) {
			if clearErr := clearDarwinCATrustEvidence(); clearErr != nil {
				return darwinCleanupRequired(identity, mutationErr, clearErr)
			}
			return &caTrustOperationError{Code: caTrustApprovalCanceledCode, Err: mutationErr}
		}
		if !darwinSecurityConclusiveNoMutation(result) {
			return darwinCleanupRequired(identity, mutationErr,
				fmt.Errorf("macOS add-trusted-cert failed without a conclusive no-mutation result for %s", target.Store))
		}
	}

	if clearErr := clearDarwinCATrustEvidence(); clearErr != nil {
		return darwinCleanupRequired(identity, errors.Join(attemptErrs...), clearErr)
	}
	return &caTrustOperationError{
		Code: caTrustInstallFailedCode,
		Err:  errors.Join(append(attemptErrs, errors.New("macOS completed without trusting the requested CA certificate"))...),
	}
}

// isCATrusted requires durable active ownership, exact keychain presence, and a
// successful native trust evaluation. It never manufactures ownership from a
// matching certificate found in a keychain.
func isCATrusted(certPath string) bool {
	if _, err := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath()); err == nil {
		return false
	} else if !errors.Is(err, os.ErrNotExist) {
		slog.Error("ca_trust_cleanup_marker_invalid", "err", err)
		return false
	}
	record, exists, err := loadDarwinCATrustOwnership()
	if err == nil && !exists {
		var migrated bool
		record, migrated, err = migrateLegacyDarwinCATrustOwnership(certPath)
		exists = migrated
	}
	if err != nil || !exists || record.Phase != darwinCATrustActive {
		if err != nil {
			slog.Error("ca_trust_ownership_invalid", "err", err)
		}
		return false
	}
	identity, err := loadCACertificateIdentity(certPath)
	if err != nil || identity != record.caIdentity() {
		_ = persistDarwinCATrustCleanupMarker(record.caIdentity())
		if err != nil {
			slog.Error("ca_trust_certificate_invalid", "err", err)
		}
		return false
	}
	persisted, err := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if err != nil || persisted != identity {
		_ = persistDarwinCATrustCleanupMarker(record.caIdentity())
		return false
	}
	present, trusted, statusErr := ownedDarwinCATrustStatus(record)
	if statusErr != nil || !trusted {
		_ = persistDarwinCATrustCleanupMarker(record.caIdentity())
		if statusErr != nil {
			slog.Error("ca_trust_check_failed", "err", statusErr)
		}
		return false
	}
	if !present {
		slog.Debug("ca_trust_presence_hidden", "store", record.Store)
	}
	return true
}

func isCATrustCleanupRequired() bool {
	if _, err := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath()); err == nil {
		return true
	} else if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	record, exists, recordErr := loadDarwinCATrustOwnership()
	if recordErr != nil {
		return true
	}
	persisted, persistedErr := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if !exists {
		return persistedErr == nil || !errors.Is(persistedErr, os.ErrNotExist)
	}
	if record.Phase != darwinCATrustActive || persistedErr != nil || persisted != record.caIdentity() {
		return true
	}
	return false
}

func securityOutputContainsFingerprint(output, fingerprint string) bool {
	want := strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(fingerprint)), ":", "")
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(strings.ToUpper(line))
		if len(fields) == 0 {
			continue
		}
		candidate := strings.ReplaceAll(fields[len(fields)-1], ":", "")
		if candidate == want {
			return true
		}
	}
	return false
}

// removeCATrust removes trust settings first and then exactly one certificate
// from the keychain named by WCF's durable ownership record. It never scans and
// deletes matching certificates from other stores.
func removeCATrust(certPath string) error {
	record, exists, recordErr := loadDarwinCATrustOwnership()
	if recordErr != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: recordErr}
	}
	if !exists {
		var migrated bool
		record, migrated, recordErr = migrateLegacyDarwinCATrustOwnership(certPath)
		if recordErr != nil {
			return reconcileUnownedDarwinCATrustEvidence(certPath)
		}
		if !migrated {
			return reconcileUnownedDarwinCATrustEvidence(certPath)
		}
	}
	identity := record.caIdentity()
	persisted, persistedErr := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if persistedErr == nil && persisted != identity {
		return darwinCleanupRequired(identity, errors.New("macOS CA trust ownership and durable identity differ"))
	}
	if persistedErr != nil && !errors.Is(persistedErr, os.ErrNotExist) {
		return darwinCleanupRequired(identity, persistedErr)
	}
	if errors.Is(persistedErr, os.ErrNotExist) {
		if err := persistCATrustIdentity(localCATrustIdentityPath(), identity); err != nil {
			return darwinCleanupRequired(identity, err)
		}
	}
	if marker, markerErr := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath()); markerErr == nil && marker != identity {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.New("macOS CA trust cleanup marker and ownership differ")}
	} else if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: markerErr}
	}

	record.Phase = darwinCATrustRemovePending
	if err := persistDarwinCATrustOwnership(record); err != nil {
		return darwinCleanupRequired(identity, err)
	}
	if err := persistDarwinCATrustCleanupMarker(identity); err != nil {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
	}

	var mutationErrs []error
	mutationAmbiguous := false
	var present, trusted bool
	var presenceErr, verificationErr error
	verificationTargets, targetsErr := darwinVerificationTargetsForRecord(record)
	if targetsErr != nil {
		return darwinCleanupRequired(identity, targetsErr)
	}
	err := withDarwinOwnershipCertificate(record, func(ownedCertPath string) error {
		removeArgs := []string{"remove-trusted-cert"}
		if record.Store == darwinCATrustSystemStore {
			removeArgs = append(removeArgs, "-d")
		}
		removeArgs = append(removeArgs, ownedCertPath)
		removeResult := executeDarwinSecurityCommand(removeArgs...)
		mutationAmbiguous = mutationAmbiguous || removeResult.TimedOut || removeResult.Truncated || removeResult.Err != nil
		if removeErr := darwinSecurityFailure("remove-trusted-cert", removeResult); removeErr != nil {
			mutationErrs = append(mutationErrs, removeErr)
		}

		deleteResult := executeDarwinSecurityCommand(
			"delete-certificate", "-Z", identity.SHA256, record.Keychain,
		)
		mutationAmbiguous = mutationAmbiguous || deleteResult.TimedOut || deleteResult.Truncated || deleteResult.Err != nil
		if deleteErr := darwinSecurityFailure("delete-certificate", deleteResult); deleteErr != nil {
			mutationErrs = append(mutationErrs, deleteErr)
		}

		present, presenceErr = inspectDarwinCertificatePresence(darwinStoreTarget(record), identity)
		trusted, verificationErr = verifyDarwinCertificateTrust(ownedCertPath, verificationTargets)
		return nil
	})
	if err != nil {
		return darwinCleanupRequired(identity, errors.Join(mutationErrs...), err)
	}
	if mutationAmbiguous || presenceErr != nil || verificationErr != nil || present || trusted {
		return darwinCleanupRequired(identity, errors.Join(mutationErrs...), presenceErr, verificationErr,
			fmt.Errorf("macOS CA trust removal is incomplete: present=%t trusted=%t", present, trusted))
	}
	if clearErr := clearDarwinCATrustEvidence(); clearErr != nil {
		return darwinCleanupRequired(identity, errors.Join(mutationErrs...), clearErr)
	}
	if mutationErr := errors.Join(mutationErrs...); mutationErr != nil {
		slog.Warn("ca_trust_remove_reconciled", "err", mutationErr)
	}
	slog.Info("ca_trust_removed", "store", record.Store, "keychain", record.Keychain)
	return nil
}

// reconcileUnownedDarwinCATrustEvidence clears only local stale evidence when
// native inspection conclusively proves the exact certificate absent and
// untrusted. Without a store-bearing ownership record it never deletes a
// certificate or trust setting.
func reconcileUnownedDarwinCATrustEvidence(certPath string) error {
	persisted, persistedErr := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	marker, markerErr := loadPersistedCATrustIdentity(localCATrustCleanupMarkerPath())
	if errors.Is(persistedErr, os.ErrNotExist) && errors.Is(markerErr, os.ErrNotExist) {
		return nil
	}
	if persistedErr != nil && !errors.Is(persistedErr, os.ErrNotExist) {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: persistedErr}
	}
	if markerErr != nil && !errors.Is(markerErr, os.ErrNotExist) {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: markerErr}
	}
	identity := persisted
	if errors.Is(persistedErr, os.ErrNotExist) {
		identity = marker
	}
	if markerErr == nil && persistedErr == nil && marker != persisted {
		return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.New("unowned macOS CA trust evidence identifies different certificates")}
	}
	certIdentity, certErr := loadCACertificateIdentity(certPath)
	if certErr != nil || certIdentity != identity {
		return darwinCleanupRequired(identity, certErr, errors.New("cannot reconcile unowned macOS CA trust without the exact local certificate"))
	}
	targets, err := darwinCATrustInspectionTargets()
	if err != nil {
		return darwinCleanupRequired(identity, err)
	}
	for _, target := range targets {
		present, inspectErr := inspectDarwinCertificatePresence(target, identity)
		if inspectErr != nil {
			return darwinCleanupRequired(identity, inspectErr)
		}
		if present {
			return darwinCleanupRequired(identity, fmt.Errorf("the exact CA certificate is present in %s without store ownership; refusing deletion", target.Store))
		}
	}
	trusted, trustErr := verifyDarwinCertificateTrust(certPath, targets)
	if trustErr != nil {
		return darwinCleanupRequired(identity, trustErr)
	}
	if trusted {
		return darwinCleanupRequired(identity, errors.New("the exact CA certificate remains trusted without store ownership; refusing deletion"))
	}
	if err := errors.Join(removeDarwinCATrustCleanupMarker(), removePersistedCATrustIdentity(localCATrustIdentityPath())); err != nil {
		return darwinCleanupRequired(identity, err)
	}
	return nil
}
