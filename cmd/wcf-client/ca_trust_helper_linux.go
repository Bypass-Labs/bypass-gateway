//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	linuxCATrustRequestSchemaVersion = 1
	maxLinuxCATrustRequestBytes      = 8 * 1024
	linuxCATrustMutationTimeout      = 30 * time.Second

	linuxCATrustCanceledExitCode  = 20
	linuxCATrustTimeoutExitCode   = 21
	linuxCATrustInstallFailedCode = 22
	linuxCATrustUncertainExitCode = 23
)

var (
	errLinuxCATrustApprovalCanceled = errors.New("Linux administrator approval was canceled")
	errLinuxCATrustHelperTimeout    = errors.New("Linux did not complete CA trust setup in time")

	linuxCurrentUID             = os.Getuid
	linuxEffectiveUID           = os.Geteuid
	linuxOwnerHomeForUID        = lookupLinuxOwnerHome
	linuxExecutablePath         = os.Executable
	linuxRunPrivilegedCommand   = runLinuxPrivilegedCommand
	linuxValidateRootExecutable = validateLinuxRootCommand
	linuxHelperInvokerUID       = currentLinuxHelperInvokerUID
)

type linuxCATrustRequestIdentity struct {
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

type linuxCATrustRequest struct {
	SchemaVersion int                         `json:"schema_version"`
	Action        string                      `json:"action"`
	OwnerUID      int                         `json:"owner_uid"`
	StateDir      string                      `json:"state_dir"`
	Backend       string                      `json:"backend"`
	Identity      linuxCATrustRequestIdentity `json:"identity"`
}

func (request linuxCATrustRequest) caIdentity() caCertificateIdentity {
	return caCertificateIdentity{SHA1: request.Identity.SHA1, SHA256: request.Identity.SHA256}
}

// runLinuxCATrustHelperMode is the only elevated Linux entry point. main must
// dispatch it before logging or configDir evaluation so an elevated process
// cannot create state in root's profile before the requested owner is checked.
func runLinuxCATrustHelperMode(encodedRequest string) error {
	request, err := decodeLinuxCATrustRequest(encodedRequest)
	if err != nil {
		return err
	}
	if linuxEffectiveUID() != 0 {
		return errors.New("Linux CA trust mutation requires a root helper")
	}
	executable, err := linuxExecutablePath()
	if err != nil {
		return fmt.Errorf("resolve elevated WCF executable: %w", err)
	}
	if err := linuxValidateRootExecutable(executable); err != nil {
		return fmt.Errorf("validate elevated WCF executable: %w", err)
	}
	if err := validateElevatedLinuxCATrustRequest(request); err != nil {
		return err
	}
	switch request.Action {
	case linuxCATrustOperationInstall:
		return installLinuxSystemTrust(request)
	case linuxCATrustOperationRemove:
		return removeLinuxSystemTrust(request)
	default:
		panic("validated Linux CA trust action was not handled")
	}
}

func linuxCATrustProcessExitCode(err error) int {
	switch caTrustOperationErrorCode(err) {
	case caTrustApprovalCanceledCode:
		return linuxCATrustCanceledExitCode
	case caTrustHelperTimeoutCode:
		return linuxCATrustTimeoutExitCode
	case caTrustInstallFailedCode:
		return linuxCATrustInstallFailedCode
	case caTrustCleanupRequiredCode:
		return linuxCATrustUncertainExitCode
	default:
		return 1
	}
}

func invokeLinuxCATrustHelper(action, stateDir string, identity caCertificateIdentity) error {
	encodedRequest, err := buildEncodedLinuxCATrustRequest(action, stateDir, identity)
	if err != nil {
		return err
	}
	if linuxEffectiveUID() == 0 {
		err := runLinuxCATrustHelperMode(encodedRequest)
		if err != nil && caTrustOperationErrorCode(err) == "" {
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: err}
		}
		return err
	}

	executable, err := linuxExecutablePath()
	if err != nil {
		return fmt.Errorf("resolve WCF executable: %w", err)
	}
	executable, err = filepath.Abs(filepath.Clean(executable))
	if err != nil {
		return fmt.Errorf("resolve WCF executable: %w", err)
	}
	if err := linuxValidateRootExecutable(executable); err != nil {
		return fmt.Errorf("WCF executable is not safe for Linux elevation: %w", err)
	}
	pkexec, err := linuxTrustLookPath("pkexec")
	if err != nil || pkexec == "" {
		return errors.Join(err, errors.New("pkexec is required to install the Linux CA trust anchor"))
	}
	if !filepath.IsAbs(pkexec) {
		return errors.New("pkexec resolved to a non-absolute path")
	}
	if err := validateLinuxRootCommand(pkexec); err != nil {
		return fmt.Errorf("validate pkexec: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), linuxCATrustMutationTimeout)
	defer cancel()
	err = linuxRunPrivilegedCommand(ctx, pkexec, executable, "--linux-ca-trust-helper="+encodedRequest)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &caTrustOperationError{
			Code: caTrustHelperTimeoutCode,
			Err:  fmt.Errorf("%w; the system trust state must be reconciled before routing", errLinuxCATrustHelperTimeout),
		}
	}
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		switch exitErr.ExitCode() {
		case 126, 127, linuxCATrustCanceledExitCode:
			return &caTrustOperationError{Code: caTrustApprovalCanceledCode, Err: errLinuxCATrustApprovalCanceled}
		case linuxCATrustTimeoutExitCode:
			return &caTrustOperationError{Code: caTrustHelperTimeoutCode, Err: errLinuxCATrustHelperTimeout}
		case linuxCATrustInstallFailedCode:
			return &caTrustOperationError{Code: caTrustInstallFailedCode, Err: errors.New("elevated Linux CA trust installation failed")}
		case linuxCATrustUncertainExitCode:
			return &caTrustOperationError{Code: caTrustCleanupRequiredCode, Err: errors.New("elevated Linux CA trust state requires cleanup")}
		}
	}
	// The child may have been terminated after mutating its protected anchor.
	// Unknown helper failures are therefore cleanup-required, not benign errors.
	return &caTrustOperationError{
		Code: caTrustCleanupRequiredCode,
		Err:  fmt.Errorf("elevated Linux CA trust helper failed: %w", err),
	}
}

func buildEncodedLinuxCATrustRequest(action, stateDir string, identity caCertificateIdentity) (string, error) {
	stateDir, err := filepath.Abs(filepath.Clean(stateDir))
	if err != nil {
		return "", fmt.Errorf("resolve Linux WCF state directory: %w", err)
	}
	backendID := ""
	record, recordExists, err := loadLinuxCATrustOwnership()
	if err != nil {
		return "", err
	}
	if recordExists {
		backendID = record.Backend
	} else {
		backend, detectErr := detectLinuxTrustBackendForIdentity(identity)
		if detectErr != nil {
			return "", detectErr
		}
		backendID = backend.ID
	}
	request := linuxCATrustRequest{
		SchemaVersion: linuxCATrustRequestSchemaVersion,
		Action:        action,
		OwnerUID:      linuxCurrentUID(),
		StateDir:      stateDir,
		Backend:       backendID,
		Identity: linuxCATrustRequestIdentity{
			SHA1:   identity.SHA1,
			SHA256: identity.SHA256,
		},
	}
	if err := validateLinuxCATrustRequest(request); err != nil {
		return "", err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return "", err
	}
	if len(payload) > maxLinuxCATrustRequestBytes {
		return "", errors.New("Linux CA trust request is too large")
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func decodeLinuxCATrustRequest(encodedRequest string) (linuxCATrustRequest, error) {
	if encodedRequest == "" || len(encodedRequest) > base64.RawURLEncoding.EncodedLen(maxLinuxCATrustRequestBytes) {
		return linuxCATrustRequest{}, errors.New("invalid Linux CA trust request size")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedRequest)
	if err != nil || len(payload) > maxLinuxCATrustRequestBytes {
		return linuxCATrustRequest{}, errors.Join(err, errors.New("invalid Linux CA trust request encoding"))
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request linuxCATrustRequest
	if err := decoder.Decode(&request); err != nil {
		return linuxCATrustRequest{}, fmt.Errorf("decode Linux CA trust request: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return linuxCATrustRequest{}, fmt.Errorf("decode Linux CA trust request: %w", err)
	}
	if err := validateLinuxCATrustRequest(request); err != nil {
		return linuxCATrustRequest{}, err
	}
	return request, nil
}

func validateLinuxCATrustRequest(request linuxCATrustRequest) error {
	if request.SchemaVersion != linuxCATrustRequestSchemaVersion {
		return errors.New("unsupported Linux CA trust request schema")
	}
	if request.Action != linuxCATrustOperationInstall && request.Action != linuxCATrustOperationRemove {
		return errors.New("unsupported Linux CA trust action")
	}
	if request.OwnerUID < 0 {
		return errors.New("invalid Linux CA trust owner UID")
	}
	if request.StateDir == "" || len(request.StateDir) > 4096 || strings.IndexByte(request.StateDir, 0) >= 0 ||
		!filepath.IsAbs(request.StateDir) || filepath.Clean(request.StateDir) != request.StateDir {
		return errors.New("invalid Linux CA trust state directory")
	}
	if _, err := linuxTrustBackendDefinition(request.Backend); err != nil {
		return err
	}
	return validateCACertificateIdentity(request.caIdentity())
}

func validateElevatedLinuxCATrustRequest(request linuxCATrustRequest) error {
	if err := validateLinuxCATrustRequest(request); err != nil {
		return err
	}
	invokerUID, err := linuxHelperInvokerUID()
	if err != nil {
		return err
	}
	if invokerUID != request.OwnerUID {
		return errors.New("Linux CA trust request owner does not match the pkexec caller")
	}
	if err := validateLinuxStateDirOwner(request.StateDir, request.OwnerUID, request.Action == linuxCATrustOperationInstall); err != nil {
		return err
	}
	if _, err := linuxTrustBackendByID(request.Backend); err != nil {
		return err
	}

	record, recordExists, err := loadLinuxCATrustOwnership()
	if err != nil {
		return err
	}
	if recordExists && (record.OwnerUID != request.OwnerUID || record.StateDir != request.StateDir || record.Backend != request.Backend) {
		return errors.New("Linux CA trust belongs to a different WCF owner or backend")
	}

	identity := request.caIdentity()
	switch request.Action {
	case linuxCATrustOperationInstall:
		ca, err := loadExistingLinuxCA(request.StateDir)
		if err != nil {
			return fmt.Errorf("load owner-validated active Linux CA pair: %w", err)
		}
		if caIdentityForCertificate(ca.caCert) != identity {
			return errors.New("Linux CA trust request does not match the active certificate")
		}
		persisted, err := loadPersistedCATrustIdentity(filepath.Join(request.StateDir, caTrustIdentityFileName))
		if err != nil || persisted != identity {
			return errors.Join(err, errors.New("Linux CA trust request lacks matching local cleanup evidence"))
		}
	case linuxCATrustOperationRemove:
		if !recordExists {
			backend, err := linuxTrustBackendDefinition(request.Backend)
			if err != nil {
				return err
			}
			targetExists, err := linuxBackendCATrustRemovalTarget(backend, identity)
			if err != nil || !targetExists {
				return errors.Join(err, errors.New("Linux CA trust recovery does not match exact recoverable WCF trust state"))
			}
			hasExactEvidence := false
			persisted, persistedErr := loadPersistedCATrustIdentity(filepath.Join(request.StateDir, caTrustIdentityFileName))
			if persistedErr == nil && persisted == identity {
				hasExactEvidence = true
			} else if persistedErr != nil && !errors.Is(persistedErr, os.ErrNotExist) {
				return persistedErr
			}
			activeCA, activeErr := loadExistingLinuxCA(request.StateDir)
			if activeErr == nil && caIdentityForCertificate(activeCA.caCert) == identity {
				hasExactEvidence = true
			} else if activeErr != nil && !errors.Is(activeErr, os.ErrNotExist) && !hasExactEvidence {
				return activeErr
			}
			if !hasExactEvidence {
				return errors.New("Linux CA trust recovery lacks exact local cleanup evidence")
			}
			break
		}
		if record.caIdentity() != identity {
			backend, err := linuxTrustBackendDefinition(request.Backend)
			if err != nil {
				return err
			}
			anchorIdentity, exists, err := linuxAnchorIdentity(backend)
			if err != nil || !exists || anchorIdentity != identity {
				return errors.Join(err, errors.New("Linux CA trust removal does not match the owned anchor"))
			}
			persisted, err := loadPersistedCATrustIdentity(filepath.Join(request.StateDir, caTrustIdentityFileName))
			if err != nil || persisted != identity {
				return errors.Join(err, errors.New("Linux CA trust rotation cleanup lacks exact local evidence"))
			}
		}
	}
	return nil
}

func validateLinuxStateDirOwner(stateDir string, ownerUID int, requireCA bool) error {
	home, err := linuxOwnerHomeForUID(ownerUID)
	if err != nil {
		return fmt.Errorf("resolve Linux CA trust owner: %w", err)
	}
	home, err = filepath.Abs(filepath.Clean(home))
	if err != nil {
		return fmt.Errorf("resolve Linux CA trust owner home: %w", err)
	}
	if stateDir != filepath.Join(home, ".wcf") {
		return errors.New("Linux CA trust state directory is outside the owner's canonical home")
	}
	if err := validateLinuxOwnedDirectory(home, ownerUID, false); err != nil {
		return fmt.Errorf("validate Linux owner home: %w", err)
	}
	if err := validateLinuxOwnedDirectory(stateDir, ownerUID, true); err != nil {
		return fmt.Errorf("validate Linux WCF state directory: %w", err)
	}
	caDir := filepath.Join(stateDir, "ca")
	if requireCA {
		if err := validateLinuxOwnedDirectory(caDir, ownerUID, true); err != nil {
			return fmt.Errorf("validate Linux CA directory: %w", err)
		}
		if err := validateLinuxOwnedRegularFile(filepath.Join(caDir, "wfca.crt"), ownerUID, false); err != nil {
			return fmt.Errorf("validate Linux CA certificate owner: %w", err)
		}
		if err := validateLinuxOwnedRegularFile(filepath.Join(caDir, "wfca.key"), ownerUID, true); err != nil {
			return fmt.Errorf("validate Linux CA private key owner: %w", err)
		}
		identityPath := filepath.Join(stateDir, caTrustIdentityFileName)
		if err := validateLinuxOwnedRegularFile(identityPath, ownerUID, true); err != nil {
			return fmt.Errorf("validate Linux CA cleanup identity owner: %w", err)
		}
	}
	return nil
}

func validateLinuxOwnedDirectory(path string, ownerUID int, requirePrivate bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return errors.New("path is not a real directory")
	}
	if err := validateLinuxFileOwner(info, ownerUID); err != nil {
		return err
	}
	if requirePrivate && info.Mode().Perm()&0o022 != 0 {
		return errors.New("directory is writable by another user")
	}
	return nil
}

func validateLinuxOwnedRegularFile(path string, ownerUID int, private bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("path is not a regular file")
	}
	if err := validateLinuxFileOwner(info, ownerUID); err != nil {
		return err
	}
	if info.Mode().Perm()&0o022 != 0 || private && info.Mode().Perm()&0o077 != 0 {
		return errors.New("file permissions permit another user to modify or read protected state")
	}
	return nil
}

func validateLinuxFileOwner(info os.FileInfo, ownerUID int) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("Linux file ownership metadata is unavailable")
	}
	if int(stat.Uid) != ownerUID {
		return fmt.Errorf("path is owned by UID %d, not UID %d", stat.Uid, ownerUID)
	}
	return nil
}

func lookupLinuxOwnerHome(uid int) (string, error) {
	owner, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	if owner.HomeDir == "" {
		return "", errors.New("Linux owner has no home directory")
	}
	return owner.HomeDir, nil
}

func currentLinuxHelperInvokerUID() (int, error) {
	if raw := strings.TrimSpace(os.Getenv("PKEXEC_UID")); raw != "" {
		uid, err := strconv.Atoi(raw)
		if err != nil || uid < 0 || strconv.Itoa(uid) != raw {
			return 0, errors.New("pkexec supplied an invalid caller UID")
		}
		return uid, nil
	}
	uid := linuxCurrentUID()
	if uid != 0 {
		return uid, nil
	}
	// A direct root invocation may mutate only root's canonical WCF state.
	return 0, nil
}

func validateLinuxRootCommand(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("privileged executable path is not absolute")
	}
	// Tests redirect all system mutations to an isolated root and inject the
	// command runner. Production alone enforces kernel ownership metadata.
	if linuxTrustSystemRoot != "/" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return errors.New("privileged executable is not a real executable file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
		return errors.New("privileged executable is not protected by root ownership")
	}
	return nil
}

func runLinuxPrivilegedCommand(ctx context.Context, name string, args ...string) error {
	output, err := runLinuxCommandProcessGroup(ctx, name, args...)
	if err == nil {
		return nil
	}
	if message := strings.TrimSpace(string(output)); message != "" {
		return fmt.Errorf("%s: %s: %w", filepath.Base(name), message, err)
	}
	return err
}

// runLinuxCommandProcessGroup gives every privileged trust mutation a bounded
// process tree. Killing only the direct shell or pkexec process can leave an
// update-ca-trust child running after rollback, allowing it to republish stale
// trust state. A dedicated process group lets the caller kill the complete
// tree and Wait guarantees that no descendant still owns the command pipes.
func runLinuxCommandProcessGroup(ctx context.Context, name string, args ...string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	command := exec.Command(name, args...)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	output := &linuxBoundedCommandOutput{limit: linuxCATrustCommandOutputBytes}
	command.Stdout = output
	command.Stderr = output
	if err := command.Start(); err != nil {
		return output.Bytes(), err
	}

	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	select {
	case err := <-done:
		return output.Bytes(), err
	case <-ctx.Done():
		// Prefer a completed result if Wait won the race with cancellation.
		select {
		case err := <-done:
			return output.Bytes(), err
		default:
		}
		killErr := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
		if errors.Is(killErr, syscall.ESRCH) {
			killErr = nil
		}
		waitErr := <-done
		if killErr != nil {
			return output.Bytes(), errors.Join(ctx.Err(), fmt.Errorf("kill Linux trust command process group: %w", killErr), waitErr)
		}
		return output.Bytes(), errors.Join(ctx.Err(), waitErr)
	}
}

type linuxBoundedCommandOutput struct {
	buffer bytes.Buffer
	limit  int
}

func (output *linuxBoundedCommandOutput) Write(payload []byte) (int, error) {
	written := len(payload)
	remaining := output.limit - output.buffer.Len()
	if remaining > len(payload) {
		remaining = len(payload)
	}
	if remaining > 0 {
		_, _ = output.buffer.Write(payload[:remaining])
	}
	// Report the full write so a verbose root-owned utility is drained instead
	// of failing or blocking once diagnostic capture reaches its bound.
	return written, nil
}

func (output *linuxBoundedCommandOutput) Bytes() []byte {
	return append([]byte(nil), output.buffer.Bytes()...)
}
