//go:build windows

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
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsCATrustActionInstall         = "install"
	windowsCATrustActionRemove          = "remove"
	windowsCATrustActionRemovePersisted = "remove-persisted"
	windowsCATrustActionRemoveLegacy    = "remove-legacy"

	windowsCATrustRequestSchemaVersion = 1
	maxWindowsCATrustRequestBytes      = 8 * 1024
	windowsCATrustMutationTimeout      = 20 * time.Second

	windowsCATrustCanceledExitCode  = 20
	windowsCATrustTimeoutExitCode   = 21
	windowsCATrustChildFailedCode   = 22
	windowsCATrustUncertainExitCode = 23

	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	seeMaskFlagNoUI       = 0x00000400
	swHide                = 0
)

var (
	errWindowsCATrustApprovalCanceled = errors.New("Windows administrator approval was canceled")
	errWindowsCATrustHelperTimeout    = errors.New("Windows did not complete CA trust setup in time")
	errWindowsCATrustChildFailed      = errors.New("Windows CA trust helper completed with an error")
	errWindowsCATrustCleanupUncertain = errors.New("Windows CA trust helper could not be confirmed stopped")
	shellExecuteExW                   = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")
)

type windowsCATrustRequestIdentity struct {
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

type windowsCATrustRequest struct {
	SchemaVersion int                             `json:"schema_version"`
	Action        string                          `json:"action"`
	OwnerSID      string                          `json:"owner_sid"`
	StateDir      string                          `json:"state_dir"`
	Identities    []windowsCATrustRequestIdentity `json:"identities"`
}

type shellExecuteInfo struct {
	Size       uint32
	Mask       uint32
	Window     windows.Handle
	Verb       *uint16
	File       *uint16
	Parameters *uint16
	Directory  *uint16
	Show       int32
	Instance   windows.Handle
	IDList     uintptr
	Class      *uint16
	ClassKey   windows.Handle
	HotKey     uint32
	Icon       windows.Handle
	Process    windows.Handle
}

func runWindowsCATrustHelperMode(encodedRequest string) error {
	request, err := decodeWindowsCATrustRequest(encodedRequest)
	if err != nil {
		return err
	}
	if request.Action == windowsCATrustActionRemoveLegacy {
		if err := validateWindowsCATrustRequestForOwner(request); err != nil {
			return err
		}
		for _, identity := range request.caIdentities() {
			if err := deleteCAIdentityFromCurrentUserRegistryRoot(identity); err != nil {
				return err
			}
		}
		return nil
	}

	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("Windows CA trust mutation requires an elevated helper")
	}
	if err := validateElevatedWindowsCATrustRequest(request); err != nil {
		return err
	}

	switch request.Action {
	case windowsCATrustActionInstall:
		ca, err := loadExistingCA(request.StateDir)
		if err != nil {
			return fmt.Errorf("load active CA pair: %w", err)
		}
		identity := request.caIdentities()[0]
		wasPresent, err := isCAIdentityInMachineRoot(identity)
		if err != nil {
			return fmt.Errorf("inspect machine CA trust before installation: %w", err)
		}
		if err := installCAIdentityInMachineRoot(ca.caCert, identity); err != nil {
			return err
		}
		if err := persistWindowsMachineCATrustRecord(request); err != nil {
			if !wasPresent {
				err = errors.Join(err, deleteCAIdentityFromMachineRoot(identity))
			}
			return fmt.Errorf("persist administrator-protected CA trust ownership: %w", err)
		}
		return nil
	case windowsCATrustActionRemovePersisted, windowsCATrustActionRemove:
		for _, identity := range request.caIdentities() {
			if err := deleteCAIdentityFromMachineRoot(identity); err != nil {
				return err
			}
			if present, err := isCAIdentityInMachineRoot(identity); err != nil || present {
				return errors.Join(err, fmt.Errorf("LocalMachine root %s remained after deletion", identity.SHA256))
			}
		}
		return deleteWindowsMachineCATrustRecord(request)
	default:
		panic("validated Windows CA trust action was not handled")
	}
}

func runWindowsCATrustLauncherMode(encodedRequest string) error {
	request, err := decodeWindowsCATrustRequest(encodedRequest)
	if err != nil {
		return err
	}
	if request.Action == windowsCATrustActionRemoveLegacy {
		return fmt.Errorf("legacy current-user trust cleanup cannot request elevation")
	}
	if err := validateWindowsCATrustRequestForOwner(request); err != nil {
		return err
	}
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if elevated {
		return runWindowsCATrustChild(encodedRequest)
	}
	return runElevatedWindowsCATrustChild(encodedRequest)
}

func windowsCATrustProcessExitCode(err error) int {
	switch {
	case errors.Is(err, errWindowsCATrustApprovalCanceled):
		return windowsCATrustCanceledExitCode
	case errors.Is(err, errWindowsCATrustCleanupUncertain):
		return windowsCATrustUncertainExitCode
	case errors.Is(err, errWindowsCATrustHelperTimeout):
		return windowsCATrustTimeoutExitCode
	case errors.Is(err, errWindowsCATrustChildFailed):
		return windowsCATrustChildFailedCode
	default:
		return 1
	}
}

func invokeWindowsCATrustHelper(action string) error {
	encodedRequest, err := buildEncodedWindowsCATrustRequest(action)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve WCF executable: %w", err)
	}
	cmd := exec.Command(executable, "--windows-ca-trust-launcher="+encodedRequest)
	cmd.Dir = filepath.Dir(executable)
	hideConsole(cmd)
	err = cmd.Run()
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		switch exitErr.ExitCode() {
		case windowsCATrustCanceledExitCode:
			return &caTrustOperationError{
				Code: caTrustApprovalCanceledCode,
				Err:  fmt.Errorf("%w; routing remains disabled", errWindowsCATrustApprovalCanceled),
			}
		case windowsCATrustTimeoutExitCode:
			return &caTrustOperationError{
				Code: caTrustHelperTimeoutCode,
				Err:  fmt.Errorf("%w; routing remains disabled", errWindowsCATrustHelperTimeout),
			}
		case windowsCATrustChildFailedCode:
			return fmt.Errorf("%w: elevated Windows CA trust mutation failed", errWindowsCATrustChildFailed)
		case windowsCATrustUncertainExitCode:
			return &caTrustOperationError{
				Code: caTrustCleanupRequiredCode,
				Err:  fmt.Errorf("%w; routing remains disabled", errWindowsCATrustCleanupUncertain),
			}
		}
	}
	return fmt.Errorf("elevated Windows CA trust helper failed: %w", err)
}

func invokeWindowsLegacyCATrustCleanup() error {
	encodedRequest, err := buildEncodedWindowsCATrustRequest(windowsCATrustActionRemoveLegacy)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve WCF executable: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), windowsCATrustMutationTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "--windows-ca-trust-helper="+encodedRequest)
	cmd.Dir = filepath.Dir(executable)
	hideConsole(cmd)
	err = cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &caTrustOperationError{Code: caTrustHelperTimeoutCode, Err: errWindowsCATrustHelperTimeout}
	}
	if err != nil {
		return fmt.Errorf("legacy current-user CA trust cleanup failed: %w", err)
	}
	return nil
}

func runWindowsCATrustChild(encodedRequest string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve WCF executable: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), windowsCATrustMutationTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "--windows-ca-trust-helper="+encodedRequest)
	cmd.Dir = filepath.Dir(executable)
	hideConsole(cmd)
	err = cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w while updating Windows trust", errWindowsCATrustHelperTimeout)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errWindowsCATrustChildFailed, err)
	}
	return nil
}

func runElevatedWindowsCATrustChild(encodedRequest string) error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve WCF executable: %w", err)
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return err
	}
	parameters, err := windows.UTF16PtrFromString("--windows-ca-trust-helper=" + encodedRequest)
	if err != nil {
		return err
	}
	directory, err := windows.UTF16PtrFromString(filepath.Dir(executable))
	if err != nil {
		return err
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	coErr := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED)
	if coErr == nil || errors.Is(coErr, syscall.Errno(uintptr(windows.S_FALSE))) {
		defer windows.CoUninitialize()
	} else if !errors.Is(coErr, syscall.Errno(uintptr(windows.RPC_E_CHANGED_MODE))) {
		return fmt.Errorf("initialize Windows elevation thread: %w", coErr)
	}

	info := shellExecuteInfo{
		Size:       uint32(unsafe.Sizeof(shellExecuteInfo{})),
		Mask:       seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskFlagNoUI,
		Verb:       verb,
		File:       file,
		Parameters: parameters,
		Directory:  directory,
		Show:       swHide,
	}
	result, _, callErr := shellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(verb)
	runtime.KeepAlive(file)
	runtime.KeepAlive(parameters)
	runtime.KeepAlive(directory)
	if result == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return fmt.Errorf("%w: %v", errWindowsCATrustApprovalCanceled, callErr)
		}
		if callErr == syscall.Errno(0) {
			callErr = windows.ERROR_GEN_FAILURE
		}
		return fmt.Errorf("start elevated Windows CA trust helper: %w", callErr)
	}
	if info.Process == 0 {
		return fmt.Errorf("elevated Windows CA trust helper returned no process handle")
	}
	defer windows.CloseHandle(info.Process)

	event, err := windows.WaitForSingleObject(info.Process, uint32(windowsCATrustMutationTimeout/time.Millisecond))
	if err != nil {
		return terminateWindowsCATrustChild(info.Process, fmt.Errorf("wait for elevated Windows CA trust helper: %w", err))
	}
	if event == uint32(windows.WAIT_TIMEOUT) {
		return terminateWindowsCATrustChild(info.Process, nil)
	}
	if event != windows.WAIT_OBJECT_0 {
		return terminateWindowsCATrustChild(info.Process,
			fmt.Errorf("wait for elevated Windows CA trust helper returned state %d", event))
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(info.Process, &exitCode); err != nil {
		return fmt.Errorf("%w: read elevated helper result: %v", errWindowsCATrustChildFailed, err)
	}
	if exitCode != 0 {
		return fmt.Errorf("%w with code %d", errWindowsCATrustChildFailed, exitCode)
	}
	return nil
}

func terminateWindowsCATrustChild(process windows.Handle, cause error) error {
	terminateErr := windows.TerminateProcess(process, windowsCATrustTimeoutExitCode)
	stoppedEvent, stoppedErr := windows.WaitForSingleObject(process, 5_000)
	if stoppedErr != nil || stoppedEvent != windows.WAIT_OBJECT_0 {
		return errors.Join(
			errWindowsCATrustCleanupUncertain,
			errWindowsCATrustHelperTimeout,
			cause,
			terminateErr,
			fmt.Errorf("confirm elevated helper stopped: state=%d err=%v", stoppedEvent, stoppedErr),
		)
	}
	return errors.Join(errWindowsCATrustHelperTimeout, cause)
}

func buildEncodedWindowsCATrustRequest(action string) (string, error) {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return "", err
	}
	ownerSID, err := currentWindowsUserSID()
	if err != nil {
		return "", err
	}
	stateDir, err := filepath.Abs(filepath.Clean(configDir()))
	if err != nil {
		return "", fmt.Errorf("resolve WCF state directory: %w", err)
	}
	identities, err := authorizedWindowsCATrustIdentities(action, stateDir)
	if err != nil {
		return "", err
	}
	request := windowsCATrustRequest{
		SchemaVersion: windowsCATrustRequestSchemaVersion,
		Action:        action,
		OwnerSID:      ownerSID,
		StateDir:      stateDir,
		Identities:    requestIdentities(identities),
	}
	if err := validateWindowsCATrustRequest(request); err != nil {
		return "", err
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return "", fmt.Errorf("encode Windows CA trust request: %w", err)
	}
	if len(payload) > maxWindowsCATrustRequestBytes {
		return "", fmt.Errorf("Windows CA trust request exceeds %d bytes", maxWindowsCATrustRequestBytes)
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func decodeWindowsCATrustRequest(encoded string) (windowsCATrustRequest, error) {
	if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(maxWindowsCATrustRequestBytes) {
		return windowsCATrustRequest{}, fmt.Errorf("Windows CA trust request size is invalid")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(payload) > maxWindowsCATrustRequestBytes {
		return windowsCATrustRequest{}, fmt.Errorf("decode Windows CA trust request")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var request windowsCATrustRequest
	if err := decoder.Decode(&request); err != nil {
		return windowsCATrustRequest{}, fmt.Errorf("decode Windows CA trust request: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return windowsCATrustRequest{}, fmt.Errorf("decode Windows CA trust request: %w", err)
	}
	if err := validateWindowsCATrustRequest(request); err != nil {
		return windowsCATrustRequest{}, err
	}
	return request, nil
}

func validateWindowsCATrustRequest(request windowsCATrustRequest) error {
	if request.SchemaVersion != windowsCATrustRequestSchemaVersion {
		return fmt.Errorf("unsupported Windows CA trust request schema")
	}
	if err := validateWindowsCATrustAction(request.Action); err != nil {
		return err
	}
	if len(request.OwnerSID) == 0 || len(request.OwnerSID) > 184 {
		return fmt.Errorf("Windows CA trust owner SID is invalid")
	}
	if _, err := windows.StringToSid(request.OwnerSID); err != nil {
		return fmt.Errorf("Windows CA trust owner SID is invalid: %w", err)
	}
	if len(request.StateDir) == 0 || len(request.StateDir) > 1024 || !filepath.IsAbs(request.StateDir) {
		return fmt.Errorf("Windows CA trust state directory is invalid")
	}
	if filepath.Clean(request.StateDir) != request.StateDir {
		return fmt.Errorf("Windows CA trust state directory is not canonical")
	}
	if len(request.Identities) == 0 || len(request.Identities) > 3 {
		return fmt.Errorf("Windows CA trust request identity count is invalid")
	}
	seen := make(map[caCertificateIdentity]struct{}, len(request.Identities))
	for _, identity := range request.caIdentities() {
		if err := validateCACertificateIdentity(identity); err != nil {
			return err
		}
		if _, exists := seen[identity]; exists {
			return fmt.Errorf("Windows CA trust request contains duplicate identities")
		}
		seen[identity] = struct{}{}
	}
	if (request.Action == windowsCATrustActionInstall || request.Action == windowsCATrustActionRemovePersisted) && len(request.Identities) != 1 {
		return fmt.Errorf("Windows CA trust action requires exactly one identity")
	}
	return nil
}

func validateWindowsCATrustRequestForOwner(request windowsCATrustRequest) error {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return err
	}
	actualSID, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	if !strings.EqualFold(actualSID, request.OwnerSID) {
		return fmt.Errorf("Windows CA trust request does not belong to the current WCF owner")
	}
	actualStateDir, err := filepath.Abs(filepath.Clean(configDir()))
	if err != nil {
		return err
	}
	if !strings.EqualFold(actualStateDir, request.StateDir) {
		return fmt.Errorf("Windows CA trust request does not belong to the current WCF profile")
	}
	if request.Action == windowsCATrustActionRemove || request.Action == windowsCATrustActionRemovePersisted {
		return validateWindowsMachineCATrustRequestAuthorization(request)
	}
	return validateWindowsCATrustRequestAuthorization(request)
}

func validateElevatedWindowsCATrustRequest(request windowsCATrustRequest) error {
	ownerSID, ownerExists, err := installedWindowsOwnerSID()
	if err != nil {
		return err
	}
	installed, err := currentWindowsMSIInstalled()
	if err != nil {
		return err
	}
	if installed {
		if !ownerExists || !strings.EqualFold(ownerSID, request.OwnerSID) {
			return fmt.Errorf("elevated Windows CA trust request does not match the installed WCF owner")
		}
		if err := validateInstalledWindowsOwnerStateDir(request.OwnerSID, request.StateDir); err != nil {
			return err
		}
	} else {
		if ownerExists {
			return fmt.Errorf("WCF installation ownership state is inconsistent")
		}
		actualSID, err := currentWindowsUserSID()
		if err != nil {
			return err
		}
		if !strings.EqualFold(actualSID, request.OwnerSID) {
			return fmt.Errorf("development CA trust request must belong to the elevated user")
		}
	}
	if request.Action == windowsCATrustActionRemove || request.Action == windowsCATrustActionRemovePersisted {
		return validateWindowsMachineCATrustRequestAuthorization(request)
	}
	return validateWindowsCATrustRequestAuthorization(request)
}

func validateInstalledWindowsOwnerStateDir(ownerSID, stateDir string) error {
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+ownerSID,
		registry.QUERY_VALUE,
	)
	if err != nil {
		return fmt.Errorf("read installed WCF owner profile: %w", err)
	}
	defer key.Close()
	profile, valueType, err := key.GetStringValue("ProfileImagePath")
	if err != nil {
		return fmt.Errorf("read installed WCF owner profile path: %w", err)
	}
	if valueType == registry.EXPAND_SZ {
		profile, err = registry.ExpandString(profile)
		if err != nil {
			return fmt.Errorf("expand installed WCF owner profile path: %w", err)
		}
	}
	expected, err := filepath.Abs(filepath.Join(profile, "AppData", "Roaming", "WCF"))
	if err != nil {
		return fmt.Errorf("resolve installed WCF owner state directory: %w", err)
	}
	actual, err := filepath.Abs(filepath.Clean(stateDir))
	if err != nil {
		return fmt.Errorf("resolve requested WCF state directory: %w", err)
	}
	if !strings.EqualFold(expected, actual) {
		return fmt.Errorf("Windows CA trust request targets a state directory outside the installed WCF owner profile")
	}
	return nil
}

func validateWindowsCATrustRequestAuthorization(request windowsCATrustRequest) error {
	expected, err := authorizedWindowsCATrustIdentities(request.Action, request.StateDir)
	if err != nil {
		return err
	}
	if !sameCAIdentitySet(expected, request.caIdentities()) {
		return fmt.Errorf("Windows CA trust request fingerprints do not match WCF cleanup evidence")
	}
	return nil
}

func authorizedWindowsCATrustIdentities(action, stateDir string) ([]caCertificateIdentity, error) {
	if err := validateWindowsCATrustAction(action); err != nil {
		return nil, err
	}
	identityPath := filepath.Join(stateDir, caTrustIdentityFileName)
	switch action {
	case windowsCATrustActionInstall:
		ca, err := loadExistingCA(stateDir)
		if err != nil {
			return nil, fmt.Errorf("load active CA pair: %w", err)
		}
		identity := caIdentityForCertificate(ca.caCert)
		persisted, err := loadPersistedCATrustIdentity(identityPath)
		if err != nil {
			return nil, fmt.Errorf("load authorized CA trust identity: %w", err)
		}
		if persisted != identity {
			return nil, fmt.Errorf("authorized CA trust identity does not match the active CA pair")
		}
		return []caCertificateIdentity{identity}, nil
	case windowsCATrustActionRemovePersisted:
		identity, err := loadPersistedCATrustIdentity(identityPath)
		if err != nil {
			return nil, err
		}
		record, err := windowsMachineCATrustRecordForCurrentOwner(stateDir)
		if err != nil {
			return nil, err
		}
		if !containsCAIdentity(record.caIdentities(), identity) {
			return nil, fmt.Errorf("persisted CA trust identity is outside the administrator-protected ownership record")
		}
		return []caCertificateIdentity{identity}, nil
	case windowsCATrustActionRemove:
		record, err := windowsMachineCATrustRecordForCurrentOwner(stateDir)
		if err != nil {
			return nil, err
		}
		return record.caIdentities(), nil
	case windowsCATrustActionRemoveLegacy:
		record, recordExists, err := loadWindowsMachineCATrustRecordForCurrentOwner(stateDir)
		if err != nil {
			return nil, err
		}
		identities, evidenceErr := loadWindowsCATrustCleanupIdentitiesFromState(stateDir)
		if evidenceErr != nil && !recordExists {
			return nil, evidenceErr
		}
		if evidenceErr != nil {
			identities = nil
		}
		if recordExists {
			for _, identity := range record.caIdentities() {
				if !containsCAIdentity(identities, identity) {
					identities = append(identities, identity)
				}
			}
		}
		return identities, nil
	default:
		panic("validated Windows CA trust action was not handled")
	}
}

func validateWindowsCATrustAction(action string) error {
	switch action {
	case windowsCATrustActionInstall, windowsCATrustActionRemove,
		windowsCATrustActionRemovePersisted, windowsCATrustActionRemoveLegacy:
		return nil
	default:
		return fmt.Errorf("invalid Windows CA trust action")
	}
}

func currentWindowsProcessIsElevated() (bool, error) {
	var elevated uint32
	var returned uint32
	err := windows.GetTokenInformation(
		windows.GetCurrentProcessToken(),
		windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)),
		uint32(unsafe.Sizeof(elevated)),
		&returned,
	)
	if err != nil {
		return false, fmt.Errorf("inspect Windows process elevation: %w", err)
	}
	if returned != uint32(unsafe.Sizeof(elevated)) {
		return false, fmt.Errorf("inspect Windows process elevation returned an invalid result")
	}
	return elevated != 0, nil
}

func requestIdentities(identities []caCertificateIdentity) []windowsCATrustRequestIdentity {
	result := make([]windowsCATrustRequestIdentity, len(identities))
	for index, identity := range identities {
		result[index] = windowsCATrustRequestIdentity{SHA1: identity.SHA1, SHA256: identity.SHA256}
	}
	return result
}

func (request windowsCATrustRequest) caIdentities() []caCertificateIdentity {
	result := make([]caCertificateIdentity, len(request.Identities))
	for index, identity := range request.Identities {
		result[index] = caCertificateIdentity{SHA1: identity.SHA1, SHA256: identity.SHA256}
	}
	return result
}

func sameCAIdentitySet(first, second []caCertificateIdentity) bool {
	if len(first) != len(second) {
		return false
	}
	want := make(map[caCertificateIdentity]struct{}, len(first))
	for _, identity := range first {
		want[identity] = struct{}{}
	}
	for _, identity := range second {
		if _, exists := want[identity]; !exists {
			return false
		}
	}
	return true
}
