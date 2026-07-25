//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	darwinRoutingBrokerInstalledExecutable = "/Library/Application Support/WebCook/WCF Client/wcf-client"
	darwinRoutingBrokerOwnerFile           = "/Library/Application Support/WebCook/WCF Client/installation-owner"
	darwinRoutingBrokerRuntimeDir          = "/Library/Application Support/WebCook/WCF Client/Run"
	darwinRoutingBrokerSocketPath          = darwinRoutingBrokerRuntimeDir + "/routing.sock"
	darwinRoutingBrokerOwnerMaxBytes       = 4096
	darwinRoutingBrokerProcPathBytes       = 4096

	darwinRoutingBrokerProcInfoExtendedID  = 545
	darwinRoutingBrokerSysCSOpsAuditToken  = 170
	darwinRoutingBrokerProcInfoCallPIDInfo = 2
	darwinRoutingBrokerProcPIDPathInfo     = 11
	darwinRoutingBrokerComparePIDVersion   = 0x01

	darwinCodeSignOperationStatus = 0
	darwinCodeSignOperationCDHash = 5
	darwinCodeSignValid           = 0x00000001
	darwinCodeSignRuntime         = 0x00010000
	darwinCodeSignKilled          = 0x01000000
	darwinCodeSignDebugged        = 0x10000000
	darwinCodeSignSigned          = 0x20000000
)

type darwinRoutingBrokerAuditToken struct {
	Value [8]uint32
}

func (token darwinRoutingBrokerAuditToken) effectiveUID() uint32 { return token.Value[1] }
func (token darwinRoutingBrokerAuditToken) processID() int32     { return int32(token.Value[5]) }
func (token darwinRoutingBrokerAuditToken) processVersion() uint32 {
	return token.Value[7]
}

type darwinRoutingBrokerSocketPeer struct {
	UID   uint32
	Token darwinRoutingBrokerAuditToken
}

type darwinRoutingBrokerKernelIdentity interface {
	SocketPeer(net.Conn) (darwinRoutingBrokerSocketPeer, error)
	ProcessPath(darwinRoutingBrokerAuditToken) (string, error)
	ProcessCodeStatus(darwinRoutingBrokerAuditToken) (uint32, error)
	ProcessCDHash(darwinRoutingBrokerAuditToken) ([20]byte, error)
	CurrentProcessCDHash() ([20]byte, error)
}

type darwinRoutingBrokerNativeKernelIdentity struct{}

func darwinRoutingBrokerSyscall8(trap, argument1, argument2, argument3, argument4,
	argument5, argument6, argument7, argument8 uintptr,
) (result uintptr, errno syscall.Errno)

type darwinRoutingBrokerNativePeerAuthenticator struct {
	kernel                darwinRoutingBrokerKernelIdentity
	installedPath         string
	brokerCDHash          [20]byte
	installationOwner     darwinRoutingBrokerInstallationOwner
	validateInstalledPath func(string) error
	validateOwner         func(darwinRoutingBrokerInstallationOwner) error
}

type darwinRoutingBrokerInstallationOwner struct {
	UserName     string
	UID          uint32
	Home         string
	GeneratedUID string
}

func newDarwinRoutingBrokerNativePeerAuthenticator(
	owner darwinRoutingBrokerInstallationOwner,
) (*darwinRoutingBrokerNativePeerAuthenticator, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("routing broker peer authenticator requires root")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve routing broker executable: %w", err)
	}
	if executable != darwinRoutingBrokerInstalledExecutable {
		return nil, errors.New("routing broker is not running from the exact packaged executable")
	}
	if err := validateDarwinRoutingBrokerInstalledExecutable(executable); err != nil {
		return nil, err
	}
	if err := validateDarwinRoutingBrokerCurrentInstallationOwner(owner); err != nil {
		return nil, err
	}
	kernel := darwinRoutingBrokerNativeKernelIdentity{}
	cdHash, err := kernel.CurrentProcessCDHash()
	if err != nil {
		return nil, fmt.Errorf("read routing broker code identity: %w", err)
	}
	if darwinRoutingBrokerZeroCDHash(cdHash) {
		return nil, errors.New("routing broker has an empty code identity")
	}
	return &darwinRoutingBrokerNativePeerAuthenticator{
		kernel:                kernel,
		installedPath:         executable,
		brokerCDHash:          cdHash,
		installationOwner:     owner,
		validateInstalledPath: validateDarwinRoutingBrokerInstalledExecutable,
		validateOwner:         validateDarwinRoutingBrokerCurrentInstallationOwner,
	}, nil
}

func (authenticator *darwinRoutingBrokerNativePeerAuthenticator) Authenticate(connection net.Conn,
	ownerUID uint32,
) (darwinRoutingBrokerPeerIdentity, error) {
	var identity darwinRoutingBrokerPeerIdentity
	if authenticator == nil || authenticator.kernel == nil || authenticator.installedPath == "" ||
		authenticator.validateInstalledPath == nil || authenticator.validateOwner == nil || ownerUID == 0 ||
		authenticator.installationOwner.UID != ownerUID {
		return identity, errors.New("routing broker peer authenticator is incomplete")
	}
	if err := authenticator.validateInstalledPath(authenticator.installedPath); err != nil {
		return identity, err
	}
	if err := authenticator.validateOwner(authenticator.installationOwner); err != nil {
		return identity, err
	}
	peer, err := authenticator.kernel.SocketPeer(connection)
	if err != nil {
		return identity, fmt.Errorf("read routing broker peer credentials: %w", err)
	}
	if peer.UID != ownerUID || peer.Token.effectiveUID() != ownerUID ||
		peer.Token.processID() <= 0 || peer.Token.processVersion() == 0 {
		return identity, errors.New("routing broker peer does not match the installation owner")
	}
	path, err := authenticator.kernel.ProcessPath(peer.Token)
	if err != nil {
		return identity, fmt.Errorf("resolve routing broker peer executable: %w", err)
	}
	if path != authenticator.installedPath {
		return identity, errors.New("routing broker peer is not the exact packaged executable")
	}
	status, err := authenticator.kernel.ProcessCodeStatus(peer.Token)
	if err != nil {
		return identity, fmt.Errorf("read routing broker peer code status: %w", err)
	}
	if err := validateDarwinRoutingBrokerCodeStatus(status); err != nil {
		return identity, err
	}
	cdHash, err := authenticator.kernel.ProcessCDHash(peer.Token)
	if err != nil {
		return identity, fmt.Errorf("read routing broker peer code identity: %w", err)
	}
	if darwinRoutingBrokerZeroCDHash(cdHash) || !bytes.Equal(cdHash[:], authenticator.brokerCDHash[:]) {
		return identity, errors.New("routing broker peer code identity does not match the packaged broker")
	}
	// Re-read the audit-token-bound path and code state. This makes an exec race
	// fail closed without relying on a PID-only lookup or a user-controlled path.
	pathAgain, pathErr := authenticator.kernel.ProcessPath(peer.Token)
	statusAgain, statusErr := authenticator.kernel.ProcessCodeStatus(peer.Token)
	cdHashAgain, hashErr := authenticator.kernel.ProcessCDHash(peer.Token)
	if pathErr != nil || statusErr != nil || hashErr != nil || pathAgain != path || statusAgain != status ||
		!bytes.Equal(cdHashAgain[:], cdHash[:]) {
		return identity, errors.New("routing broker peer identity changed during authentication")
	}
	if err := authenticator.validateOwner(authenticator.installationOwner); err != nil {
		return identity, errors.New("routing broker installation owner changed during authentication")
	}
	return darwinRoutingBrokerPeerIdentity{
		UID: ownerUID, PID: peer.Token.processID(), PIDVersion: peer.Token.processVersion(), CDHash: cdHash,
	}, nil
}

func validateDarwinRoutingBrokerCodeStatus(status uint32) error {
	required := uint32(darwinCodeSignValid | darwinCodeSignRuntime | darwinCodeSignSigned)
	if status&required != required || status&(darwinCodeSignKilled|darwinCodeSignDebugged) != 0 {
		return errors.New("routing broker peer code signature is not valid hardened runtime code")
	}
	return nil
}

func darwinRoutingBrokerZeroCDHash(cdHash [20]byte) bool {
	var zero [20]byte
	return bytes.Equal(cdHash[:], zero[:])
}

func (darwinRoutingBrokerNativeKernelIdentity) SocketPeer(connection net.Conn) (
	darwinRoutingBrokerSocketPeer, error,
) {
	var peer darwinRoutingBrokerSocketPeer
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok || unixConnection == nil {
		return peer, errors.New("routing broker accepts only Unix-domain peers")
	}
	raw, err := unixConnection.SyscallConn()
	if err != nil {
		return peer, err
	}
	var controlErr error
	err = raw.Control(func(fileDescriptor uintptr) {
		credentials, err := unix.GetsockoptXucred(int(fileDescriptor), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			controlErr = err
			return
		}
		peer.UID = credentials.Uid
		length := uint32(unsafe.Sizeof(peer.Token))
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fileDescriptor,
			uintptr(unix.SOL_LOCAL),
			uintptr(unix.LOCAL_PEERTOKEN),
			uintptr(unsafe.Pointer(&peer.Token)),
			uintptr(unsafe.Pointer(&length)),
			0,
		)
		if errno != 0 {
			controlErr = errno
			return
		}
		if length != uint32(unsafe.Sizeof(peer.Token)) {
			controlErr = errors.New("routing broker peer audit token has an invalid size")
		}
	})
	if err != nil {
		return peer, err
	}
	if controlErr != nil {
		return peer, controlErr
	}
	return peer, nil
}

func (darwinRoutingBrokerNativeKernelIdentity) ProcessPath(token darwinRoutingBrokerAuditToken) (string, error) {
	if token.processID() <= 0 || token.processVersion() == 0 {
		return "", errors.New("routing broker audit token has no stable process identity")
	}
	buffer := make([]byte, darwinRoutingBrokerProcPathBytes)
	result, errno := darwinRoutingBrokerSyscall8(
		darwinRoutingBrokerProcInfoExtendedID,
		uintptr(darwinRoutingBrokerProcInfoCallPIDInfo),
		uintptr(token.processID()),
		uintptr(darwinRoutingBrokerProcPIDPathInfo),
		uintptr(darwinRoutingBrokerComparePIDVersion),
		uintptr(token.processVersion()),
		0,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(len(buffer)),
	)
	if errno != 0 {
		return "", errno
	}
	if result > uintptr(len(buffer)) {
		return "", fmt.Errorf("routing broker process path result is invalid: %d", result)
	}
	nul := bytes.IndexByte(buffer, 0)
	if nul <= 0 || nul >= len(buffer) {
		return "", fmt.Errorf("routing broker process path is not terminated (result %d)", result)
	}
	path := string(buffer[:nul])
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || containsDarwinControlCharacter(path) {
		return "", errors.New("routing broker process path is not canonical")
	}
	return path, nil
}

func (darwinRoutingBrokerNativeKernelIdentity) ProcessCodeStatus(token darwinRoutingBrokerAuditToken) (
	uint32, error,
) {
	var status uint32
	if err := darwinRoutingBrokerCSOpsAuditToken(token, darwinCodeSignOperationStatus,
		unsafe.Pointer(&status), unsafe.Sizeof(status)); err != nil {
		return 0, err
	}
	return status, nil
}

func (darwinRoutingBrokerNativeKernelIdentity) ProcessCDHash(token darwinRoutingBrokerAuditToken) (
	[20]byte, error,
) {
	var cdHash [20]byte
	if err := darwinRoutingBrokerCSOpsAuditToken(token, darwinCodeSignOperationCDHash,
		unsafe.Pointer(&cdHash[0]), unsafe.Sizeof(cdHash)); err != nil {
		return cdHash, err
	}
	return cdHash, nil
}

func (darwinRoutingBrokerNativeKernelIdentity) CurrentProcessCDHash() ([20]byte, error) {
	var cdHash [20]byte
	_, _, errno := syscall.Syscall6(
		syscall.SYS_CSOPS,
		uintptr(os.Getpid()),
		uintptr(darwinCodeSignOperationCDHash),
		uintptr(unsafe.Pointer(&cdHash[0])),
		unsafe.Sizeof(cdHash),
		0,
		0,
	)
	if errno != 0 {
		return cdHash, errno
	}
	return cdHash, nil
}

func darwinRoutingBrokerCSOpsAuditToken(token darwinRoutingBrokerAuditToken, operation uint32,
	destination unsafe.Pointer, destinationSize uintptr,
) error {
	if token.processID() <= 0 || token.processVersion() == 0 || destination == nil || destinationSize == 0 {
		return errors.New("routing broker code identity request is invalid")
	}
	_, _, errno := syscall.Syscall6(
		darwinRoutingBrokerSysCSOpsAuditToken,
		uintptr(token.processID()),
		uintptr(operation),
		uintptr(destination),
		destinationSize,
		uintptr(unsafe.Pointer(&token)),
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func validateDarwinRoutingBrokerInstalledExecutable(path string) error {
	if path != darwinRoutingBrokerInstalledExecutable || path != filepath.Clean(path) {
		return errors.New("routing broker executable path is not the reserved package path")
	}
	ancestors := []string{
		"/Library",
		"/Library/Application Support",
		"/Library/Application Support/WebCook",
		"/Library/Application Support/WebCook/WCF Client",
	}
	for _, ancestor := range ancestors {
		info, err := os.Lstat(ancestor)
		if err != nil {
			return fmt.Errorf("inspect routing broker package directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || darwinRoutingBrokerFileUID(info) != 0 ||
			info.Mode().Perm()&0o022 != 0 {
			return errors.New("routing broker package directory is not protected and root-owned")
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect routing broker packaged executable: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		darwinRoutingBrokerFileUID(info) != 0 || info.Mode().Perm()&0o022 != 0 || info.Mode().Perm()&0o111 == 0 {
		return errors.New("routing broker packaged executable is not a protected root executable")
	}
	return nil
}

func loadDarwinRoutingBrokerInstallationOwner() (darwinRoutingBrokerInstallationOwner, error) {
	var owner darwinRoutingBrokerInstallationOwner
	fileDescriptor, err := unix.Open(darwinRoutingBrokerOwnerFile,
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return owner, fmt.Errorf("open routing broker installation owner: %w", err)
	}
	file := os.NewFile(uintptr(fileDescriptor), darwinRoutingBrokerOwnerFile)
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return owner, fmt.Errorf("inspect routing broker installation owner: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		darwinRoutingBrokerFileUID(info) != 0 || info.Size() <= 0 || info.Size() > darwinRoutingBrokerOwnerMaxBytes {
		return owner, errors.New("routing broker installation owner record is unsafe")
	}
	payload, err := io.ReadAll(io.LimitReader(file, darwinRoutingBrokerOwnerMaxBytes+1))
	if err != nil {
		return owner, fmt.Errorf("read routing broker installation owner: %w", err)
	}
	if int64(len(payload)) != info.Size() || len(payload) > darwinRoutingBrokerOwnerMaxBytes {
		return owner, errors.New("routing broker installation owner record changed or is oversized")
	}
	return parseDarwinRoutingBrokerInstallationOwner(payload)
}

func parseDarwinRoutingBrokerInstallationOwner(payload []byte) (darwinRoutingBrokerInstallationOwner, error) {
	var owner darwinRoutingBrokerInstallationOwner
	lines := strings.Split(string(payload), "\n")
	if len(lines) != 7 || lines[6] != "" || lines[0] != "schema=2" || lines[5] != "end=1" {
		return owner, errors.New("routing broker installation owner record is not canonical")
	}
	userName := strings.TrimPrefix(lines[1], "user=")
	uidText := strings.TrimPrefix(lines[2], "uid=")
	home := strings.TrimPrefix(lines[3], "home=")
	generatedUID := strings.TrimPrefix(lines[4], "generated_uid=")
	if lines[1] != "user="+userName || lines[2] != "uid="+uidText || lines[3] != "home="+home ||
		lines[4] != "generated_uid="+generatedUID ||
		!validDarwinRoutingBrokerUserName(userName) || !filepath.IsAbs(home) || home == "/" ||
		home != filepath.Clean(home) || containsDarwinControlCharacter(home) ||
		!darwinRoutingBrokerServiceIDPattern.MatchString(generatedUID) {
		return owner, errors.New("routing broker installation owner fields are invalid")
	}
	parsedUID, err := strconv.ParseUint(uidText, 10, 32)
	if err != nil || parsedUID == 0 || strconv.FormatUint(parsedUID, 10) != uidText {
		return owner, errors.New("routing broker installation owner UID is invalid")
	}
	owner = darwinRoutingBrokerInstallationOwner{
		UserName: userName, UID: uint32(parsedUID), Home: home, GeneratedUID: generatedUID,
	}
	return owner, nil
}

func validateDarwinRoutingBrokerCurrentInstallationOwner(
	owner darwinRoutingBrokerInstallationOwner,
) error {
	if owner.UID == 0 || !validDarwinRoutingBrokerUserName(owner.UserName) ||
		!filepath.IsAbs(owner.Home) || owner.Home == "/" || owner.Home != filepath.Clean(owner.Home) ||
		containsDarwinControlCharacter(owner.Home) ||
		!darwinRoutingBrokerServiceIDPattern.MatchString(owner.GeneratedUID) {
		return errors.New("routing broker installation owner identity is invalid")
	}
	output, err := lookupDarwinRoutingBrokerCurrentOwner(owner)
	if err != nil {
		return err
	}
	if err := validateDarwinRoutingBrokerCurrentOwnerRecord(owner, output); err != nil {
		return err
	}
	homeInfo, err := os.Lstat(owner.Home)
	if err != nil || homeInfo.Mode()&os.ModeSymlink != 0 || !homeInfo.IsDir() ||
		darwinRoutingBrokerFileUID(homeInfo) != owner.UID {
		return errors.New("routing broker installation owner home is unsafe")
	}
	return nil
}

func lookupDarwinRoutingBrokerCurrentOwner(owner darwinRoutingBrokerInstallationOwner) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-read", "/Users/"+owner.UserName,
		"GeneratedUID", "NFSHomeDirectory", "RecordName", "UniqueID")
	stdout := &darwinRoutingBrokerOwnerLookupBuffer{remaining: darwinRoutingBrokerOwnerMaxBytes}
	stderr := &darwinRoutingBrokerOwnerLookupBuffer{remaining: darwinRoutingBrokerOwnerMaxBytes}
	command.Stdout = stdout
	command.Stderr = stderr
	err := command.Run()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("validate routing broker installation owner timed out: %w", ctx.Err())
	}
	if err != nil || stdout.truncated || stderr.truncated || stdout.buffer.Len() == 0 {
		return nil, errors.New("routing broker installation owner account is unavailable")
	}
	return append([]byte(nil), stdout.buffer.Bytes()...), nil
}

type darwinRoutingBrokerOwnerLookupBuffer struct {
	buffer    bytes.Buffer
	remaining int
	truncated bool
}

func (buffer *darwinRoutingBrokerOwnerLookupBuffer) Write(payload []byte) (int, error) {
	originalLength := len(payload)
	if len(payload) > buffer.remaining {
		payload = payload[:buffer.remaining]
		buffer.truncated = true
	}
	if len(payload) > 0 {
		_, _ = buffer.buffer.Write(payload)
		buffer.remaining -= len(payload)
	}
	return originalLength, nil
}

func validateDarwinRoutingBrokerCurrentOwnerRecord(owner darwinRoutingBrokerInstallationOwner,
	payload []byte,
) error {
	if len(payload) == 0 || len(payload) > darwinRoutingBrokerOwnerMaxBytes {
		return errors.New("routing broker installation owner account record is invalid")
	}
	lines := strings.Split(string(payload), "\n")
	if len(lines) != 5 || lines[4] != "" {
		return errors.New("routing broker installation owner account record is not canonical")
	}
	want := map[string]string{
		"GeneratedUID":     owner.GeneratedUID,
		"NFSHomeDirectory": owner.Home,
		"RecordName":       owner.UserName,
		"UniqueID":         strconv.FormatUint(uint64(owner.UID), 10),
	}
	seen := make(map[string]struct{}, len(want))
	for _, line := range lines[:4] {
		separator := strings.Index(line, ": ")
		if separator <= 0 {
			return errors.New("routing broker installation owner account record is not canonical")
		}
		attribute, value := line[:separator], line[separator+2:]
		expected, exists := want[attribute]
		if !exists || value != expected || containsDarwinControlCharacter(value) {
			return errors.New("routing broker installation owner account binding changed")
		}
		if _, duplicate := seen[attribute]; duplicate {
			return errors.New("routing broker installation owner account record has a duplicate field")
		}
		seen[attribute] = struct{}{}
	}
	if len(seen) != len(want) {
		return errors.New("routing broker installation owner account record is incomplete")
	}
	return nil
}

func validDarwinRoutingBrokerUserName(name string) bool {
	if name == "" || name == "root" || name == "loginwindow" || len(name) > 255 {
		return false
	}
	for _, character := range name {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}
