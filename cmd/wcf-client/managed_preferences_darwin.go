//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	darwinManagedPreferencesPath     = "/Library/Managed Preferences/ai.webcook.wcf-client.plist"
	darwinManagedPreferencesMaxBytes = 64 << 10
	darwinManagedPlistMaxOutputBytes = 128 << 10
	darwinManagedTenantURLMaxBytes   = 2048
	darwinManagedPlistConverter      = "/usr/bin/plutil"
	darwinManagedPlistTimeout        = 3 * time.Second
)

type darwinManagedPreferences struct {
	tenantURL   string
	appID       string
	updateCheck darwinManagedUpdateCheck
}

type darwinManagedPreferencesFetcher func(
	context.Context,
) (darwinManagedPreferences, bool, error)

type darwinManagedCommandRunner func(
	context.Context,
	string,
	[]string,
	[]byte,
	int64,
) ([]byte, error)

type darwinManagedPreferencesDependencies struct {
	fetch                      darwinManagedPreferencesFetcher
	path                       string
	expectedUID                uint32
	expectedGID                uint32
	requireExactRootProtection bool
	probeACL                   func(context.Context, string) (bool, error)
	probeWritable              func(string, unix.Stat_t) (bool, error)
	runCommand                 darwinManagedCommandRunner
	timeout                    time.Duration
}

var defaultDarwinManagedPreferencesDependencies = darwinManagedPreferencesDependencies{
	fetch:   fetchDarwinManagedPreferencesFromBroker,
	timeout: darwinManagedDefaultsClientIOTimeout,
}

type darwinManagedPreferencesDiskProvider struct {
	dependencies darwinManagedPreferencesDependencies
}

func newDarwinManagedPreferencesDiskProvider() darwinManagedPreferencesProvider {
	return &darwinManagedPreferencesDiskProvider{
		dependencies: darwinManagedPreferencesDependencies{
			path:                       darwinManagedPreferencesPath,
			expectedUID:                0,
			expectedGID:                0,
			requireExactRootProtection: true,
			probeACL:                   probeDarwinManagedPreferencesACL,
			runCommand:                 runDarwinManagedCommand,
			timeout:                    darwinManagedPlistTimeout,
		},
	}
}

func (provider *darwinManagedPreferencesDiskProvider) Load(
	ctx context.Context,
) (darwinManagedPreferences, bool, error) {
	if provider == nil {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences: disk provider is unavailable")
	}
	return loadDarwinManagedPreferencesFromDisk(ctx, provider.dependencies)
}

// applyRegistryConfig is the shared platform hook for administrator-pushed
// defaults. On macOS, configuration profiles materialize this fixed managed
// preference domain as a root-owned plist. Invalid or unsafe input is ignored
// without partially changing the live configuration.
func applyRegistryConfig(cfg *Config) {
	applyDarwinManagedPreferencesObserved(
		cfg,
		defaultDarwinManagedPreferencesDependencies,
		slog.Default(),
	)
}

func applyDarwinManagedPreferencesObserved(
	cfg *Config,
	deps darwinManagedPreferencesDependencies,
	logger *slog.Logger,
) {
	if err := applyDarwinManagedPreferences(cfg, deps); err != nil {
		// Managed preference contents and their fixed filesystem path are
		// deliberately excluded. Operators still need a stable signal that a
		// requested control, including an update opt-out, was not applied.
		logger.Warn("managed_preferences_ignored", "reason", "invalid_or_unsafe_domain")
	}
}

func applyDarwinManagedPreferences(cfg *Config, deps darwinManagedPreferencesDependencies) error {
	if cfg == nil {
		return errors.New("managed preferences: client configuration is unavailable")
	}
	if deps.timeout <= 0 {
		return errors.New("managed preferences: operation timeout is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), deps.timeout)
	defer cancel()
	var (
		managed darwinManagedPreferences
		exists  bool
		err     error
	)
	if deps.fetch != nil {
		managed, exists, err = deps.fetch(ctx)
	} else {
		managed, exists, err = loadDarwinManagedPreferencesFromDisk(ctx, deps)
	}
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := validateDarwinManagedPreferences(managed); err != nil {
		return err
	}
	cfg.ApplyManagedProvisioningDefaults(
		managed.tenantURL,
		managed.appID,
		managed.updateCheck == darwinManagedUpdateCheckDisable,
	)
	return nil
}

func loadDarwinManagedPreferencesFromDisk(
	ctx context.Context,
	deps darwinManagedPreferencesDependencies,
) (darwinManagedPreferences, bool, error) {
	payload, err := readDarwinManagedPreferences(ctx, deps)
	if errors.Is(err, os.ErrNotExist) {
		return darwinManagedPreferences{}, false, nil
	}
	if err != nil {
		return darwinManagedPreferences{}, false, err
	}

	xmlPayload := payload
	if bytes.HasPrefix(payload, []byte("bplist00")) {
		if deps.runCommand == nil || deps.timeout <= 0 {
			return darwinManagedPreferences{}, false,
				errors.New("managed preferences: binary plist converter is unavailable")
		}
		conversionContext, cancel := darwinManagedPreferencesOperationContext(ctx, deps.timeout)
		defer cancel()
		xmlPayload, err = deps.runCommand(
			conversionContext,
			darwinManagedPlistConverter,
			[]string{"-convert", "xml1", "-o", "-", "--", "-"},
			payload,
			darwinManagedPlistMaxOutputBytes,
		)
		if err != nil {
			return darwinManagedPreferences{}, false,
				fmt.Errorf("managed preferences: convert binary plist: %w", err)
		}
	}

	managed, err := parseDarwinManagedPreferences(xmlPayload)
	if err != nil {
		return darwinManagedPreferences{}, false,
			fmt.Errorf("managed preferences: validate plist: %w", err)
	}
	return managed, true, nil
}

func darwinManagedPreferencesOperationContext(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return context.WithTimeout(parent, timeout)
}

func readDarwinManagedPreferences(
	ctx context.Context,
	deps darwinManagedPreferencesDependencies,
) ([]byte, error) {
	path := deps.path
	expectedUID := deps.expectedUID
	probeACL := deps.probeACL
	probeWritable := deps.probeWritable
	timeout := deps.timeout
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("managed preferences: path must be a clean absolute path")
	}
	parentPath := filepath.Dir(path)
	parentFD, err := unix.Open(
		parentPath,
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("managed preferences: open fixed parent directory: %w", err)
	}
	defer unix.Close(parentFD)

	fd, err := unix.Openat(
		parentFD,
		filepath.Base(path),
		unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK,
		0,
	)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("managed preferences: open verified plist: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = unix.Close(fd)
		return nil, errors.New("managed preferences: bind verified plist descriptor")
	}
	defer file.Close()

	var before unix.Stat_t
	if err := unix.Fstat(fd, &before); err != nil {
		return nil, fmt.Errorf("managed preferences: inspect verified plist: %w", err)
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("managed preferences: plist is not a regular file")
	}
	if before.Uid != expectedUID {
		return nil, errors.New("managed preferences: plist has an untrusted owner")
	}
	if deps.requireExactRootProtection &&
		(before.Uid != expectedUID || before.Gid != deps.expectedGID || before.Mode&0o7777 != 0o600) {
		return nil, errors.New("managed preferences: plist is not the exact root-only file")
	}
	if before.Mode&0o022 != 0 {
		return nil, errors.New("managed preferences: plist is group- or world-writable")
	}
	if before.Nlink != 1 {
		return nil, errors.New("managed preferences: plist must have exactly one link")
	}
	if before.Size <= 0 || before.Size > darwinManagedPreferencesMaxBytes {
		return nil, errors.New("managed preferences: plist size is outside the allowed bounds")
	}
	if probeACL == nil || timeout <= 0 {
		return nil, errors.New("managed preferences: ACL probe is unavailable")
	}
	var parentBefore unix.Stat_t
	if err := unix.Fstat(parentFD, &parentBefore); err != nil {
		return nil, fmt.Errorf("managed preferences: inspect fixed parent directory: %w", err)
	}
	if parentBefore.Mode&unix.S_IFMT != unix.S_IFDIR || parentBefore.Uid != expectedUID ||
		parentBefore.Mode&0o022 != 0 {
		return nil, errors.New("managed preferences: fixed parent directory is not administrator-controlled")
	}
	if deps.requireExactRootProtection &&
		(parentBefore.Uid != expectedUID || parentBefore.Gid != deps.expectedGID) {
		return nil, errors.New("managed preferences: fixed parent directory is not root-controlled")
	}
	parentACLContext, parentACLCancel := darwinManagedPreferencesOperationContext(ctx, timeout)
	parentHasACL, parentACLErr := probeACL(parentACLContext, parentPath)
	parentACLCancel()
	if parentACLErr != nil {
		return nil, fmt.Errorf("managed preferences: inspect fixed parent ACL: %w", parentACLErr)
	}
	if parentHasACL {
		return nil, errors.New("managed preferences: fixed parent directory has an extended ACL")
	}
	if !deps.requireExactRootProtection {
		if err := unix.Access(parentPath, unix.W_OK); err == nil {
			return nil, errors.New("managed preferences: fixed parent directory is writable by the client identity")
		} else if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EROFS) {
			return nil, fmt.Errorf("managed preferences: prove fixed parent directory protection: %w", err)
		}
	}
	if err := validateDarwinManagedPreferencePathIdentity(parentPath, parentBefore); err != nil {
		return nil, fmt.Errorf("managed preferences: fixed parent directory changed: %w", err)
	}
	aclContext, aclCancel := darwinManagedPreferencesOperationContext(ctx, timeout)
	hasACL, aclErr := probeACL(aclContext, path)
	aclCancel()
	if aclErr != nil {
		return nil, fmt.Errorf("managed preferences: inspect plist ACL: %w", aclErr)
	}
	if hasACL {
		return nil, errors.New("managed preferences: plist has an extended ACL")
	}
	if !deps.requireExactRootProtection {
		if probeWritable == nil {
			return nil, errors.New("managed preferences: writability probe is unavailable")
		}
		writable, err := probeWritable(path, before)
		if err != nil {
			return nil, fmt.Errorf("managed preferences: prove plist is administrator-controlled: %w", err)
		}
		if writable {
			return nil, errors.New("managed preferences: plist is writable by the client identity")
		}
	}
	if err := validateDarwinManagedPreferencePathIdentity(path, before); err != nil {
		return nil, err
	}
	if err := validateDarwinManagedPreferencePathIdentity(parentPath, parentBefore); err != nil {
		return nil, fmt.Errorf("managed preferences: fixed parent directory changed: %w", err)
	}

	payload, err := io.ReadAll(io.LimitReader(file, darwinManagedPreferencesMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("managed preferences: read verified plist: %w", err)
	}
	if len(payload) > darwinManagedPreferencesMaxBytes || int64(len(payload)) != before.Size {
		return nil, errors.New("managed preferences: plist changed while being read")
	}

	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil {
		return nil, fmt.Errorf("managed preferences: re-inspect verified plist: %w", err)
	}
	if !sameDarwinManagedPreferenceFile(before, after) {
		return nil, errors.New("managed preferences: plist changed while being read")
	}
	if err := validateDarwinManagedPreferencePathIdentity(path, before); err != nil {
		return nil, err
	}
	if err := validateDarwinManagedPreferencePathIdentity(parentPath, parentBefore); err != nil {
		return nil, fmt.Errorf("managed preferences: fixed parent directory changed: %w", err)
	}
	return payload, nil
}

func validateDarwinManagedPreferencePathIdentity(path string, expected unix.Stat_t) error {
	var linked unix.Stat_t
	if err := unix.Lstat(path, &linked); err != nil {
		return fmt.Errorf("managed preferences: re-inspect fixed plist path: %w", err)
	}
	if !sameDarwinManagedPreferenceFile(expected, linked) {
		return errors.New("managed preferences: fixed plist path identity changed during inspection")
	}
	return nil
}

func probeDarwinManagedPreferencesACL(ctx context.Context, path string) (bool, error) {
	command := exec.CommandContext(ctx, "/bin/ls", "-lde", "--", path)
	command.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}
	command.Stdin = nil
	output := &darwinManagedBoundedOutput{max: 32 * 1024}
	command.Stdout = output
	command.Stderr = output
	if err := command.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return false, errors.New("ACL inspection timed out")
		}
		return false, errors.New("ACL inspection failed")
	}
	if output.exceeded {
		return false, errors.New("ACL inspection output exceeded its bound")
	}
	firstLine, aclEntries, _ := strings.Cut(output.payload.String(), "\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 2 || len(fields[0]) < 10 ||
		(fields[0][0] != '-' && fields[0][0] != 'd') {
		return false, errors.New("ACL inspection output is invalid")
	}
	if strings.Contains(fields[0], "+") {
		return true, nil
	}
	// Extended attributes take precedence over the '+' marker: ls prints '@'
	// even when an ACL is present. With -e, the ACL entries still follow the
	// first line. Inspect those entries instead of accepting the header alone.
	if entries := strings.Fields(aclEntries); len(entries) != 0 {
		if entries[0] != "0:" || len(entries) < 2 {
			return false, errors.New("ACL inspection entries are invalid")
		}
		return true, nil
	}
	return false, nil
}

func sameDarwinManagedPreferenceFile(left, right unix.Stat_t) bool {
	return left.Dev == right.Dev &&
		left.Ino == right.Ino &&
		left.Mode == right.Mode &&
		left.Nlink == right.Nlink &&
		left.Uid == right.Uid &&
		left.Gid == right.Gid &&
		left.Size == right.Size &&
		left.Mtim == right.Mtim &&
		left.Ctim == right.Ctim
}

func parseDarwinManagedPreferences(payload []byte) (darwinManagedPreferences, error) {
	if len(payload) == 0 || len(payload) > darwinManagedPlistMaxOutputBytes {
		return darwinManagedPreferences{}, errors.New("plist output size is outside the allowed bounds")
	}
	root, err := decodeDarwinPlist(payload)
	if err != nil {
		return darwinManagedPreferences{}, err
	}
	if root.kind != "dict" {
		return darwinManagedPreferences{}, errors.New("plist root must be a dictionary")
	}

	managed := darwinManagedPreferences{updateCheck: darwinManagedUpdateCheckUnspecified}
	for key, value := range root.dict {
		switch key {
		case "TenantURL":
			if value.kind != "string" || value.text == "" ||
				len(value.text) > darwinManagedTenantURLMaxBytes {
				return darwinManagedPreferences{}, errors.New("TenantURL must be a nonempty string")
			}
			normalized, normalizeErr := normalizeRemoteGatewayURL(value.text)
			if normalizeErr != nil {
				return darwinManagedPreferences{}, errors.New("TenantURL must be a valid HTTPS gateway origin")
			}
			managed.tenantURL = normalized
		case "AppID":
			if value.kind != "string" || value.text == "" || !validEnrollmentAppID(value.text) {
				return darwinManagedPreferences{}, errors.New("AppID must be a valid enrollment identifier")
			}
			managed.appID = value.text
		case "UpdateCheck":
			switch {
			case value.kind == "false":
				managed.updateCheck = darwinManagedUpdateCheckDisable
			case value.kind == "true":
				managed.updateCheck = darwinManagedUpdateCheckAllow
			case value.kind == "integer" && value.text == "0":
				managed.updateCheck = darwinManagedUpdateCheckDisable
			case value.kind == "integer" && value.text == "1":
				managed.updateCheck = darwinManagedUpdateCheckAllow
			default:
				return darwinManagedPreferences{}, errors.New("UpdateCheck must be a boolean or the integer 0 or 1")
			}
		default:
			return darwinManagedPreferences{}, fmt.Errorf("unsupported managed preference key %q", key)
		}
	}
	if (managed.tenantURL == "") != (managed.appID == "") {
		return darwinManagedPreferences{}, errors.New("TenantURL and AppID must be supplied together")
	}
	if err := validateDarwinManagedPreferences(managed); err != nil {
		return darwinManagedPreferences{}, err
	}
	return managed, nil
}

func validateDarwinManagedPreferences(managed darwinManagedPreferences) error {
	if (managed.tenantURL == "") != (managed.appID == "") {
		return errors.New("managed preferences: enrollment tuple is incomplete")
	}
	if managed.tenantURL != "" {
		if len(managed.tenantURL) > darwinManagedTenantURLMaxBytes {
			return errors.New("managed preferences: tenant URL exceeds its bound")
		}
		normalized, err := normalizeRemoteGatewayURL(managed.tenantURL)
		if err != nil || normalized != managed.tenantURL {
			return errors.New("managed preferences: tenant URL is invalid")
		}
		if !validEnrollmentAppID(managed.appID) {
			return errors.New("managed preferences: App ID is invalid")
		}
	}
	switch managed.updateCheck {
	case darwinManagedUpdateCheckUnspecified, darwinManagedUpdateCheckAllow,
		darwinManagedUpdateCheckDisable:
		return nil
	default:
		return errors.New("managed preferences: update policy is invalid")
	}
}

func runDarwinManagedCommand(
	ctx context.Context,
	executable string,
	args []string,
	stdin []byte,
	maxOutput int64,
) ([]byte, error) {
	if executable != darwinManagedPlistConverter {
		return nil, errors.New("managed preferences: unapproved plist converter")
	}
	if maxOutput <= 0 || maxOutput > darwinManagedPlistMaxOutputBytes {
		return nil, errors.New("managed preferences: invalid converter output bound")
	}
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/bin"}
	cmd.Stdin = bytes.NewReader(stdin)
	cmd.Stderr = io.Discard
	stdout := &darwinManagedBoundedOutput{max: int(maxOutput)}
	cmd.Stdout = stdout
	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("plist converter timed out")
		}
		return nil, errors.New("plist converter failed")
	}
	if stdout.exceeded {
		return nil, errors.New("plist converter output exceeded the allowed bound")
	}
	return append([]byte(nil), stdout.payload.Bytes()...), nil
}

type darwinManagedBoundedOutput struct {
	payload  bytes.Buffer
	max      int
	exceeded bool
}

func (output *darwinManagedBoundedOutput) Write(payload []byte) (int, error) {
	consumed := len(payload)
	remaining := output.max - output.payload.Len()
	if remaining <= 0 {
		output.exceeded = output.exceeded || len(payload) > 0
		return consumed, nil
	}
	if len(payload) > remaining {
		output.exceeded = true
		payload = payload[:remaining]
	}
	_, _ = output.payload.Write(payload)
	return consumed, nil
}
