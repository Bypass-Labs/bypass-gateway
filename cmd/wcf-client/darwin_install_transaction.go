//go:build darwin

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	darwinInstallTransactionRoot      = "/private/var/db/ai.webcook.wcf-client.install-transaction"
	darwinInstallTransactionActiveDir = darwinInstallTransactionRoot + "/active"
	darwinInstallTransactionMaxBytes  = 4096
	darwinInstallTransactionPkgID     = "ai.webcook.wcf-client"
	darwinInstallClientBinary         = "/Library/Application Support/WebCook/WCF Client/wcf-client"
	darwinInstallUninstaller          = "/Library/Application Support/WebCook/WCF Client/uninstall.sh"
	darwinInstallMutator              = "/Library/Application Support/WebCook/WCF Client/wcf-routing-mutator"
	darwinInstallBrokerPlist          = "/Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist"
	darwinInstallClientLink           = "/Library/Application Support/WebCook/WCF Client/bin/wcf-client"
	darwinInstallUninstallerLink      = "/Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall"
	darwinInstallLauncherApp          = "/Applications/WebCook Firewall.app"
	darwinInstallLauncherContents     = darwinInstallLauncherApp + "/Contents"
	darwinInstallLauncherMacOS        = darwinInstallLauncherContents + "/MacOS"
	darwinInstallLauncherExecutable   = darwinInstallLauncherMacOS + "/WebCook Firewall"
	darwinInstallLauncherInfo         = darwinInstallLauncherContents + "/Info.plist"
	darwinInstallLauncherSignatureDir = darwinInstallLauncherContents + "/_CodeSignature"
	darwinInstallLauncherResources    = darwinInstallLauncherSignatureDir + "/CodeResources"
)

var (
	darwinInstallTransactionIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	darwinInstallHashPattern          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	darwinInstallVersionPattern       = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

type darwinInstallTransaction struct {
	Phase                            string
	OwnerUser                        string
	OwnerUID                         uint32
	OwnerHome                        string
	OwnerGeneratedUID                string
	PriorInstall                     string
	PriorPackageVersion              string
	PriorClientState                 string
	PriorBrokerState                 string
	PriorBinarySHA256                string
	PriorBinaryMode                  string
	PriorBinaryVersion               string
	PriorUninstallerSHA256           string
	PriorUninstallerMode             string
	PriorMutatorSHA256               string
	PriorMutatorMode                 string
	PriorBrokerPlistSHA256           string
	PriorBrokerPlistMode             string
	PriorLauncherState               string
	PriorLauncherSHA256              string
	PriorLauncherMode                string
	PriorLauncherInfoSHA256          string
	PriorLauncherInfoMode            string
	PriorLauncherResourcesSHA256     string
	PriorLauncherResourcesMode       string
	CandidatePackageVersion          string
	CandidateBinarySHA256            string
	CandidateUninstallerSHA          string
	CandidateMutatorSHA256           string
	CandidateBrokerPlistSHA          string
	CandidateLauncherSHA256          string
	CandidateLauncherInfoSHA256      string
	CandidateLauncherResourcesSHA256 string
	LandedBinarySHA256               string
	LandedBinaryVersion              string
	LandedUninstallerSHA256          string
	LandedMutatorSHA256              string
	LandedBrokerPlistSHA256          string
	LandedLauncherSHA256             string
	LandedLauncherInfoSHA256         string
	LandedLauncherResourcesSHA256    string
	TransactionID                    string
}

type darwinInstallTransactionReconciler struct {
	rootDir          string
	activeDir        string
	rootUID          uint32
	runCommand       func(context.Context, string, ...string) ([]byte, error)
	validateOwner    func(darwinRoutingBrokerInstallationOwner) error
	validatePayload  func(context.Context, darwinInstallTransaction) error
	validateReceipt  func(context.Context, darwinInstallTransaction) error
	validateTopology func(context.Context, darwinInstallTransaction) error
	beforeRemove     func(string)
	paths            darwinInstallTransactionPaths
}

type darwinInstallTransactionPaths struct {
	binary, uninstaller, mutator, brokerPlist    string
	binaryLink, uninstallerLink                  string
	installDir, runtimeDir, stateDir             string
	launcherApp, launcherContents, launcherMacOS string
	launcherExecutable, launcherInfo             string
	launcherSignatureDir, launcherResources      string
	ownerFile, socket, journal                   string
}

func newDarwinInstallTransactionReconciler() *darwinInstallTransactionReconciler {
	return &darwinInstallTransactionReconciler{
		rootDir: darwinInstallTransactionRoot, activeDir: darwinInstallTransactionActiveDir,
		rootUID: 0, runCommand: runBoundedDarwinInstallCommand,
		validateOwner: validateDarwinRoutingBrokerCurrentInstallationOwner,
		paths: darwinInstallTransactionPaths{
			binary: darwinInstallClientBinary, uninstaller: darwinInstallUninstaller,
			mutator: darwinInstallMutator, brokerPlist: darwinInstallBrokerPlist,
			binaryLink: darwinInstallClientLink, uninstallerLink: darwinInstallUninstallerLink,
			installDir: "/Library/Application Support/WebCook/WCF Client",
			runtimeDir: darwinRoutingBrokerRuntimeDir, stateDir: darwinRoutingBrokerStateDir,
			launcherApp: darwinInstallLauncherApp, launcherContents: darwinInstallLauncherContents,
			launcherMacOS: darwinInstallLauncherMacOS, launcherExecutable: darwinInstallLauncherExecutable,
			launcherInfo: darwinInstallLauncherInfo, launcherSignatureDir: darwinInstallLauncherSignatureDir,
			launcherResources: darwinInstallLauncherResources,
			ownerFile:         darwinRoutingBrokerOwnerFile, socket: darwinRoutingBrokerSocketPath,
			journal: darwinRoutingBrokerJournalPath,
		},
	}
}

func parseDarwinInstallTransaction(payload []byte) (darwinInstallTransaction, error) {
	var transaction darwinInstallTransaction
	lines := strings.Split(string(payload), "\n")
	if len(lines) != 45 || lines[44] != "" || lines[0] != "schema=3" || lines[43] != "end=1" {
		return transaction, errors.New("install transaction marker is not canonical")
	}
	keys := []string{
		"phase", "owner_user", "owner_uid", "owner_home", "owner_generated_uid",
		"prior_install", "prior_package_version", "prior_client_state", "prior_broker_state",
		"prior_binary_sha256", "prior_binary_mode", "prior_binary_version",
		"prior_uninstaller_sha256", "prior_uninstaller_mode", "prior_mutator_sha256",
		"prior_mutator_mode", "prior_broker_plist_sha256", "prior_broker_plist_mode",
		"prior_launcher_state", "prior_launcher_sha256", "prior_launcher_mode",
		"prior_launcher_info_sha256", "prior_launcher_info_mode",
		"prior_launcher_resources_sha256", "prior_launcher_resources_mode",
		"candidate_package_version", "candidate_binary_sha256", "candidate_uninstaller_sha256",
		"candidate_mutator_sha256", "candidate_broker_plist_sha256", "candidate_launcher_sha256",
		"candidate_launcher_info_sha256", "candidate_launcher_resources_sha256", "landed_binary_sha256",
		"landed_binary_version", "landed_uninstaller_sha256", "landed_mutator_sha256",
		"landed_broker_plist_sha256", "landed_launcher_sha256", "landed_launcher_info_sha256",
		"landed_launcher_resources_sha256", "transaction_id",
	}
	values := make([]string, len(keys))
	for index, key := range keys {
		prefix := key + "="
		if !strings.HasPrefix(lines[index+1], prefix) {
			return transaction, fmt.Errorf("install transaction field %s is not canonical", key)
		}
		values[index] = strings.TrimPrefix(lines[index+1], prefix)
		if lines[index+1] != prefix+values[index] || strings.ContainsAny(values[index], "\r\n\x00") {
			return transaction, fmt.Errorf("install transaction field %s is invalid", key)
		}
	}
	parsedUID, err := strconv.ParseUint(values[2], 10, 32)
	if err != nil || parsedUID == 0 || strconv.FormatUint(parsedUID, 10) != values[2] {
		return transaction, errors.New("install transaction owner UID is invalid")
	}
	transaction = darwinInstallTransaction{
		Phase: values[0], OwnerUser: values[1], OwnerUID: uint32(parsedUID), OwnerHome: values[3],
		OwnerGeneratedUID: values[4], PriorInstall: values[5], PriorPackageVersion: values[6],
		PriorClientState: values[7], PriorBrokerState: values[8], PriorBinarySHA256: values[9],
		PriorBinaryMode: values[10], PriorBinaryVersion: values[11], PriorUninstallerSHA256: values[12],
		PriorUninstallerMode: values[13], PriorMutatorSHA256: values[14], PriorMutatorMode: values[15],
		PriorBrokerPlistSHA256: values[16], PriorBrokerPlistMode: values[17],
		PriorLauncherState: values[18], PriorLauncherSHA256: values[19], PriorLauncherMode: values[20],
		PriorLauncherInfoSHA256: values[21], PriorLauncherInfoMode: values[22],
		PriorLauncherResourcesSHA256: values[23], PriorLauncherResourcesMode: values[24],
		CandidatePackageVersion: values[25], CandidateBinarySHA256: values[26],
		CandidateUninstallerSHA: values[27], CandidateMutatorSHA256: values[28],
		CandidateBrokerPlistSHA: values[29], CandidateLauncherSHA256: values[30],
		CandidateLauncherInfoSHA256: values[31], CandidateLauncherResourcesSHA256: values[32],
		LandedBinarySHA256: values[33], LandedBinaryVersion: values[34],
		LandedUninstallerSHA256: values[35], LandedMutatorSHA256: values[36],
		LandedBrokerPlistSHA256: values[37], LandedLauncherSHA256: values[38],
		LandedLauncherInfoSHA256: values[39], LandedLauncherResourcesSHA256: values[40],
		TransactionID: values[41],
	}
	if err := validateDarwinInstallTransaction(transaction); err != nil {
		return darwinInstallTransaction{}, err
	}
	return transaction, nil
}

func validateDarwinInstallTransaction(transaction darwinInstallTransaction) error {
	switch transaction.Phase {
	case "prepared", "quiesced", "recovery_pending", "awaiting_receipt":
	default:
		return errors.New("install transaction phase is invalid")
	}
	if !validDarwinRoutingBrokerUserName(transaction.OwnerUser) ||
		!filepath.IsAbs(transaction.OwnerHome) || transaction.OwnerHome == "/" ||
		filepath.Clean(transaction.OwnerHome) != transaction.OwnerHome ||
		!darwinRoutingBrokerServiceIDPattern.MatchString(transaction.OwnerGeneratedUID) ||
		!darwinInstallTransactionIDPattern.MatchString(transaction.TransactionID) {
		return errors.New("install transaction owner or ID is invalid")
	}
	switch transaction.PriorClientState {
	case "absent", "unloaded", "loaded", "foreground":
	default:
		return errors.New("install transaction prior client state is invalid")
	}
	if transaction.PriorBrokerState != "absent" && transaction.PriorBrokerState != "loaded" {
		return errors.New("install transaction prior broker state is invalid")
	}
	if transaction.PriorLauncherState != "absent" && transaction.PriorLauncherState != "owned" {
		return errors.New("install transaction prior launcher state is invalid")
	}
	if !darwinInstallVersionPattern.MatchString(transaction.CandidatePackageVersion) {
		return errors.New("install transaction candidate version is invalid")
	}
	for _, hash := range []string{transaction.CandidateBinarySHA256, transaction.CandidateUninstallerSHA,
		transaction.CandidateMutatorSHA256, transaction.CandidateBrokerPlistSHA,
		transaction.CandidateLauncherSHA256, transaction.CandidateLauncherInfoSHA256,
		transaction.CandidateLauncherResourcesSHA256} {
		if !darwinInstallHashPattern.MatchString(hash) {
			return errors.New("install transaction candidate hash is invalid")
		}
	}
	prior := [][2]string{{transaction.PriorBinarySHA256, transaction.PriorBinaryMode},
		{transaction.PriorUninstallerSHA256, transaction.PriorUninstallerMode},
		{transaction.PriorMutatorSHA256, transaction.PriorMutatorMode},
		{transaction.PriorBrokerPlistSHA256, transaction.PriorBrokerPlistMode},
		{transaction.PriorLauncherSHA256, transaction.PriorLauncherMode},
		{transaction.PriorLauncherInfoSHA256, transaction.PriorLauncherInfoMode},
		{transaction.PriorLauncherResourcesSHA256, transaction.PriorLauncherResourcesMode}}
	for _, identity := range prior {
		if (identity[0] == "") != (identity[1] == "") {
			return errors.New("install transaction prior identity is incomplete")
		}
		if identity[0] != "" && (!darwinInstallHashPattern.MatchString(identity[0]) ||
			!containsString([]string{"600", "644", "700", "755"}, identity[1])) {
			return errors.New("install transaction prior identity is invalid")
		}
	}
	if transaction.PriorLauncherState == "absent" && (transaction.PriorLauncherSHA256 != "" ||
		transaction.PriorLauncherMode != "" || transaction.PriorLauncherInfoSHA256 != "" ||
		transaction.PriorLauncherInfoMode != "" || transaction.PriorLauncherResourcesSHA256 != "" ||
		transaction.PriorLauncherResourcesMode != "") {
		return errors.New("install transaction invents prior launcher identity")
	}
	if transaction.PriorLauncherState == "owned" &&
		(transaction.PriorLauncherSHA256 == "" || transaction.PriorLauncherMode != "755" ||
			transaction.PriorLauncherInfoSHA256 == "" || transaction.PriorLauncherInfoMode != "644" ||
			transaction.PriorLauncherResourcesSHA256 == "" || transaction.PriorLauncherResourcesMode != "644") {
		return errors.New("install transaction prior launcher identity is incomplete")
	}
	switch transaction.PriorInstall {
	case "fresh":
		if transaction.PriorPackageVersion != "" || transaction.PriorBinarySHA256 != "" ||
			transaction.PriorUninstallerSHA256 != "" || transaction.PriorMutatorSHA256 != "" ||
			transaction.PriorBrokerPlistSHA256 != "" || transaction.PriorClientState != "absent" ||
			transaction.PriorBrokerState != "absent" || transaction.PriorLauncherState != "absent" {
			return errors.New("fresh install transaction has prior state")
		}
	case "legacy_raw":
		if transaction.PriorPackageVersion != "" || transaction.PriorBinarySHA256 == "" ||
			transaction.PriorUninstallerSHA256 != "" || transaction.PriorMutatorSHA256 != "" ||
			transaction.PriorBrokerPlistSHA256 != "" || transaction.PriorBrokerState != "absent" ||
			transaction.PriorLauncherState != "absent" {
			return errors.New("legacy install transaction prior state is invalid")
		}
	case "package_without_broker":
		if !darwinInstallVersionPattern.MatchString(transaction.PriorPackageVersion) ||
			transaction.PriorBinarySHA256 == "" || transaction.PriorUninstallerSHA256 == "" ||
			transaction.PriorMutatorSHA256 != "" || transaction.PriorBrokerPlistSHA256 != "" ||
			transaction.PriorBrokerState != "absent" {
			return errors.New("broker-less install transaction prior state is invalid")
		}
	case "package_with_broker":
		if !darwinInstallVersionPattern.MatchString(transaction.PriorPackageVersion) ||
			transaction.PriorBinarySHA256 == "" || transaction.PriorUninstallerSHA256 == "" ||
			transaction.PriorMutatorSHA256 == "" || transaction.PriorBrokerPlistSHA256 == "" {
			return errors.New("broker install transaction prior state is invalid")
		}
	default:
		return errors.New("install transaction prior install kind is invalid")
	}
	if transaction.PriorBinarySHA256 != "" && !darwinInstallVersionPattern.MatchString(transaction.PriorBinaryVersion) {
		return errors.New("install transaction prior binary version is invalid")
	}
	if transaction.PriorBinarySHA256 == "" && transaction.PriorBinaryVersion != "" {
		return errors.New("install transaction invents a prior binary version")
	}
	landedEmpty := transaction.LandedBinarySHA256 == "" && transaction.LandedBinaryVersion == "" &&
		transaction.LandedUninstallerSHA256 == "" && transaction.LandedMutatorSHA256 == "" &&
		transaction.LandedBrokerPlistSHA256 == "" && transaction.LandedLauncherSHA256 == "" &&
		transaction.LandedLauncherInfoSHA256 == "" && transaction.LandedLauncherResourcesSHA256 == ""
	landedComplete := transaction.LandedBinarySHA256 == transaction.CandidateBinarySHA256 &&
		transaction.LandedBinaryVersion == transaction.CandidatePackageVersion &&
		transaction.LandedUninstallerSHA256 == transaction.CandidateUninstallerSHA &&
		transaction.LandedMutatorSHA256 == transaction.CandidateMutatorSHA256 &&
		transaction.LandedBrokerPlistSHA256 == transaction.CandidateBrokerPlistSHA &&
		transaction.LandedLauncherSHA256 == transaction.CandidateLauncherSHA256 &&
		transaction.LandedLauncherInfoSHA256 == transaction.CandidateLauncherInfoSHA256 &&
		transaction.LandedLauncherResourcesSHA256 == transaction.CandidateLauncherResourcesSHA256
	switch transaction.Phase {
	case "prepared", "quiesced":
		if !landedEmpty {
			return errors.New("preinstall transaction invents landed state")
		}
	case "recovery_pending":
		if !landedEmpty && !landedComplete {
			return errors.New("recovery transaction landed state is incomplete")
		}
	case "awaiting_receipt":
		if !landedComplete {
			return errors.New("completed install transaction landed state is incomplete")
		}
	}
	return nil
}

func containsString(values []string, candidate string) bool {
	for _, value := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func (reconciler *darwinInstallTransactionReconciler) reconcile(ctx context.Context,
	owner darwinRoutingBrokerInstallationOwner,
) (bool, error) {
	markerPath, markerInfo, transaction, exists, err := reconciler.load()
	if err != nil || !exists || transaction.Phase != "awaiting_receipt" {
		return false, err
	}
	if transaction.OwnerUser != owner.UserName || transaction.OwnerUID != owner.UID ||
		transaction.OwnerHome != owner.Home || transaction.OwnerGeneratedUID != owner.GeneratedUID {
		return false, errors.New("install transaction owner does not match routing broker owner")
	}
	if reconciler.validateOwner != nil {
		if err := reconciler.validateOwner(owner); err != nil {
			return false, fmt.Errorf("revalidate install transaction owner: %w", err)
		}
	}
	if transaction.LandedBinarySHA256 != transaction.CandidateBinarySHA256 ||
		transaction.LandedBinaryVersion != transaction.CandidatePackageVersion ||
		transaction.LandedUninstallerSHA256 != transaction.CandidateUninstallerSHA ||
		transaction.LandedMutatorSHA256 != transaction.CandidateMutatorSHA256 ||
		transaction.LandedBrokerPlistSHA256 != transaction.CandidateBrokerPlistSHA ||
		transaction.LandedLauncherSHA256 != transaction.CandidateLauncherSHA256 ||
		transaction.LandedLauncherInfoSHA256 != transaction.CandidateLauncherInfoSHA256 ||
		transaction.LandedLauncherResourcesSHA256 != transaction.CandidateLauncherResourcesSHA256 {
		return false, errors.New("install transaction landed identity is incomplete")
	}
	validatePayload := reconciler.validatePayload
	if validatePayload == nil {
		validatePayload = reconciler.validateInstalledPayload
	}
	if err := validatePayload(ctx, transaction); err != nil {
		return false, err
	}
	validateReceipt := reconciler.validateReceipt
	if validateReceipt == nil {
		validateReceipt = reconciler.validateCommittedReceipt
	}
	if err := validateReceipt(ctx, transaction); err != nil {
		return false, err
	}
	validateTopology := reconciler.validateTopology
	if validateTopology == nil {
		validateTopology = reconciler.validateInstalledTopology
	}
	if err := validateTopology(ctx, transaction); err != nil {
		return false, err
	}
	if reconciler.beforeRemove != nil {
		reconciler.beforeRemove(markerPath)
	}
	current, err := os.Lstat(markerPath)
	if err != nil || !os.SameFile(markerInfo, current) {
		return false, errors.New("install transaction marker changed before reconciliation")
	}
	if err := os.Remove(markerPath); err != nil {
		return false, fmt.Errorf("remove completed install transaction marker: %w", err)
	}
	if err := syncDarwinInstallDirectory(reconciler.activeDir); err != nil {
		return false, err
	}
	if err := os.Remove(reconciler.activeDir); err != nil {
		return false, fmt.Errorf("release completed install transaction: %w", err)
	}
	if err := syncDarwinInstallDirectory(reconciler.rootDir); err != nil {
		return false, err
	}
	return true, nil
}

// The restarted client may open its dashboard before PackageKit commits the
// receipt. Keep routing clean until the broker has validated and retired that
// transaction. Reads can overlap the marker unlink/directory removal, so an
// incomplete snapshot is pending, never permission to activate routing.
func (reconciler *darwinInstallTransactionReconciler) waitForCompletion(ctx context.Context) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, _, _, exists, err := reconciler.load()
		if err == nil && !exists {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-ticker.C:
		}
	}
}

func (reconciler *darwinInstallTransactionReconciler) load() (string, os.FileInfo,
	darwinInstallTransaction, bool, error,
) {
	var transaction darwinInstallTransaction
	rootInfo, err := os.Lstat(reconciler.rootDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, transaction, false, nil
	}
	if err != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() ||
		darwinRoutingBrokerFileUID(rootInfo) != reconciler.rootUID || rootInfo.Mode().Perm() != 0o700 {
		return "", nil, transaction, false, errors.New("install transaction root is unsafe")
	}
	activeInfo, err := os.Lstat(reconciler.activeDir)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, transaction, false, nil
	}
	if err != nil || activeInfo.Mode()&os.ModeSymlink != 0 || !activeInfo.IsDir() ||
		darwinRoutingBrokerFileUID(activeInfo) != reconciler.rootUID || activeInfo.Mode().Perm() != 0o700 {
		return "", nil, transaction, false, errors.New("active install transaction directory is unsafe")
	}
	entries, err := os.ReadDir(reconciler.activeDir)
	if err != nil || len(entries) != 1 || !entries[0].Type().IsRegular() {
		return "", nil, transaction, false, errors.New("active install transaction contents are invalid")
	}
	name := entries[0].Name()
	if !strings.HasSuffix(name, ".marker") || !darwinInstallTransactionIDPattern.MatchString(strings.TrimSuffix(name, ".marker")) {
		return "", nil, transaction, false, errors.New("install transaction marker filename is invalid")
	}
	path := filepath.Join(reconciler.activeDir, name)
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", nil, transaction, false, fmt.Errorf("open install transaction marker: %w", err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		darwinRoutingBrokerFileUID(info) != reconciler.rootUID || info.Size() <= 0 ||
		info.Size() > darwinInstallTransactionMaxBytes {
		return "", nil, transaction, false, errors.New("install transaction marker is unsafe")
	}
	payload, err := io.ReadAll(io.LimitReader(file, darwinInstallTransactionMaxBytes+1))
	if err != nil || int64(len(payload)) != info.Size() {
		return "", nil, transaction, false, errors.New("install transaction marker changed while reading")
	}
	transaction, err = parseDarwinInstallTransaction(payload)
	if err != nil || name != transaction.TransactionID+".marker" {
		return "", nil, darwinInstallTransaction{}, false, errors.New("install transaction marker identity is invalid")
	}
	return path, info, transaction, true, nil
}

func (reconciler *darwinInstallTransactionReconciler) validateInstalledPayload(ctx context.Context,
	transaction darwinInstallTransaction,
) error {
	for _, directory := range []struct {
		path string
		mode fs.FileMode
	}{
		{reconciler.paths.installDir, 0o755}, {reconciler.paths.runtimeDir, 0o755},
		{reconciler.paths.stateDir, 0o700}, {reconciler.paths.launcherApp, 0o755},
		{reconciler.paths.launcherContents, 0o755}, {reconciler.paths.launcherMacOS, 0o755},
		{reconciler.paths.launcherSignatureDir, 0o755},
	} {
		info, err := os.Lstat(directory.path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() ||
			darwinRoutingBrokerFileUID(info) != reconciler.rootUID || info.Mode().Perm() != directory.mode {
			return fmt.Errorf("installed directory is unsafe: %s", directory.path)
		}
	}
	for _, file := range []struct {
		path, hash string
		mode       fs.FileMode
	}{
		{reconciler.paths.binary, transaction.CandidateBinarySHA256, 0o755},
		{reconciler.paths.uninstaller, transaction.CandidateUninstallerSHA, 0o755},
		{reconciler.paths.mutator, transaction.CandidateMutatorSHA256, 0o700},
		{reconciler.paths.brokerPlist, transaction.CandidateBrokerPlistSHA, 0o644},
		{reconciler.paths.launcherExecutable, transaction.CandidateLauncherSHA256, 0o755},
		{reconciler.paths.launcherInfo, transaction.CandidateLauncherInfoSHA256, 0o644},
		{reconciler.paths.launcherResources, transaction.CandidateLauncherResourcesSHA256, 0o644},
	} {
		if err := validateDarwinInstallFile(file.path, file.hash, file.mode, reconciler.rootUID); err != nil {
			return err
		}
	}
	for directory, expected := range map[string][]string{
		reconciler.paths.launcherApp:          {"Contents"},
		reconciler.paths.launcherContents:     {"Info.plist", "MacOS", "_CodeSignature"},
		reconciler.paths.launcherMacOS:        {"WebCook Firewall"},
		reconciler.paths.launcherSignatureDir: {"CodeResources"},
	} {
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != len(expected) {
			return fmt.Errorf("installed launcher topology is invalid: %s", directory)
		}
		for index, entry := range entries {
			if entry.Name() != expected[index] {
				return fmt.Errorf("installed launcher topology is invalid: %s", directory)
			}
		}
	}
	for _, link := range [][2]string{{reconciler.paths.binaryLink, reconciler.paths.binary},
		{reconciler.paths.uninstallerLink, reconciler.paths.uninstaller}} {
		info, err := os.Lstat(link[0])
		target, readErr := os.Readlink(link[0])
		if err != nil || readErr != nil || info.Mode()&os.ModeSymlink == 0 ||
			darwinRoutingBrokerFileUID(info) != reconciler.rootUID || target != link[1] {
			return fmt.Errorf("installed command link is unsafe: %s", link[0])
		}
	}
	for _, executable := range []string{reconciler.paths.binary, reconciler.paths.mutator,
		reconciler.paths.launcherApp} {
		if _, err := reconciler.runCommand(ctx, "/usr/bin/codesign", "--verify", "--strict", "--verbose=2", executable); err != nil {
			return fmt.Errorf("verify installed signature: %w", err)
		}
	}
	version, err := reconciler.runCommand(ctx, reconciler.paths.binary, "--version")
	if err != nil || strings.TrimSpace(string(version)) != "wcf-client "+transaction.CandidatePackageVersion {
		return errors.New("installed client version does not match transaction")
	}
	for _, field := range [][3]string{{"Label", "ai.webcook.wcf-client.routing-broker", ""},
		{"ProgramArguments.0", reconciler.paths.binary, ""}, {"ProgramArguments.1", "--darwin-routing-broker", ""},
		{"UserName", "root", ""}, {"GroupName", "wheel", ""}} {
		value, err := reconciler.runCommand(ctx, "/usr/bin/plutil", "-extract", field[0], "raw", "-o", "-", reconciler.paths.brokerPlist)
		if err != nil || strings.TrimSpace(string(value)) != field[1] {
			return errors.New("installed routing broker plist is invalid")
		}
	}
	if _, err := reconciler.runCommand(ctx, "/usr/bin/plutil", "-extract", "ProgramArguments.2", "raw", "-o", "-", reconciler.paths.brokerPlist); err == nil {
		return errors.New("installed routing broker plist has extra arguments")
	}
	launcherJSON, err := reconciler.runCommand(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", reconciler.paths.launcherInfo)
	if err != nil {
		return errors.New("installed launcher plist is unreadable")
	}
	var launcherInfo map[string]any
	if json.Unmarshal(launcherJSON, &launcherInfo) != nil || len(launcherInfo) != 13 ||
		launcherInfo["CFBundleIdentifier"] != "ai.webcook.wcf-client.launcher" ||
		launcherInfo["CFBundleExecutable"] != "WebCook Firewall" || launcherInfo["CFBundlePackageType"] != "APPL" ||
		launcherInfo["CFBundleDisplayName"] != "Bypass Gateway Client" || launcherInfo["CFBundleName"] != "Bypass Gateway Client" ||
		launcherInfo["CFBundleShortVersionString"] != transaction.CandidatePackageVersion ||
		launcherInfo["CFBundleVersion"] != transaction.CandidatePackageVersion ||
		launcherInfo["LSMinimumSystemVersion"] != "12.0" || launcherInfo["LSUIElement"] != true {
		return errors.New("installed launcher plist identity is invalid")
	}
	architectures, err := reconciler.runCommand(ctx, "/usr/bin/lipo", "-archs", reconciler.paths.launcherExecutable)
	if err != nil || !sameStringSet(strings.Fields(string(architectures)), []string{"arm64", "x86_64"}) {
		return errors.New("installed launcher architectures are invalid")
	}
	buildVersions, err := reconciler.runCommand(ctx, "/usr/bin/xcrun", "vtool", "-show-build", reconciler.paths.launcherExecutable)
	if err != nil || strings.Count(string(buildVersions), "minos 12.0") != 2 {
		return errors.New("installed launcher deployment targets are invalid")
	}
	return nil
}

func sameStringSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	seen := make(map[string]bool, len(left))
	for _, value := range left {
		seen[value] = true
	}
	for _, value := range right {
		if !seen[value] {
			return false
		}
	}
	return len(seen) == len(left)
}

func validateDarwinInstallFile(path, expectedHash string, expectedMode fs.FileMode, rootUID uint32) error {
	info, err := os.Lstat(path)
	stat, statOK := infoSyscallStat(info)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		darwinRoutingBrokerFileUID(info) != rootUID || info.Mode().Perm() != expectedMode ||
		!statOK || stat.Nlink != 1 {
		return fmt.Errorf("installed file is unsafe: %s", path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), path)
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(info, openedInfo) {
		file.Close()
		return fmt.Errorf("installed file changed while opening: %s", path)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(hasher, file)
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || hex.EncodeToString(hasher.Sum(nil)) != expectedHash {
		return fmt.Errorf("installed file hash changed: %s", path)
	}
	return nil
}

func infoSyscallStat(info os.FileInfo) (*syscall.Stat_t, bool) {
	if info == nil {
		return nil, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return stat, ok
}

func (reconciler *darwinInstallTransactionReconciler) validateCommittedReceipt(ctx context.Context,
	transaction darwinInstallTransaction,
) error {
	output, err := reconciler.runCommand(ctx, "/usr/sbin/pkgutil", "--pkg-info", darwinInstallTransactionPkgID)
	if err != nil {
		return fmt.Errorf("install receipt is not committed: %w", err)
	}
	metadata := make(map[string]string)
	seenMetadata := make(map[string]bool)
	for _, line := range strings.Split(string(output), "\n") {
		if line == "" {
			continue
		}
		key, value, found := strings.Cut(line, ": ")
		if !found || key == "" || seenMetadata[key] || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("install receipt metadata is not canonical")
		}
		seenMetadata[key] = true
		metadata[key] = value
	}
	// Current PackageKit emits an empty location for a component installed at
	// the root volume; older macOS releases emitted "/". Volume, inventory,
	// package, and version checks below remain exact.
	location := metadata["location"]
	if metadata["package-id"] != darwinInstallTransactionPkgID ||
		metadata["version"] != transaction.CandidatePackageVersion ||
		metadata["volume"] != "/" || !seenMetadata["location"] ||
		(location != "" && location != "/") {
		return errors.New("install receipt version does not match transaction")
	}
	filesOutput, err := reconciler.runCommand(ctx, "/usr/sbin/pkgutil", "--files", darwinInstallTransactionPkgID)
	if err != nil {
		return fmt.Errorf("read committed install receipt files: %w", err)
	}
	files, err := parseDarwinInstallReceiptPaths(filesOutput, false)
	if err != nil {
		return fmt.Errorf("committed receipt file inventory is invalid: %w", err)
	}
	bomOutput, err := reconciler.runCommand(ctx, "/usr/sbin/pkgutil", "--lsbom", darwinInstallTransactionPkgID)
	if err != nil {
		return fmt.Errorf("read committed install receipt BOM: %w", err)
	}
	bom, err := parseDarwinInstallReceiptPaths(bomOutput, true)
	if err != nil {
		return fmt.Errorf("committed receipt BOM inventory is invalid: %w", err)
	}
	if !sameDarwinInstallReceiptPaths(files, bom) ||
		!sameDarwinInstallReceiptPaths(files, currentDarwinInstallReceiptPaths()) {
		return errors.New("committed install receipt path and BOM inventories are not exact")
	}
	return nil
}

func parseDarwinInstallReceiptPaths(payload []byte, bom bool) (map[string]bool, error) {
	if len(payload) == 0 || len(payload) > 64<<10 || !utf8.Valid(payload) ||
		bytes.IndexByte(payload, 0) >= 0 || bytes.IndexByte(payload, '\r') >= 0 || payload[len(payload)-1] != '\n' {
		return nil, errors.New("receipt inventory bytes are invalid")
	}
	paths := make(map[string]bool)
	rootSeen := false
	for _, raw := range strings.Split(string(payload[:len(payload)-1]), "\n") {
		path := raw
		if bom {
			if raw == "." {
				if rootSeen {
					return nil, errors.New("receipt BOM has a duplicate root")
				}
				rootSeen = true
				continue
			}
			if !strings.HasPrefix(raw, "./") {
				return nil, errors.New("receipt BOM path is not canonical")
			}
			path = strings.TrimPrefix(raw, "./")
		}
		if path == "" || filepath.IsAbs(path) || filepath.Clean(path) != path ||
			path == "." || strings.HasPrefix(path, "../") || strings.Contains(path, "/../") ||
			strings.HasPrefix(path, "./") || strings.Contains(path, "/./") || paths[path] {
			return nil, errors.New("receipt path is not canonical")
		}
		paths[path] = true
	}
	if bom && !rootSeen {
		return nil, errors.New("receipt BOM root is missing")
	}
	return paths, nil
}

func sameDarwinInstallReceiptPaths(left, right map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for path := range left {
		if !right[path] {
			return false
		}
	}
	return true
}

func currentDarwinInstallReceiptPaths() map[string]bool {
	paths := []string{
		"Applications", "Applications/WebCook Firewall.app",
		"Applications/WebCook Firewall.app/Contents",
		"Applications/WebCook Firewall.app/Contents/Info.plist",
		"Applications/WebCook Firewall.app/Contents/MacOS",
		"Applications/WebCook Firewall.app/Contents/MacOS/WebCook Firewall",
		"Applications/WebCook Firewall.app/Contents/_CodeSignature",
		"Applications/WebCook Firewall.app/Contents/_CodeSignature/CodeResources",
		"Library", "Library/Application Support", "Library/Application Support/WebCook",
		"Library/Application Support/WebCook/WCF Client",
		"Library/Application Support/WebCook/WCF Client/Routing Broker",
		"Library/Application Support/WebCook/WCF Client/Run",
		"Library/Application Support/WebCook/WCF Client/bin",
		"Library/Application Support/WebCook/WCF Client/bin/wcf-client",
		"Library/Application Support/WebCook/WCF Client/bin/wcf-client-uninstall",
		"Library/Application Support/WebCook/WCF Client/uninstall.sh",
		"Library/Application Support/WebCook/WCF Client/wcf-client",
		"Library/Application Support/WebCook/WCF Client/wcf-routing-mutator",
		"Library/LaunchDaemons", "Library/LaunchDaemons/ai.webcook.wcf-client.routing-broker.plist",
	}
	result := make(map[string]bool, len(paths))
	for _, path := range paths {
		result[path] = true
	}
	return result
}

func (reconciler *darwinInstallTransactionReconciler) validateInstalledTopology(ctx context.Context,
	transaction darwinInstallTransaction,
) error {
	broker, err := reconciler.runCommand(ctx, "/bin/launchctl", "print", "system/ai.webcook.wcf-client.routing-broker")
	if err != nil || launchctlDarwinInstallField(broker, "path") != reconciler.paths.brokerPlist ||
		launchctlDarwinInstallField(broker, "program") != reconciler.paths.binary ||
		launchctlDarwinInstallField(broker, "pid") != strconv.Itoa(os.Getpid()) {
		return errors.New("committed install routing broker topology is invalid")
	}
	if _, err := os.Lstat(reconciler.paths.journal); !errors.Is(err, os.ErrNotExist) {
		return errors.New("committed install routing broker journal is not clean")
	}
	socketInfo, err := os.Lstat(reconciler.paths.socket)
	if err != nil || socketInfo.Mode()&os.ModeSymlink != 0 || socketInfo.Mode()&os.ModeSocket == 0 ||
		socketInfo.Mode().Perm() != 0o600 || darwinRoutingBrokerFileUID(socketInfo) != transaction.OwnerUID {
		return errors.New("committed install routing broker socket is unsafe")
	}
	target := fmt.Sprintf("gui/%d/ai.webcook.wcf-client", transaction.OwnerUID)
	client, clientErr := reconciler.runCommand(ctx, "/bin/launchctl", "print", target)
	clientLoaded := clientErr == nil
	clientPID := ""
	if clientLoaded && (launchctlDarwinInstallField(client, "path") != filepath.Join(transaction.OwnerHome,
		"Library/LaunchAgents/ai.webcook.wcf-client.plist") ||
		launchctlDarwinInstallField(client, "program") != reconciler.paths.binary) {
		return errors.New("committed install client service identity is invalid")
	}
	if clientLoaded {
		clientPID = launchctlDarwinInstallField(client, "pid")
		pid, parseErr := strconv.Atoi(clientPID)
		if parseErr != nil || pid <= 0 {
			return errors.New("committed install client service PID is invalid")
		}
	}
	switch transaction.PriorClientState {
	case "loaded":
		if !clientLoaded {
			return errors.New("committed install did not restore loaded client")
		}
		if err := reconciler.validateClientRuntime(ctx, transaction, clientPID); err != nil {
			return err
		}
	case "absent":
		if clientLoaded {
			return errors.New("committed install changed client launch intent")
		}
		for _, path := range []string{filepath.Join(transaction.OwnerHome, "Library/LaunchAgents/ai.webcook.wcf-client.plist"),
			filepath.Join(transaction.OwnerHome, ".wcf/client-config.json")} {
			if _, statErr := os.Lstat(path); !errors.Is(statErr, os.ErrNotExist) {
				return errors.New("fresh committed install created client profile state")
			}
		}
	case "unloaded":
		if clientLoaded {
			return errors.New("committed install changed unloaded client intent")
		}
		if err := reconciler.validateNoForegroundRuntime(ctx, transaction); err != nil {
			return err
		}
	case "foreground":
		if clientLoaded {
			return errors.New("committed foreground install loaded a client service")
		}
		if err := reconciler.validateForegroundRuntime(ctx, transaction); err != nil {
			return err
		}
	}
	return nil
}

func (reconciler *darwinInstallTransactionReconciler) validateNoForegroundRuntime(ctx context.Context,
	transaction darwinInstallTransaction,
) error {
	lockPath := filepath.Join(transaction.OwnerHome, ".wcf/.client-instance.lock")
	lockInfo, err := os.Lstat(lockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || lockInfo.Mode()&os.ModeSymlink != 0 || !lockInfo.Mode().IsRegular() ||
		darwinRoutingBrokerFileUID(lockInfo) != transaction.OwnerUID || lockInfo.Mode().Perm() != 0o600 {
		return errors.New("committed unloaded client lock is unsafe")
	}
	output, err := reconciler.runCommand(ctx, "/usr/sbin/lsof", "-t", lockPath)
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) && exitError.ExitCode() == 1 &&
			strings.TrimSpace(string(output)) == "" {
			return nil
		}
		return errors.New("committed unloaded client lock ownership could not be inspected")
	}
	if strings.TrimSpace(string(output)) != "" {
		return errors.New("committed unloaded install has a foreground client")
	}
	return nil
}

func (reconciler *darwinInstallTransactionReconciler) validateForegroundRuntime(ctx context.Context,
	transaction darwinInstallTransaction,
) error {
	return reconciler.validateClientRuntime(ctx, transaction, "")
}

func (reconciler *darwinInstallTransactionReconciler) validateClientRuntime(ctx context.Context,
	transaction darwinInstallTransaction, expectedPID string,
) error {
	configPath := filepath.Join(transaction.OwnerHome, ".wcf/client-config.json")
	lockPath := filepath.Join(transaction.OwnerHome, ".wcf/.client-instance.lock")
	for _, file := range []struct {
		path string
		mode fs.FileMode
	}{{configPath, 0o600}, {lockPath, 0o600}} {
		info, err := os.Lstat(file.path)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
			darwinRoutingBrokerFileUID(info) != transaction.OwnerUID || info.Mode().Perm() != file.mode {
			return errors.New("committed foreground client profile is unsafe")
		}
	}
	pidOutput, err := reconciler.runCommand(ctx, "/usr/sbin/lsof", "-t", lockPath)
	pidText := strings.TrimSpace(string(pidOutput))
	pid, parseErr := strconv.Atoi(pidText)
	if err != nil || parseErr != nil || pid <= 0 || strings.Contains(pidText, "\n") ||
		(expectedPID != "" && pidText != expectedPID) {
		return errors.New("committed client lock ownership is invalid")
	}
	uidOutput, err := reconciler.runCommand(ctx, "/bin/ps", "-p", pidText, "-o", "uid=")
	if err != nil || strings.TrimSpace(string(uidOutput)) != strconv.FormatUint(uint64(transaction.OwnerUID), 10) {
		return errors.New("committed client process owner is invalid")
	}
	executableOutput, err := reconciler.runCommand(ctx, "/bin/ps", "-p", pidText, "-o", "comm=")
	if err != nil || strings.TrimSpace(string(executableOutput)) != reconciler.paths.binary {
		return errors.New("committed client executable is invalid")
	}
	dashboardOutput, err := reconciler.runCommand(ctx, "/usr/bin/plutil", "-extract", "dashboard_addr", "raw", "-o", "-", configPath)
	dashboard := strings.TrimSpace(string(dashboardOutput))
	if err != nil || dashboard == "" {
		dashboard = "127.0.0.1:8401"
	}
	host, port, splitErr := net.SplitHostPort(dashboard)
	if splitErr != nil || port == "" {
		return errors.New("committed client dashboard address is invalid")
	}
	parsedPort, parsePortErr := strconv.Atoi(port)
	parsedIP := net.ParseIP(host)
	if parsePortErr != nil || parsedPort < 1 || parsedPort > 65535 ||
		(host != "localhost" && (parsedIP == nil || !parsedIP.IsLoopback())) {
		return errors.New("committed client dashboard address is not exact loopback")
	}
	listenerOutput, err := reconciler.runCommand(ctx, "/usr/sbin/lsof", "-nP", "-iTCP:"+port, "-sTCP:LISTEN", "-t")
	if err != nil || strings.TrimSpace(string(listenerOutput)) != pidText {
		return errors.New("committed client listener is invalid")
	}
	healthOutput, err := reconciler.runCommand(ctx, "/usr/bin/curl", "--noproxy", "*", "--silent",
		"--show-error", "--fail", "--max-time", "3", "http://"+dashboard+"/api/health")
	if err != nil {
		return errors.New("committed client health endpoint is unavailable")
	}
	var health struct {
		Status  string `json:"status"`
		Version string `json:"version"`
	}
	if json.Unmarshal(healthOutput, &health) != nil || health.Status != "ok" ||
		health.Version != transaction.CandidatePackageVersion {
		return errors.New("committed client health identity is invalid")
	}
	return nil
}

func launchctlDarwinInstallField(payload []byte, field string) string {
	prefix := field + " = "
	value := ""
	for _, line := range strings.Split(string(payload), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) {
			if value != "" {
				return ""
			}
			value = strings.TrimPrefix(trimmed, prefix)
		}
	}
	return value
}

func runBoundedDarwinInstallCommand(ctx context.Context, name string, arguments ...string) ([]byte, error) {
	commandContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := exec.CommandContext(commandContext, name, arguments...)
	output := &darwinRoutingBrokerOwnerLookupBuffer{remaining: 128 * 1024}
	command.Stdout = output
	command.Stderr = output
	err := command.Run()
	if commandContext.Err() != nil {
		return nil, commandContext.Err()
	}
	if output.truncated {
		return nil, errors.New("install verification output exceeded its bound")
	}
	return append([]byte(nil), output.buffer.Bytes()...), err
}

func syncDarwinInstallDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
