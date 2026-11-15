//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

const darwinInstallTestGUID = "11111111-1111-1111-1111-111111111111"

func canonicalDarwinInstallTestMarker(phase, id string, uid uint32) []byte {
	hashA := strings.Repeat("a", 64)
	hashB := strings.Repeat("b", 64)
	hashC := strings.Repeat("c", 64)
	hashD := strings.Repeat("d", 64)
	hashE := strings.Repeat("e", 64)
	hashF := strings.Repeat("f", 64)
	hashG := strings.Repeat("0", 64)
	landedHashA, landedVersion, landedHashB, landedHashC, landedHashD := "", "", "", "", ""
	landedHashE, landedHashF, landedHashG := "", "", ""
	if phase == "awaiting_receipt" {
		landedHashA, landedVersion = hashA, "1.2.3"
		landedHashB, landedHashC, landedHashD = hashB, hashC, hashD
		landedHashE, landedHashF, landedHashG = hashE, hashF, hashG
	}
	return []byte(fmt.Sprintf(
		"schema=3\nphase=%s\nowner_user=fixture\nowner_uid=%d\nowner_home=/Users/fixture\nowner_generated_uid=%s\n"+
			"prior_install=fresh\nprior_package_version=\nprior_client_state=absent\nprior_broker_state=absent\n"+
			"prior_binary_sha256=\nprior_binary_mode=\nprior_binary_version=\n"+
			"prior_uninstaller_sha256=\nprior_uninstaller_mode=\nprior_mutator_sha256=\nprior_mutator_mode=\n"+
			"prior_broker_plist_sha256=\nprior_broker_plist_mode=\n"+
			"prior_launcher_state=absent\nprior_launcher_sha256=\nprior_launcher_mode=\n"+
			"prior_launcher_info_sha256=\nprior_launcher_info_mode=\n"+
			"prior_launcher_resources_sha256=\nprior_launcher_resources_mode=\n"+
			"candidate_package_version=1.2.3\ncandidate_binary_sha256=%s\n"+
			"candidate_uninstaller_sha256=%s\ncandidate_mutator_sha256=%s\ncandidate_broker_plist_sha256=%s\n"+
			"candidate_launcher_sha256=%s\ncandidate_launcher_info_sha256=%s\n"+
			"candidate_launcher_resources_sha256=%s\n"+
			"landed_binary_sha256=%s\nlanded_binary_version=%s\nlanded_uninstaller_sha256=%s\n"+
			"landed_mutator_sha256=%s\nlanded_broker_plist_sha256=%s\n"+
			"landed_launcher_sha256=%s\nlanded_launcher_info_sha256=%s\n"+
			"landed_launcher_resources_sha256=%s\ntransaction_id=%s\nend=1\n",
		phase, uid, darwinInstallTestGUID, hashA, hashB, hashC, hashD, hashE, hashF, hashG,
		landedHashA, landedVersion, landedHashB, landedHashC, landedHashD,
		landedHashE, landedHashF, landedHashG, id))
}

func TestParseDarwinInstallTransactionCanonicalPhases(t *testing.T) {
	for _, phase := range []string{"prepared", "quiesced", "recovery_pending", "awaiting_receipt"} {
		t.Run(phase, func(t *testing.T) {
			transaction, err := parseDarwinInstallTransaction(canonicalDarwinInstallTestMarker(
				phase, strings.Repeat("1", 32), uint32(os.Getuid())))
			if err != nil {
				t.Fatal(err)
			}
			if transaction.Phase != phase || transaction.OwnerUID != uint32(os.Getuid()) {
				t.Fatalf("unexpected parsed transaction: %+v", transaction)
			}
		})
	}
}

func TestParseDarwinInstallTransactionRejectsNoncanonicalAndImpossibleState(t *testing.T) {
	canonical := string(canonicalDarwinInstallTestMarker("quiesced", strings.Repeat("2", 32), uint32(os.Getuid())))
	for name, payload := range map[string]string{
		"trailing":        canonical + "extra=1\n",
		"duplicate":       strings.Replace(canonical, "owner_home=/Users/fixture", "owner_user=fixture", 1),
		"fresh-loaded":    strings.Replace(canonical, "prior_client_state=absent", "prior_client_state=loaded", 1),
		"foreign-hash":    strings.Replace(canonical, "candidate_binary_sha256="+strings.Repeat("a", 64), "candidate_binary_sha256=foreign", 1),
		"quiesced-landed": strings.Replace(canonical, "landed_binary_sha256=", "landed_binary_sha256="+strings.Repeat("a", 64), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseDarwinInstallTransaction([]byte(payload)); err == nil {
				t.Fatal("invalid install transaction was accepted")
			}
		})
	}
}

func newDarwinInstallTestReconciler(t *testing.T, marker []byte) (*darwinInstallTransactionReconciler, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	active := filepath.Join(root, "active")
	if err := os.Mkdir(active, 0o700); err != nil {
		t.Fatal(err)
	}
	transaction, err := parseDarwinInstallTransaction(marker)
	if err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(active, transaction.TransactionID+".marker")
	if err := os.WriteFile(markerPath, marker, 0o600); err != nil {
		t.Fatal(err)
	}
	reconciler := &darwinInstallTransactionReconciler{
		rootDir: root, activeDir: active, rootUID: uint32(os.Getuid()),
		validateOwner:    func(darwinRoutingBrokerInstallationOwner) error { return nil },
		validatePayload:  func(context.Context, darwinInstallTransaction) error { return nil },
		validateReceipt:  func(context.Context, darwinInstallTransaction) error { return nil },
		validateTopology: func(context.Context, darwinInstallTransaction) error { return nil },
	}
	return reconciler, markerPath
}

func darwinInstallTestOwner() darwinRoutingBrokerInstallationOwner {
	return darwinRoutingBrokerInstallationOwner{
		UserName: "fixture", UID: uint32(os.Getuid()), Home: "/Users/fixture", GeneratedUID: darwinInstallTestGUID,
	}
}

func TestDarwinInstallTransactionWaitRejectsPendingAndUnsafeState(t *testing.T) {
	for _, phase := range []string{"prepared", "quiesced", "recovery_pending", "awaiting_receipt", "corrupt", "unlink_window"} {
		t.Run(phase, func(t *testing.T) {
			markerPhase := phase
			if phase == "corrupt" || phase == "unlink_window" {
				markerPhase = "awaiting_receipt"
			}
			reconciler, path := newDarwinInstallTestReconciler(t,
				canonicalDarwinInstallTestMarker(markerPhase, strings.Repeat("3", 32), uint32(os.Getuid())))
			if phase == "corrupt" {
				if err := os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if phase == "unlink_window" {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer cancel()
			if err := reconciler.waitForCompletion(ctx); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("pending/unsafe install allowed routing: %v", err)
			}
			if _, err := os.Stat(reconciler.activeDir); err != nil {
				t.Fatalf("wait mutated the transaction: %v", err)
			}
		})
	}
}

func TestDarwinInstallTransactionReconcilerRemovesOnlyAwaitingReceiptID(t *testing.T) {
	marker := canonicalDarwinInstallTestMarker("awaiting_receipt", strings.Repeat("3", 32), uint32(os.Getuid()))
	reconciler, markerPath := newDarwinInstallTestReconciler(t, marker)
	reconciled, err := reconciler.reconcile(context.Background(), darwinInstallTestOwner())
	if err != nil || !reconciled {
		t.Fatalf("reconcile = %v, %v", reconciled, err)
	}
	if _, err := os.Lstat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("marker remains: %v", err)
	}
	if _, err := os.Lstat(reconciler.activeDir); !os.IsNotExist(err) {
		t.Fatalf("active lock remains: %v", err)
	}
	if _, err := os.Lstat(reconciler.rootDir); err != nil {
		t.Fatalf("permanent root removed: %v", err)
	}
}

func TestDarwinInstallTransactionReconcilerRetainsMarkerUntilReceiptCommits(t *testing.T) {
	marker := canonicalDarwinInstallTestMarker("awaiting_receipt", strings.Repeat("7", 32), uint32(os.Getuid()))
	reconciler, markerPath := newDarwinInstallTestReconciler(t, marker)
	receiptCommitted := false
	topologyChecks := 0
	reconciler.validateReceipt = func(context.Context, darwinInstallTransaction) error {
		if !receiptCommitted {
			return fmt.Errorf("receipt has not committed")
		}
		return nil
	}
	reconciler.validateTopology = func(context.Context, darwinInstallTransaction) error {
		topologyChecks++
		return nil
	}

	reconciled, err := reconciler.reconcile(context.Background(), darwinInstallTestOwner())
	if err == nil || reconciled {
		t.Fatalf("uncommitted receipt reconcile = %v, %v", reconciled, err)
	}
	if topologyChecks != 0 {
		t.Fatalf("topology validated before receipt commit: %d", topologyChecks)
	}
	if _, statErr := os.Lstat(markerPath); statErr != nil {
		t.Fatalf("uncommitted marker was not retained: %v", statErr)
	}

	receiptCommitted = true
	reconciled, err = reconciler.reconcile(context.Background(), darwinInstallTestOwner())
	if err != nil || !reconciled {
		t.Fatalf("committed receipt reconcile = %v, %v", reconciled, err)
	}
	if topologyChecks != 1 {
		t.Fatalf("topology checks = %d, want 1", topologyChecks)
	}
	if _, statErr := os.Lstat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("committed marker remains: %v", statErr)
	}
	if _, statErr := os.Lstat(reconciler.rootDir); statErr != nil {
		t.Fatalf("permanent transaction root removed: %v", statErr)
	}
}

func TestDarwinInstallTransactionCommittedReceiptUsesSupportedExactInventories(t *testing.T) {
	paths := currentDarwinInstallReceiptPaths()
	ordered := make([]string, 0, len(paths))
	for path := range paths {
		ordered = append(ordered, path)
	}
	sort.Strings(ordered)
	files := strings.Join(ordered, "\n") + "\n"
	bomLines := []string{"."}
	for _, path := range ordered {
		bomLines = append(bomLines, "./"+path)
	}
	bom := strings.Join(bomLines, "\n") + "\n"
	for name, location := range map[string]string{"current empty root": "", "legacy slash root": "/"} {
		t.Run(name, func(t *testing.T) {
			commands := make([]string, 0, 3)
			reconciler := &darwinInstallTransactionReconciler{
				runCommand: func(_ context.Context, executable string, arguments ...string) ([]byte, error) {
					if executable != "/usr/sbin/pkgutil" || len(arguments) != 2 ||
						arguments[1] != darwinInstallTransactionPkgID {
						t.Fatalf("unexpected receipt command: %s %q", executable, arguments)
					}
					commands = append(commands, arguments[0])
					switch arguments[0] {
					case "--pkg-info":
						return []byte("package-id: ai.webcook.wcf-client\nversion: 1.2.3\nvolume: /\nlocation: " + location + "\ninstall-time: 123\n"), nil
					case "--files":
						return []byte(files), nil
					case "--lsbom":
						return []byte(bom), nil
					default:
						t.Fatalf("unsupported pkgutil command used: %s", arguments[0])
						return nil, nil
					}
				},
			}
			if err := reconciler.validateCommittedReceipt(context.Background(), darwinInstallTransaction{
				CandidatePackageVersion: "1.2.3",
			}); err != nil {
				t.Fatal(err)
			}
			if got, want := strings.Join(commands, ","), "--pkg-info,--files,--lsbom"; got != want {
				t.Fatalf("receipt commands = %s, want %s", got, want)
			}
		})
	}

	for name, payload := range map[string][]byte{
		"missing newline": []byte("Library"),
		"absolute path":   []byte("/Library\n"),
		"parent path":     []byte("Library/../usr\n"),
		"duplicate":       []byte("Library\nLibrary\n"),
		"bom no root":     []byte("./Library\n"),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseDarwinInstallReceiptPaths(payload, name == "bom no root")
			if err == nil {
				t.Fatal("invalid receipt inventory was accepted")
			}
		})
	}
}

func TestDarwinInstallTransactionCommittedReceiptRejectsInvalidRootLocation(t *testing.T) {
	for name, metadata := range map[string]string{
		"non-root":         "package-id: ai.webcook.wcf-client\nversion: 1.2.3\nvolume: /\nlocation: /Applications\ninstall-time: 123\n",
		"missing":          "package-id: ai.webcook.wcf-client\nversion: 1.2.3\nvolume: /\ninstall-time: 123\n",
		"duplicate empty":  "package-id: ai.webcook.wcf-client\nversion: 1.2.3\nvolume: /\nlocation: \nlocation: \ninstall-time: 123\n",
		"duplicate legacy": "package-id: ai.webcook.wcf-client\nversion: 1.2.3\nvolume: /\nlocation: /\nlocation: /\ninstall-time: 123\n",
	} {
		t.Run(name, func(t *testing.T) {
			reconciler := &darwinInstallTransactionReconciler{
				runCommand: func(_ context.Context, executable string, arguments ...string) ([]byte, error) {
					if executable != "/usr/sbin/pkgutil" || len(arguments) != 2 ||
						arguments[0] != "--pkg-info" || arguments[1] != darwinInstallTransactionPkgID {
						t.Fatalf("unexpected receipt command: %s %q", executable, arguments)
					}
					return []byte(metadata), nil
				},
			}
			if err := reconciler.validateCommittedReceipt(context.Background(), darwinInstallTransaction{
				CandidatePackageVersion: "1.2.3",
			}); err == nil {
				t.Fatal("invalid root receipt location was accepted")
			}
		})
	}
}

func TestDarwinInstallTransactionFileInfoUsesOSStatRepresentation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "candidate")
	if err := os.WriteFile(path, []byte("candidate"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := infoSyscallStat(info)
	if !ok || stat == nil {
		t.Fatal("os.FileInfo syscall stat was not recognized")
	}
	if stat.Nlink != 1 {
		t.Fatalf("link count = %d, want 1", stat.Nlink)
	}
}

func TestDarwinInstallTransactionReconcilerPreservesSameIDReplacement(t *testing.T) {
	id := strings.Repeat("4", 32)
	reconciler, markerPath := newDarwinInstallTestReconciler(t,
		canonicalDarwinInstallTestMarker("awaiting_receipt", id, uint32(os.Getuid())))
	replacement := canonicalDarwinInstallTestMarker("prepared", id, uint32(os.Getuid()))
	reconciler.beforeRemove = func(path string) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, replacement, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reconciled, err := reconciler.reconcile(context.Background(), darwinInstallTestOwner())
	if err == nil || reconciled {
		t.Fatalf("replacement reconcile = %v, %v", reconciled, err)
	}
	got, readErr := os.ReadFile(markerPath)
	if readErr != nil || string(got) != string(replacement) {
		t.Fatalf("replacement was not preserved: %v", readErr)
	}
}

func TestDarwinInstallTransactionReconcilerPreservesDifferentIDInterleaving(t *testing.T) {
	reconciler, _ := newDarwinInstallTestReconciler(t,
		canonicalDarwinInstallTestMarker("awaiting_receipt", strings.Repeat("5", 32), uint32(os.Getuid())))
	newID := strings.Repeat("6", 32)
	newPath := filepath.Join(reconciler.activeDir, newID+".marker")
	reconciler.beforeRemove = func(string) {
		if err := os.WriteFile(newPath, canonicalDarwinInstallTestMarker("prepared", newID, uint32(os.Getuid())), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reconciled, err := reconciler.reconcile(context.Background(), darwinInstallTestOwner())
	if err == nil || reconciled {
		t.Fatalf("interleaved reconcile = %v, %v", reconciled, err)
	}
	if _, statErr := os.Lstat(newPath); statErr != nil {
		t.Fatalf("new transaction was removed: %v", statErr)
	}
}

func TestDarwinInstallTransactionUnloadedRuntimeInspectionFailsClosed(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(home, ".wcf")
	if err := os.Mkdir(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(profile, ".client-instance.lock")
	if err := os.WriteFile(lockPath, []byte("lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	exitOne := exec.Command("/usr/bin/false").Run()
	if exitOne == nil {
		t.Fatal("could not create an exit-status-one fixture")
	}
	transaction := darwinInstallTransaction{OwnerHome: home, OwnerUID: uint32(os.Getuid())}
	tests := []struct {
		name    string
		output  []byte
		err     error
		wantErr bool
	}{
		{name: "canonical no match", err: exitOne},
		{name: "successful empty inspection"},
		{name: "active holder", output: []byte("123\n"), wantErr: true},
		{name: "lsof unavailable", err: fmt.Errorf("injected failure"), wantErr: true},
		{name: "exit one with diagnostics", output: []byte("warning\n"), err: exitOne, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reconciler := &darwinInstallTransactionReconciler{
				runCommand: func(context.Context, string, ...string) ([]byte, error) {
					return test.output, test.err
				},
			}
			err := reconciler.validateNoForegroundRuntime(context.Background(), transaction)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateNoForegroundRuntime error = %v, wantErr=%t", err, test.wantErr)
			}
		})
	}
}

func TestDarwinInstallTransactionUnloadedRuntimeRejectsUnsafeLock(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(home, ".wcf")
	if err := os.Mkdir(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(profile, "target")
	if err := os.WriteFile(target, []byte("lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(profile, ".client-instance.lock")); err != nil {
		t.Fatal(err)
	}
	reconciler := &darwinInstallTransactionReconciler{
		runCommand: func(context.Context, string, ...string) ([]byte, error) {
			t.Fatal("unsafe lock reached lsof")
			return nil, nil
		},
	}
	err := reconciler.validateNoForegroundRuntime(context.Background(), darwinInstallTransaction{
		OwnerHome: home, OwnerUID: uint32(os.Getuid()),
	})
	if err == nil {
		t.Fatal("unsafe unloaded-runtime lock was accepted")
	}
}

func TestDarwinInstallTransactionClientRuntimeBindsProcessAndHealth(t *testing.T) {
	home := t.TempDir()
	profile := filepath.Join(home, ".wcf")
	if err := os.Mkdir(profile, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(profile, "client-config.json"),
		filepath.Join(profile, ".client-instance.lock"),
	} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(t.TempDir(), "wcf-client")
	transaction := darwinInstallTransaction{
		OwnerHome: home, OwnerUID: uint32(os.Getuid()), CandidatePackageVersion: "1.2.3",
	}
	tests := []struct {
		name     string
		override map[string][]byte
		wantErr  bool
	}{
		{name: "exact runtime"},
		{name: "launchd PID differs from lock", override: map[string][]byte{"lsof-lock": []byte("4343\n")}, wantErr: true},
		{name: "foreign owner", override: map[string][]byte{"ps-uid": []byte("999\n")}, wantErr: true},
		{name: "foreign executable", override: map[string][]byte{"ps-comm": []byte("/tmp/foreign\n")}, wantErr: true},
		{name: "foreign listener", override: map[string][]byte{"lsof-listener": []byte("4343\n")}, wantErr: true},
		{name: "wrong health version", override: map[string][]byte{"curl": []byte(`{"status":"ok","version":"9.9.9"}`)}, wantErr: true},
		{name: "non-loopback dashboard", override: map[string][]byte{"plutil": []byte("192.0.2.1:8401\n")}, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			responses := map[string][]byte{
				"lsof-lock":     []byte("4242\n"),
				"ps-uid":        []byte(fmt.Sprintf("%d\n", os.Getuid())),
				"ps-comm":       []byte(binary + "\n"),
				"plutil":        []byte("127.0.0.1:8401\n"),
				"lsof-listener": []byte("4242\n"),
				"curl":          []byte(`{"status":"ok","version":"1.2.3"}`),
			}
			for key, value := range test.override {
				responses[key] = value
			}
			reconciler := &darwinInstallTransactionReconciler{
				paths: darwinInstallTransactionPaths{binary: binary},
				runCommand: func(_ context.Context, executable string, arguments ...string) ([]byte, error) {
					key := ""
					switch executable {
					case "/bin/ps":
						if len(arguments) == 4 && arguments[3] == "uid=" {
							key = "ps-uid"
						} else if len(arguments) == 4 && arguments[3] == "comm=" {
							key = "ps-comm"
						}
					case "/usr/bin/plutil":
						key = "plutil"
					case "/usr/bin/curl":
						key = "curl"
					case "/usr/sbin/lsof":
						switch {
						case len(arguments) == 2 && arguments[0] == "-t":
							key = "lsof-lock"
						default:
							key = "lsof-listener"
						}
					}
					payload, ok := responses[key]
					if !ok {
						return nil, fmt.Errorf("unexpected command: %s %q", executable, arguments)
					}
					return payload, nil
				},
			}
			err := reconciler.validateClientRuntime(context.Background(), transaction, "4242")
			if (err != nil) != test.wantErr {
				t.Fatalf("validateClientRuntime error = %v, wantErr=%t", err, test.wantErr)
			}
		})
	}
}
