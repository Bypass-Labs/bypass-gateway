// main.go — WCF Client entry point.
//
// The WCF Client is a local inspection proxy that can sync organization policy
// from a WCF Gateway. It runs on end-user workstations and is configured via
// App ID + Tenant URL (HYPR-style enrollment).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var (
	version = "dev"
	buildID = "dev"
)

func main() {
	args, command, err := parseUserCommand(os.Args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Args = args
	if command.kind == userCommandRun || command.kind == userCommandDoctor {
		code := executeUserCommand(command, os.Stdout, os.Stderr)
		if code != 0 {
			os.Exit(code)
		}
		return
	}
	// Package-owned platform helpers must dispatch before flag registration,
	// logging, or profile-path evaluation. Privileged broker mode must never
	// create state in root's home, and watchdog mode must not start the client.
	if handled, err := runInternalDarwinRoutingModeIfRequested(os.Args); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	mode := flag.String("mode", "", "Client mode: 'selfserve', 'org', or 'guest'")
	gatewayURL := flag.String("gateway-url", "", "Bypass Gateway URL for self-serve login (default https://gateway.webcook.app)")
	tenantURL := flag.String("tenant-url", "", "Organization gateway URL (e.g. https://wcf.company.com)")
	appID := flag.String("app-id", "", "Organization App ID")
	authToken := flag.String("auth-token", "", "Pre-provisioned auth token (optional)")
	listen := flag.String("listen", "", "Local proxy address (default localhost:8400)")
	dashboard := flag.String("dashboard", "", "Dashboard address (default localhost:8401)")
	install := flag.Bool("install", false, "Install the platform background service (unavailable for Windows per-user routing)")
	remove := flag.Bool("remove", false, "Remove the platform background service")
	clearProxy := flag.Bool("clear-proxy", false, "Undo any system proxy this client set, then exit (used by the uninstaller)")
	uninstallCleanup := flag.Bool("uninstall-cleanup", false, "Remove proxy settings, CA trust, local CA material, and persisted credentials, then exit")
	removeUpgradeState := flag.Bool("remove-upgrade-state", false, "Also remove any MSI upgrade recovery state (valid only with --uninstall-cleanup)")
	prepareUpgrade := flag.Bool("prepare-upgrade", false, "Back up durable client state before an MSI major upgrade, then exit")
	restoreUpgrade := flag.Bool("restore-upgrade", false, "Restore durable client state after an MSI major upgrade, then exit")
	validateMSIContext := flag.Bool("validate-msi-user-context", false, "Validate that MSI maintenance is running in the interactive WCF user's context, then exit")
	expectedMSIUserSID := flag.String("expected-msi-user-sid", "", "Expected Windows Installer user SID (MSI internal use only)")
	requireLegacyProfile := flag.Bool("require-legacy-profile", false, "Require current-user profile proof while assigning a legacy MSI owner")
	validateUninstallState := flag.Bool("validate-uninstall-state", false, "Validate uninstall ownership evidence without mutation, then exit")
	prepareUninstall := flag.Bool("prepare-uninstall", false, "Create the rollback-safe MSI uninstall snapshot, then exit")
	rollbackUninstall := flag.Bool("rollback-uninstall", false, "Restore an interrupted MSI uninstall snapshot, then exit")
	commitUninstall := flag.Bool("commit-uninstall", false, "Durably commit per-user MSI uninstall cleanup, then exit")
	finalizeUninstall := flag.Bool("finalize-uninstall", false, "Finalize committed MSI uninstall residue, then exit")
	transactionalUninstall := flag.Bool("transactional-uninstall", false, "Use an already prepared MSI uninstall transaction")
	msiMachineTrustRecover := flag.Bool("msi-machine-trust-recover", false, "MSI internal interrupted machine CA trust recovery mode")
	msiMachineTrustBegin := flag.Bool("msi-machine-trust-begin", false, "MSI internal machine CA trust cleanup mode")
	msiMachineTrustRollback := flag.Bool("msi-machine-trust-rollback", false, "MSI internal machine CA trust rollback mode")
	msiMachineTrustCommit := flag.Bool("msi-machine-trust-commit", false, "MSI internal machine CA trust commit mode")
	msiMachineInstallRootFinalize := flag.Bool("msi-machine-install-root-finalize", false, "MSI internal empty machine install registry cleanup mode")
	enrollOnly := flag.Bool("enroll-only", false, "Enroll this installation with --tenant-url and --app-id, persist the result, then exit")
	windowsCATrustHelper := flag.String("windows-ca-trust-helper", "", "Internal Windows CA trust mutation mode")
	windowsCATrustLauncher := flag.String("windows-ca-trust-launcher", "", "Internal Windows CA trust elevation launcher")
	linuxCATrustHelper := flag.String("linux-ca-trust-helper", "", "Internal Linux CA trust mutation mode")
	ver := flag.Bool("version", false, "Print version and exit")
	flag.Parse()
	machineTrustModes := 0
	machineTrustAction := ""
	for action, selected := range map[string]bool{
		"recover": *msiMachineTrustRecover, "begin": *msiMachineTrustBegin,
		"rollback": *msiMachineTrustRollback, "commit": *msiMachineTrustCommit,
		"finalize-install-root": *msiMachineInstallRootFinalize,
	} {
		if selected {
			machineTrustModes++
			machineTrustAction = action
		}
	}
	if machineTrustModes != 0 {
		if machineTrustModes != 1 || *windowsCATrustHelper != "" || *windowsCATrustLauncher != "" || *linuxCATrustHelper != "" {
			fmt.Fprintln(os.Stderr, "conflicting internal Windows CA trust modes")
			os.Exit(2)
		}
		if err := runMSIMachineTrustAction(machineTrustAction); err != nil {
			fmt.Fprintln(os.Stderr, err)
			if machineTrustAction == "commit" {
				return
			}
			os.Exit(1)
		}
		return
	}

	// Internal trust modes run before logging or any configDir evaluation. An
	// over-the-shoulder UAC administrator must never create or mutate WCF state
	// in the administrator's profile before the installed owner is validated.
	if *windowsCATrustHelper != "" || *windowsCATrustLauncher != "" || *linuxCATrustHelper != "" {
		trustModeCount := 0
		for _, selected := range []bool{
			*windowsCATrustHelper != "",
			*windowsCATrustLauncher != "",
			*linuxCATrustHelper != "",
		} {
			if selected {
				trustModeCount++
			}
		}
		if trustModeCount != 1 {
			fmt.Fprintln(os.Stderr, "conflicting internal CA trust modes")
			os.Exit(2)
		}
		var err error
		processExitCode := windowsCATrustProcessExitCode
		switch {
		case *windowsCATrustHelper != "":
			err = runWindowsCATrustHelperMode(*windowsCATrustHelper)
		case *windowsCATrustLauncher != "":
			err = runWindowsCATrustLauncherMode(*windowsCATrustLauncher)
		default:
			err = runLinuxCATrustHelperMode(*linuxCATrustHelper)
			processExitCode = linuxCATrustProcessExitCode
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(processExitCode(err))
		}
		return
	}

	if *ver {
		fmt.Println("wcf-client", version)
		return
	}
	// This guard intentionally runs before logging or configDir evaluation. A
	// per-machine MSI launched by SYSTEM must not create, back up, or clean the
	// service account's profile while the real user's HKCU routing remains live.
	if *validateMSIContext {
		if err := validateMSIUserContext(*expectedMSIUserSID, *requireLegacyProfile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if !*validateUninstallState {
			return
		}
	}
	if *validateUninstallState {
		if err := validateClientUninstallState(configDir()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// The MSI commit finalizer must not reopen the profile log it is deleting.
	// All rollback-capable cleanup has already committed at this point, so an
	// inconclusive final pass retains residue for a later retry and exits without
	// trying to make the completed MSI transaction fail retroactively.
	if *finalizeUninstall {
		stateDir := configDir()
		if err := finalizeClientUninstallState(stateDir); err != nil {
			fmt.Fprintln(os.Stderr, "uninstall state finalized with residue:", err)
			return
		}
		if err := finalizeClientUninstallProfile(stateDir); err != nil {
			fmt.Fprintln(os.Stderr, "uninstall profile finalized with residue:", err)
			return
		}
		fmt.Fprintln(os.Stderr, "uninstall state finalized")
		return
	}

	// Set up logging: stderr + log file in config directory.
	logWriter := setupLogFile()
	slog.SetDefault(slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: slog.LevelInfo})))

	slog.Info("wcf_client_starting", "version", version, "pid", os.Getpid())
	if *removeUpgradeState && !*uninstallCleanup {
		slog.Error("upgrade_state_cleanup_mode_invalid")
		fmt.Fprintln(os.Stderr, "--remove-upgrade-state requires --uninstall-cleanup")
		os.Exit(2)
	}
	if *transactionalUninstall && !*uninstallCleanup {
		slog.Error("transactional_uninstall_mode_invalid")
		fmt.Fprintln(os.Stderr, "--transactional-uninstall requires --uninstall-cleanup")
		os.Exit(2)
	}
	if *prepareUpgrade && *restoreUpgrade {
		slog.Error("upgrade_state_mode_conflict")
		fmt.Fprintln(os.Stderr, "--prepare-upgrade and --restore-upgrade cannot be used together")
		os.Exit(2)
	}
	if *prepareUpgrade {
		release, err := acquireClientInstanceLock(configDir())
		if err != nil {
			slog.Error("upgrade_state_profile_busy", "err", err)
			os.Exit(1)
		}
		defer release()
		if err := prepareClientUpgradeState(configDir()); err != nil {
			slog.Error("upgrade_state_backup_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("upgrade_state_backup_ready", "path", clientUpgradeBackupDir(configDir()))
		return
	}
	if *restoreUpgrade {
		release, err := acquireClientInstanceLock(configDir())
		if err != nil {
			slog.Error("upgrade_state_profile_busy", "err", err)
			os.Exit(1)
		}
		defer release()
		if err := restoreClientUpgradeState(configDir()); err != nil {
			slog.Error("upgrade_state_restore_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("upgrade_state_restored")
		return
	}
	if *prepareUninstall {
		if err := prepareClientUninstallState(configDir()); err != nil {
			slog.Error("uninstall_state_prepare_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("uninstall_state_ready", "path", clientUninstallBackupDir(configDir()))
		return
	}
	if *rollbackUninstall {
		if err := rollbackClientUninstallState(configDir()); err != nil {
			slog.Error("uninstall_state_rollback_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("uninstall_state_rolled_back")
		return
	}
	if *commitUninstall {
		if err := commitClientUninstallState(configDir()); err != nil {
			var residue *committedUninstallCleanupError
			if errors.As(err, &residue) {
				slog.Warn("uninstall_state_committed_with_residue", "err", err)
				return
			}
			slog.Error("uninstall_state_commit_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("uninstall_state_committed")
		return
	}
	// --clear-proxy: revert any system proxy this client configured, then exit.
	// The MSI uninstaller runs this (impersonated, as the logged-in user) before
	// removing the binary — otherwise uninstalling leaves the OS pointed at a
	// dead localhost proxy and the machine loses all internet. Handled before
	// RunAsService / proxy startup since it neither runs as a service nor binds.
	if *clearProxy || *uninstallCleanup {
		if *uninstallCleanup {
			if *transactionalUninstall {
				record, _, err := loadClientUninstallBackup(clientUninstallBackupDir(configDir()))
				if err != nil {
					slog.Error("uninstall_cleanup_transaction_invalid", "err", err)
					os.Exit(1)
				}
				if record.Phase == uninstallPhaseCommitted {
					slog.Info("uninstall_cleanup_already_committed")
					return
				}
				if record.Phase == uninstallPhaseCommitStarted {
					slog.Error("uninstall_cleanup_commit_incomplete")
					os.Exit(1)
				}
			}
			bypass, err := shouldBypassLegacyUpgradeCleanup(configDir(), *removeUpgradeState || *transactionalUninstall)
			if err != nil {
				slog.Error("legacy_upgrade_cleanup_backup_invalid", "err", err)
				os.Exit(1)
			}
			if bypass {
				slog.Info("legacy_upgrade_cleanup_bypassed")
				return
			}
		}
		cfg, loadErr := LoadConfig()
		if loadErr != nil {
			// The saved addresses identify the exact routing state this client may
			// remove. Fail without mutation when that ownership record is unreadable.
			slog.Error("cleanup_config_load_failed", "err", loadErr)
			os.Exit(1)
		}
		cfg.ApplyDefaults()
		proxyAddr := cfg.GetProxyAddr()
		dashboardAddr := cfg.GetDashboardAddr()
		caCertPath := localCACertPath()
		if *uninstallCleanup {
			removeTLSArtifacts := removeLocalTLSArtifacts
			if *transactionalUninstall {
				removeTLSArtifacts = removeTransactionalTLSArtifacts
			}
			cleanupErr := cleanupClientInstallation(
				proxyAddr,
				func(addr string) error { return clearSystemProxy(addr, dashboardAddr, caCertPath) },
				removeTLSArtifacts,
				removeClientCredentialConfig,
			)
			if *removeUpgradeState && !*transactionalUninstall {
				cleanupErr = errors.Join(cleanupErr, removeClientUpgradeArtifacts(configDir()))
			}
			if err := cleanupErr; err != nil {
				slog.Error("uninstall_cleanup_incomplete", "err", err)
				os.Exit(1)
			}
			if *transactionalUninstall {
				if err := markClientUninstallCleaned(configDir()); err != nil {
					slog.Error("uninstall_state_cleaned_marker_failed", "err", err)
					os.Exit(1)
				}
			}
			slog.Info("uninstall_security_state_removed")
			return
		}
		if err := clearSystemProxy(proxyAddr, dashboardAddr, caCertPath); err != nil {
			slog.Error("clear_proxy_failed", "err", err)
			os.Exit(1)
		}
		slog.Info("system_proxy_cleared_via_flag", "addr", proxyAddr)
		return
	}

	// Hold a kernel-backed per-profile lock for the complete interactive
	// lifetime. A health probe alone has a startup race: a second launch can pass
	// before the first binds and later undo the winner's routing during cleanup.
	// One-shot enrollment also takes the lock, but reports contention as failure
	// rather than silently claiming that enrollment completed.
	var instanceRelease func()
	var instanceErr error
	if !*install && !*remove {
		instanceRelease, instanceErr = acquireClientInstanceLock(configDir())
	}
	if *enrollOnly && instanceErr != nil {
		slog.Error("one_shot_enrollment_instance_busy", "err", instanceErr)
		fmt.Fprintln(os.Stderr, "Enrollment could not start:", instanceErr)
		os.Exit(1)
	}
	if !*enrollOnly && errors.Is(instanceErr, errClientInstanceRunning) {
		dashboardAddr := "127.0.0.1:8401"
		deadline := time.Now().Add(5 * time.Second)
		for {
			if existingCfg, err := LoadConfig(); err == nil {
				existingCfg.ApplyDefaults()
				applySafeClientListenAddresses(existingCfg)
				dashboardAddr = existingCfg.GetDashboardAddr()
			}
			if anotherInstanceRunning(dashboardAddr) {
				slog.Info("already_running", "dashboard", dashboardAddr)
				if !openExistingDashboardIfAllowed(dashboardAddr, openBrowser) {
					slog.Info("browser_autolaunch_skipped", "reason", "background_service_instance_lock_collision")
				}
				return
			}
			if !time.Now().Before(deadline) {
				slog.Info("already_starting", "dashboard", dashboardAddr)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if instanceErr != nil {
		slog.Error("client_instance_lock_failed", "err", instanceErr)
		showFatalError("Bypass Gateway Client could not establish single-instance ownership: " + instanceErr.Error())
		return
	}
	if instanceRelease != nil {
		defer func() {
			if instanceRelease != nil {
				instanceRelease()
			}
		}()
	}

	// A power loss, MSI rollback, or interrupted restore can leave the durable
	// upgrade snapshot behind after the old package removed live enrollment.
	// Recover it before LoadConfig so startup never silently becomes unenrolled.
	if recovered, err := recoverClientUpgradeStateIfPresent(configDir()); err != nil {
		slog.Error("upgrade_state_startup_recovery_failed", "err", err)
		showFatalError("Failed to recover configuration after an interrupted upgrade: " + err.Error())
		os.Exit(1)
	} else if recovered {
		slog.Info("upgrade_state_recovery_resolved_on_startup")
	}
	if recovered, err := recoverClientUninstallStateIfPresent(configDir()); err != nil {
		slog.Error("uninstall_state_startup_recovery_failed", "err", err)
		showFatalError("Failed to recover configuration after an interrupted uninstall: " + err.Error())
		os.Exit(1)
	} else if recovered {
		slog.Info("uninstall_state_recovery_resolved_on_startup")
	}

	// If launched by the Windows Service Control Manager, run under the
	// service control loop and return when it stops. No-op on other platforms.
	if RunAsService() {
		return
	}

	// Load config from disk.
	cfg, err := LoadConfig()
	if err != nil {
		slog.Error("config_load_failed", "err", err)
		showFatalError("Failed to load configuration: " + err.Error())
		os.Exit(1)
	}
	cfg.ApplyDefaults()
	persistedRuntimeCfg := cfg.Snapshot()

	// CLI flags override config file values.
	if *mode != "" {
		if err := applyClientMode(cfg, *mode); err != nil {
			showFatalError(err.Error())
			os.Exit(2)
		}
	}
	if *gatewayURL != "" {
		cfg.SetGatewayURL(*gatewayURL)
	}
	if *tenantURL != "" && !*enrollOnly {
		cfg.SetTenantURL(*tenantURL)
	}
	if *appID != "" && !*enrollOnly {
		cfg.SetAppID(*appID)
	}
	if *authToken != "" {
		cfg.SetAuthToken(*authToken)
	}
	if *listen != "" {
		cfg.SetProxyAddr(*listen)
	}
	if *dashboard != "" {
		cfg.SetDashboardAddr(*dashboard)
	}

	// Also read administrator-pushed enrollment defaults if available. Removal,
	// uninstall, recovery, and existing-instance paths return before this point
	// and must never ask the privileged broker to disclose enrollment material.
	if !*remove {
		applyRegistryConfig(cfg)
	}
	// Auto-detect only after registry policy is applied so managed installs
	// provisioned with Tenant URL + App ID enter organization setup correctly.
	snap := cfg.Snapshot()
	if snap.Mode == "" && snap.TenantURL != "" && snap.AppID != "" {
		cfg.SetMode("org")
	}
	applySafeClientListenAddresses(cfg)

	// The bounded one-shot enrollment path is used by managed deployment tools
	// and release acceptance tests. It executes the same request and atomic
	// configuration commit as the local dashboard without starting a proxy,
	// changing system routing, installing trust, or opening a browser.
	if *enrollOnly {
		if err := enrollClientOnce(cfg, *tenantURL, *appID); err != nil {
			slog.Error("one_shot_enrollment_failed", "err", err)
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Enrollment completed (schema %d, client %s, build %s).\n",
			clientEnrollmentSchemaVersion, version, buildID)
		return
	}

	// Service management.
	if *install {
		if err := InstallService(cfg); err != nil {
			slog.Error("service_install_failed", "err", err)
			showFatalError("Failed to install service: " + err.Error())
			os.Exit(1)
		}
		fmt.Println("Bypass Gateway Client service installed successfully.")
		return
	}
	if *remove {
		if err := RemoveService(); err != nil {
			slog.Error("service_remove_failed", "err", err)
			showFatalError("Failed to remove service: " + err.Error())
			os.Exit(1)
		}
		fmt.Println("Bypass Gateway Client service removed successfully.")
		return
	}

	// Single-instance guard: if a WCF Client is already running on this
	// dashboard address, don't start a second one (which would fail to bind
	// the ports and show a scary error). Just open the existing dashboard.
	runtimeCfg := cfg.Snapshot()
	if anotherInstanceRunning(runtimeCfg.DashboardAddr) {
		slog.Info("already_running", "dashboard", runtimeCfg.DashboardAddr)
		if !openExistingDashboardIfAllowed(runtimeCfg.DashboardAddr, openBrowser) {
			slog.Info("browser_autolaunch_skipped", "reason", "background_service_already_running")
		}
		return
	}
	if persistedRuntimeCfg.ProxyAddr != runtimeCfg.ProxyAddr ||
		persistedRuntimeCfg.DashboardAddr != runtimeCfg.DashboardAddr {
		if err := clearSystemProxy(
			persistedRuntimeCfg.ProxyAddr,
			persistedRuntimeCfg.DashboardAddr,
			localCACertPath(),
		); err != nil {
			slog.Error("previous_routing_address_cleanup_failed", "err", err)
			showFatalError("Bypass Gateway Client could not clear routing owned by its previous local address: " + err.Error())
			return
		}
		slog.Info("previous_routing_address_cleared",
			"previous_proxy", persistedRuntimeCfg.ProxyAddr,
			"previous_dashboard", persistedRuntimeCfg.DashboardAddr,
		)
	}

	// Persist any CLI-provided config values.
	if err := cfg.Save(); err != nil {
		slog.Error("config_save_failed", "err", err)
		showFatalError("Bypass Gateway Client could not persist its routing ownership configuration: " + err.Error())
		return
	}

	// Load or generate the TLS inspection CA. Invalid app-owned material is
	// repaired only after any existing WCF routing has been cleared.
	clearRepairRouting := func(proxyAddr, dashboardAddr, certPath string) error {
		currentErr := clearSystemProxy(proxyAddr, dashboardAddr, certPath)
		if persistedRuntimeCfg.ProxyAddr == proxyAddr && persistedRuntimeCfg.DashboardAddr == dashboardAddr {
			return currentErr
		}
		previousErr := clearSystemProxy(
			persistedRuntimeCfg.ProxyAddr,
			persistedRuntimeCfg.DashboardAddr,
			certPath,
		)
		return errors.Join(currentErr, previousErr)
	}
	caStartup := initializeTLSCA(configDir(), runtimeCfg, clearRepairRouting, removeCATrust)
	ca, caInitErr := caStartup.CA, caStartup.Err
	if caStartup.RecoveredFrom != nil && caStartup.Err == nil {
		slog.Warn("tls_ca_repaired", "previous_error", caStartup.RecoveredFrom)
	}
	if caInitErr != nil {
		slog.Warn("tls_inspection_disabled", "err", caInitErr)
	}
	caCertPath := localCACertPath()
	trustCheck := func(string) bool { return false }
	if ca != nil {
		caCertPath = ca.CertPath()
		trustCheck = isCATrusted
	}
	cleared, reconcileErr := reconcileStartupRoutingTrust(
		runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, caCertPath,
		inspectSystemProxy, clearSystemProxy, trustCheck,
	)
	if reconcileErr != nil {
		caInitErr = errors.Join(caInitErr, fmt.Errorf("disable untrusted startup routing: %w", reconcileErr))
		ca = nil
		slog.Error("startup_routing_trust_reconciliation_failed", "err", reconcileErr)
	} else if cleared {
		slog.Warn("startup_routing_cleared_without_ca_trust")
	}

	// Start proxy and dashboard.
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	proxy := NewProxy(cfg, ca)
	proxy.SetTLSInitializationError(caInitErr)
	var startupEnforcer *PolicyEnforcer

	// Start policy enforcer for org-mode clients.
	if cfg.IsOrg() && cfg.Enrolled() {
		enforcer := NewPolicyEnforcer(cfg)
		if restoreErr := enforcer.RestoreLastKnownGood(); restoreErr != nil {
			if !errors.Is(restoreErr, errNoPersistedPolicyBundle) {
				slog.Warn("policy_cache_restore_failed", "err", restoreErr)
			}
		} else {
			slog.Info("policy_cache_restored", "policy_version", enforcer.Status().PolicyVersion)
		}
		proxy.SetEnforcer(enforcer)
		startupEnforcer = enforcer
		logEnforcementEnabled(slog.Default())
	}

	dash := NewDashboard(cfg, proxy)

	errCh := make(chan error, 2)
	proxyListener, err := proxy.prebind()
	if err != nil {
		clearErr := clearSystemProxy(runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, caCertPath)
		slog.Error("proxy_prebind_failed", "addr", runtimeCfg.ProxyAddr, "err", err)
		if clearErr != nil {
			slog.Error("proxy_prebind_routing_cleanup_failed", "err", clearErr)
		}
		showFatalError("Bypass Gateway Client could not bind its local proxy before enabling routing: " + err.Error())
		return
	}
	dashboardListener, err := dash.prebind()
	if err != nil {
		_ = proxyListener.Close()
		clearErr := clearSystemProxy(runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, caCertPath)
		slog.Error("dashboard_prebind_failed", "addr", runtimeCfg.DashboardAddr, "err", err)
		if clearErr != nil {
			slog.Error("dashboard_prebind_routing_cleanup_failed", "err", clearErr)
		}
		showFatalError("Bypass Gateway Client could not bind its local dashboard before enabling routing: " + err.Error())
		return
	}
	go func() {
		if err := proxy.serve(proxyListener); err != nil {
			slog.Error("proxy_start_failed", "addr", runtimeCfg.ProxyAddr, "err", err)
			errCh <- err
		}
	}()
	go func() {
		if err := dash.serve(dashboardListener); err != nil {
			slog.Error("dashboard_start_failed", "addr", runtimeCfg.DashboardAddr, "err", err)
			errCh <- err
		}
	}()
	// The restored bundle or explicit no-bundle fail-closed state is already
	// published and both listeners are serving. Complete the first bounded
	// gateway sync before startup routing takes the native routing-operation
	// lock. Starting these concurrently lets a slow Keychain/routing inspection
	// reject fresh policy publication and can leave a healthy LaunchAgent on its
	// persisted LKG until the routing operation finally returns. Start performs
	// one deadline-bounded sync and then leaves periodic refresh asynchronous.
	if startupEnforcer != nil {
		startupEnforcer.Start()
	}

	// Route the system through WCF automatically once the selected mode is
	// usable. Guest captures locally, self-serve waits for authentication, and
	// organization mode waits for enrollment.
	// Windows and macOS preserve interactive startup trust bootstrap. Linux
	// background services restore routing only when the exact CA was already
	// trusted through an explicit dashboard action; startup must not create an
	// unsolicited privilege prompt. The serialized transaction verifies routing
	// and trust postconditions and rolls back partial setup.
	if shouldAutoActivateRouting(cfg.Snapshot()) && ca != nil && systemProxySupported() {
		activated, activateErr := dash.activateStartupRouting(
			runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, caCertPath,
			startupMayBootstrapCATrust(),
		)
		if activateErr != nil {
			slog.Warn("auto_proxy_setup_failed", "err", activateErr)
		} else if activated {
			slog.Info("auto_proxy_enabled", "addr", runtimeCfg.ProxyAddr)
		} else {
			slog.Info("auto_proxy_skipped", "reason", "exact_ca_not_trusted")
		}
	}

	// Wait briefly for startup errors before opening the browser.
	time.Sleep(300 * time.Millisecond)

	// Check if either component failed immediately.
	select {
	case err := <-errCh:
		// We may have already pointed the system proxy at ourselves above;
		// undo that so a failed start doesn't break the user's networking.
		// clearSystemProxy only touches settings that point at THIS proxy, so
		// it's safe to call unconditionally.
		if clearErr := clearSystemProxy(runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, localCACertPath()); clearErr != nil {
			slog.Error("startup_routing_cleanup_failed", "err", clearErr)
		}
		msg := fmt.Sprintf("Bypass Gateway Client failed to start:\n\n%s\n\nCheck if port %s or %s is already in use.\nLog file: %s",
			err.Error(), runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, logFilePath())
		slog.Error("startup_failed", "err", err)
		showFatalError(msg)
		os.Exit(1)
	default:
		// No immediate error — startup OK.
	}

	slog.Info("wcf_client_up",
		"proxy", runtimeCfg.ProxyAddr,
		"dashboard", runtimeCfg.DashboardAddr,
		"enrolled", cfg.Enrolled(),
		"authenticated", cfg.Authenticated(),
	)

	// Auto-open browser only on first launch (no mode chosen yet) or
	// when already authenticated. Unauthenticated users with a mode set
	// should click Sign In from the dashboard — don't auto-open a
	// browser tab that may land on a 401 gateway wall. Background service
	// processes must never launch UI on login, restart, or crash recovery.
	go func() {
		time.Sleep(200 * time.Millisecond)
		if !browserAutolaunchAllowed() {
			slog.Info("browser_autolaunch_skipped", "reason", "background_service")
			return
		}
		snap := cfg.Snapshot()
		if snap.Mode == "" {
			slog.Info("browser_autolaunch", "target", "setup", "reason", "first_launch")
			_ = openBrowser("http://" + snap.DashboardAddr + "/setup")
		} else if snap.AuthToken != "" || snap.Mode == "guest" {
			slog.Info("browser_autolaunch", "target", "dashboard", "reason", "authenticated_or_guest")
			_ = openBrowser("http://" + snap.DashboardAddr)
		} else {
			slog.Info("browser_autolaunch_skipped", "mode", snap.Mode, "reason", "not_authenticated")
		}
	}()

	// Background update check (no-op for dev builds / when opted out).
	startUpdateChecker(cfg, proxy, ctx.Done())

	installServiceAfterShutdown := false
	select {
	case <-ctx.Done():
		slog.Info("shutting_down")
	case <-dash.ShutdownCh():
		slog.Info("shutdown_requested_via_api")
	case <-dash.ServiceInstallCh():
		installServiceAfterShutdown = true
		slog.Info("enrollment_service_handoff_requested")
	case routingErr := <-routingLifecycleFailures:
		slog.Error("routing_lifecycle_failed", "err", routingErr)
	case err := <-errCh:
		if err != nil {
			slog.Error("component_failed", "err", err)
		}
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5_000_000_000) // 5s
	defer shutCancel()
	proxy.Shutdown(shutCtx)
	dash.Shutdown(shutCtx)
	proxy.ClearEnforcer()

	// Restore the user's networking: clear the system proxy. clearSystemProxy
	// only clears settings that point at THIS proxy (and our own env vars), so
	// it is safe to call unconditionally — and unlike a gate on isSystemProxySet,
	// it still clears a dangling HTTPS_PROXY env var when the networksetup proxy
	// was turned off independently. Leaving it pointed at a dead localhost proxy
	// would break all apps.
	if err := clearSystemProxy(runtimeCfg.ProxyAddr, runtimeCfg.DashboardAddr, localCACertPath()); err != nil {
		slog.Warn("system_proxy_clear_failed", "err", err)
	} else {
		slog.Info("system_proxy_cleared")
	}

	if installServiceAfterShutdown {
		// The systemd process uses the same profile lock as this interactive
		// process. Release it only after listeners and routing are down, then let
		// the existing transactional installer start and verify the replacement.
		if instanceRelease != nil {
			instanceRelease()
			instanceRelease = nil
		}
		if err := InstallService(cfg); err != nil {
			slog.Error("enrollment_service_handoff_failed", "err", err)
			showFatalError("Enrollment succeeded, but Bypass Gateway Client could not enable automatic login startup: " + err.Error())
			return
		}
		slog.Info("enrollment_service_handoff_complete")
	}
}

func browserAutolaunchAllowed() bool {
	return !runningAsBackgroundService() && os.Getenv("WCF_HEADLESS") != "1"
}

func logEnforcementEnabled(logger *slog.Logger) {
	if logger == nil {
		return
	}
	// Enrollment targets and identifiers are deliberately excluded. Besides
	// being unnecessary for this lifecycle signal, a managed App ID is an
	// enrollment secret and the tenant URL can identify a customer's fleet.
	logger.Info("enforcement_enabled")
}

func openExistingDashboardIfAllowed(dashboardAddr string, opener func(string) error) bool {
	if !browserAutolaunchAllowed() {
		return false
	}
	_ = opener("http://" + dashboardAddr)
	return true
}

func enrollClientOnce(cfg *Config, tenantURL, appID string) error {
	if cfg == nil {
		return errors.New("enroll: client configuration is unavailable")
	}
	if strings.TrimSpace(tenantURL) == "" || strings.TrimSpace(appID) == "" {
		return newEnrollmentFailure("invalid_request", "Tenant URL and App ID are required", "", 0, false)
	}
	normalizedURL, err := normalizeRemoteGatewayURL(tenantURL)
	if err != nil {
		return newEnrollmentFailure("invalid_url", enrollmentURLAdvice(err), "", 0, false)
	}
	result, err := requestEnrollment(cfg, normalizedURL, strings.TrimSpace(appID))
	if err != nil {
		return err
	}
	previous := cfg.Snapshot()
	cfg.CompleteOrgEnrollment(normalizedURL, result.ProjectID, strings.TrimSpace(appID),
		result.AuthToken, result.RefreshToken, result.Email)
	if err := cfg.Save(); err != nil {
		cfg.Restore(previous)
		return newEnrollmentFailure("local_storage_failure",
			"the gateway accepted enrollment, but the client could not save it; check access to the client configuration folder and retry",
			result.CorrelationID, 0, true)
	}
	return nil
}

func validClientMode(mode string) bool {
	return mode == "selfserve" || mode == "org" || mode == "guest"
}

func persistServiceConfig(cfg *Config) error {
	if err := cfg.Save(); err != nil {
		return fmt.Errorf("persist service configuration: %w", err)
	}
	return nil
}

func windowsServiceInstallError() error {
	return errors.New("windows service installation is unavailable because routing and CA trust are per-user; run Bypass Gateway Client in the signed-in user's session or deploy it with a per-user startup task")
}

func applyClientMode(cfg *Config, mode string) error {
	if !validClientMode(mode) {
		return fmt.Errorf("invalid client mode: %s", mode)
	}
	cfg.SelectMode(mode)
	return nil
}

func removeLocalTLSArtifacts() error {
	certPath := localCACertPath()
	if err := removeCATrust(certPath); err != nil {
		// Retain the certificate material when trust removal fails. It is the
		// only safe identity for a later cleanup retry; deleting it would leave
		// an indistinguishable trusted root behind.
		return fmt.Errorf("remove CA trust: %w", err)
	}
	if err := os.RemoveAll(filepath.Join(configDir(), "ca")); err != nil {
		return fmt.Errorf("remove local CA material: %w", err)
	}
	return nil
}

func removeClientCredentialConfig() error {
	var cleanupErrs []error
	for _, path := range []string{
		configPath(),
		configPath() + ".tmp",
		filepath.Join(configDir(), "policy-v2-lkg.json"),
		filepath.Join(configDir(), roleQuotaStateFile),
		filepath.Join(configDir(), "recent-requests.json"),
	} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("remove client configuration %s: %w", path, err))
		}
	}
	if temporaryCaches, err := filepath.Glob(filepath.Join(configDir(), ".policy-v2-lkg-*")); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("find temporary policy caches: %w", err))
	} else {
		for _, path := range temporaryCaches {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("remove temporary policy cache: %w", err))
			}
		}
	}
	if temporaryQuotaFiles, err := filepath.Glob(filepath.Join(configDir(), ".role-quota-state-*")); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("find temporary role quota state: %w", err))
	} else {
		for _, path := range temporaryQuotaFiles {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("remove temporary role quota state: %w", err))
			}
		}
	}
	if temporaryHistoryFiles, err := filepath.Glob(filepath.Join(configDir(), ".recent-requests-*")); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("find temporary request history: %w", err))
	} else {
		for _, path := range temporaryHistoryFiles {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("remove temporary request history: %w", err))
			}
		}
	}
	return errors.Join(cleanupErrs...)
}

func cleanupClientInstallation(
	proxyAddr string,
	clearProxy func(string) error,
	cleanupTLS func() error,
	removeCredentials func() error,
) error {
	proxyErr := clearProxy(proxyAddr)
	if proxyErr != nil {
		// CA trust is part of the routing transaction. If any platform proxy
		// cleanup is uncertain, removing trust could leave live HTTPS routing
		// pointed at WCF without a trusted interception certificate.
		return fmt.Errorf("clear system proxy: %w", proxyErr)
	}
	if tlsErr := cleanupTLS(); tlsErr != nil {
		// The saved proxy/dashboard addresses and CA certificate are ownership
		// evidence for a later retry. Do not destroy them when OS cleanup fails.
		return fmt.Errorf("remove TLS state: %w", tlsErr)
	}
	if err := removeCredentials(); err != nil {
		return fmt.Errorf("remove credential configuration: %w", err)
	}
	return nil
}

// anotherInstanceRunning reports whether a WCF Client is already serving on
// the given dashboard address. It probes the local health endpoint; a valid
// WCF health response means an instance is up. A port held by some unrelated
// service won't answer with WCF's health JSON, so genuine port conflicts still
// surface as a normal startup error.
func anotherInstanceRunning(dashboardAddr string) bool {
	client := &http.Client{Timeout: 500 * time.Millisecond}
	resp, err := client.Get("http://" + dashboardAddr + "/api/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var h struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return false
	}
	return h.Status == "ok"
}

// logFilePath returns the path to the log file.
func logFilePath() string {
	return filepath.Join(configDir(), "wcf-client.log")
}

// setupLogFile creates a log writer that writes to both stderr and a log file.
func setupLogFile() io.Writer {
	dir := configDir()
	_ = os.MkdirAll(dir, 0o700)
	logPath := filepath.Join(dir, "wcf-client.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return os.Stderr
	}
	// File first: on Windows GUI subsystem (-H windowsgui), os.Stderr may
	// be invalid/NUL.  io.MultiWriter stops on first error, so writing
	// the file before stderr ensures logs are persisted.
	return io.MultiWriter(f, os.Stderr)
}
