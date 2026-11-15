//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const darwinRoutingBrokerLockPath = darwinRoutingBrokerRuntimeDir + "/routing.lock"

func runDarwinRoutingBrokerDaemon(ctx context.Context) error {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		return errors.New("macOS routing broker must run as real and effective root")
	}
	// Singleton authority must precede every journal/controller action, not only
	// socket publication. Concurrent manual/launchd starts may never both run
	// startup recovery against the same durable transaction.
	daemonLock, err := acquireDarwinRoutingBrokerDaemonLock()
	if err != nil {
		return err
	}
	defer daemonLock.Close()
	server := &darwinRoutingBrokerServer{
		controller:       newDarwinRoutingBrokerNativePACController(),
		journal:          newDarwinRoutingBrokerDiskJournalStore(),
		managedDefaults:  newDarwinManagedPreferencesDiskProvider(),
		heartbeatTimeout: darwinRoutingBrokerHeartbeatTimeout,
		ioTimeout:        darwinRoutingBrokerIOTimeout,
	}
	// Recovery precedes socket publication. A daemon restart can never accept a
	// new lease while an old root journal still owns system routing.
	owner, recoveryErr, authorizationErr := recoverAndAuthorizeDarwinRoutingBroker(ctx, server,
		loadDarwinRoutingBrokerInstallationOwner,
		func(owner darwinRoutingBrokerInstallationOwner) (darwinRoutingBrokerPeerAuthenticator, error) {
			return newDarwinRoutingBrokerNativePeerAuthenticator(owner)
		})
	if authorizationErr != nil {
		return errors.Join(recoveryErr, authorizationErr)
	}
	if recoveryErr != nil {
		// Keep the authenticated maintenance endpoint available when recovery is
		// transiently blocked. Probe/acquire remain fail-closed while the journal
		// exists; an exact packaged-owner recover request can retry in place.
		slog.Error("routing_broker_startup_recovery_pending", "err", recoveryErr)
	}
	listener, socketInfo, err := listenDarwinRoutingBrokerSocket(owner.UID, daemonLock)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		removeDarwinRoutingBrokerSocket(socketInfo)
	}()
	// PackageKit commits the receipt only after postinstall returns. Reconcile
	// the ID-specific awaiting_receipt marker from the long-lived root broker;
	// the active transaction directory serializes this unlink against a later
	// preinstall or standalone uninstall.
	reconciler := newDarwinInstallTransactionReconciler()
	server.installReady = reconciler.waitForCompletion
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			reconciled, reconcileErr := reconciler.reconcile(ctx, owner)
			if reconcileErr != nil {
				slog.Debug("install_transaction_reconcile_pending", "err", reconcileErr)
			}
			if reconciled {
				slog.Info("install_transaction_reconciled")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	err = server.Serve(ctx, listener)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil
	}
	return err
}

func recoverAndAuthorizeDarwinRoutingBroker(ctx context.Context, server *darwinRoutingBrokerServer,
	loadOwner func() (darwinRoutingBrokerInstallationOwner, error),
	newAuthenticator func(darwinRoutingBrokerInstallationOwner) (darwinRoutingBrokerPeerAuthenticator, error),
) (darwinRoutingBrokerInstallationOwner, error, error) {
	var owner darwinRoutingBrokerInstallationOwner
	if server == nil || server.journal == nil || loadOwner == nil || newAuthenticator == nil {
		return owner, nil, errors.New("routing broker startup dependencies are incomplete")
	}

	// The protected root journal is recovery-authoritative. installation-owner is
	// a postinstall-created (non-BOM) file and may be absent or corrupt after a
	// crash, so never consult it until a valid journal has been restored.
	journal, journalExists, err := server.journal.Load()
	if err != nil {
		return owner, nil, fmt.Errorf("load routing broker startup journal: %w", err)
	}
	journalOwnerUID := uint32(0)
	var recoveryErr error
	if journalExists {
		journalOwnerUID = journal.OwnerUID
		server.ownerUID = journalOwnerUID
		recoveryContext, cancelRecovery := context.WithTimeout(ctx, 30*time.Second)
		recoveryErr = server.Recover(recoveryContext)
		cancelRecovery()
	}

	// Only authorization and socket publication depend on the account still
	// existing. Recovery above is rooted exclusively in the protected owner
	// record and journal, so account churn cannot strand a system PAC.
	owner, err = loadOwner()
	if err != nil {
		return owner, recoveryErr, err
	}
	if journalExists && owner.UID != journalOwnerUID {
		return owner, recoveryErr, errors.New("routing broker recovered journal owner does not match installation owner")
	}
	if !journalExists {
		server.ownerUID = owner.UID
	}
	authenticator, authorizationErr := newAuthenticator(owner)
	if authorizationErr != nil {
		return owner, recoveryErr, authorizationErr
	}
	server.authenticator = authenticator
	return owner, recoveryErr, nil
}

func listenDarwinRoutingBrokerSocket(ownerUID uint32, daemonLock *os.File) (*net.UnixListener, os.FileInfo, error) {
	if ownerUID == 0 || daemonLock == nil {
		return nil, nil, errors.New("routing broker socket owner or singleton lock is invalid")
	}
	if err := validateDarwinRoutingBrokerRuntimeDirectory(); err != nil {
		return nil, nil, err
	}
	failBeforeListen := func(err error) (*net.UnixListener, os.FileInfo, error) {
		return nil, nil, err
	}
	if info, err := os.Lstat(darwinRoutingBrokerSocketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 ||
			(info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0) ||
			(darwinRoutingBrokerFileUID(info) != ownerUID && darwinRoutingBrokerFileUID(info) != 0) {
			return failBeforeListen(errors.New("routing broker refused a foreign reserved socket path"))
		}
		connection, dialErr := net.DialTimeout("unix", darwinRoutingBrokerSocketPath, 250*time.Millisecond)
		if dialErr == nil {
			_ = connection.Close()
			return failBeforeListen(errors.New("routing broker socket is already served by another process"))
		}
		if !errors.Is(dialErr, unix.ECONNREFUSED) && !errors.Is(dialErr, os.ErrNotExist) {
			return failBeforeListen(fmt.Errorf("prove routing broker socket is stale: %w", dialErr))
		}
		current, currentErr := os.Lstat(darwinRoutingBrokerSocketPath)
		if currentErr != nil || !os.SameFile(info, current) {
			return failBeforeListen(errors.New("routing broker socket changed during stale-socket proof"))
		}
		if err := os.Remove(darwinRoutingBrokerSocketPath); err != nil {
			return failBeforeListen(fmt.Errorf("remove proven stale routing broker socket: %w", err))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return failBeforeListen(fmt.Errorf("inspect routing broker socket: %w", err))
	}
	address := &net.UnixAddr{Name: darwinRoutingBrokerSocketPath, Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		return failBeforeListen(fmt.Errorf("listen on routing broker socket: %w", err))
	}
	// The listener must never unlink a replacement pathname on Close. Cleanup is
	// explicitly inode-checked below while the daemon lock is still held.
	listener.SetUnlinkOnClose(false)
	createdInfo, err := os.Lstat(darwinRoutingBrokerSocketPath)
	if err != nil {
		_ = listener.Close()
		return failBeforeListen(fmt.Errorf("inspect new routing broker socket: %w", err))
	}
	fail := func(operation string, failure error) (*net.UnixListener, os.FileInfo, error) {
		_ = listener.Close()
		removeDarwinRoutingBrokerSocket(createdInfo)
		return nil, nil, fmt.Errorf("%s: %w", operation, failure)
	}
	if err := os.Chown(darwinRoutingBrokerSocketPath, int(ownerUID), 0); err != nil {
		return fail("own routing broker socket", err)
	}
	if err := os.Chmod(darwinRoutingBrokerSocketPath, 0o600); err != nil {
		return fail("protect routing broker socket", err)
	}
	info, err := os.Lstat(darwinRoutingBrokerSocketPath)
	if err != nil {
		return fail("verify routing broker socket", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 ||
		darwinRoutingBrokerFileUID(info) != ownerUID {
		return fail("verify routing broker socket", errors.New("socket postcondition failed"))
	}
	return listener, info, nil
}

func acquireDarwinRoutingBrokerDaemonLock() (*os.File, error) {
	// This check precedes opening the lock path, and runDaemon calls this helper
	// before any recovery/controller work. Revalidation in listen closes changes
	// between recovery and socket publication.
	if err := validateDarwinRoutingBrokerRuntimeDirectory(); err != nil {
		return nil, err
	}
	fd, err := unix.Open(darwinRoutingBrokerLockPath,
		unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open routing broker daemon lock: %w", err)
	}
	lock := os.NewFile(uintptr(fd), darwinRoutingBrokerLockPath)
	fail := func(err error) (*os.File, error) {
		_ = lock.Close()
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 ||
		darwinRoutingBrokerFileUID(info) != 0 {
		return fail(errors.New("routing broker daemon lock is not a protected root-owned regular file"))
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(fmt.Errorf("acquire exclusive routing broker daemon lock: %w", err))
	}
	return lock, nil
}

func validateDarwinRoutingBrokerRuntimeDirectory() error {
	for _, directory := range []string{
		"/Library", "/Library/Application Support", "/Library/Application Support/WebCook",
		"/Library/Application Support/WebCook/WCF Client", darwinRoutingBrokerRuntimeDir,
	} {
		info, err := os.Lstat(directory)
		if err != nil {
			return fmt.Errorf("inspect routing broker runtime directory: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || darwinRoutingBrokerFileUID(info) != 0 ||
			info.Mode().Perm()&0o022 != 0 {
			return errors.New("routing broker runtime directory is not protected and root-owned")
		}
	}
	return nil
}

func removeDarwinRoutingBrokerSocket(original os.FileInfo) {
	if original == nil {
		return
	}
	current, err := os.Lstat(darwinRoutingBrokerSocketPath)
	if err != nil || !os.SameFile(original, current) || current.Mode()&os.ModeSocket == 0 {
		return
	}
	_ = os.Remove(darwinRoutingBrokerSocketPath)
}
