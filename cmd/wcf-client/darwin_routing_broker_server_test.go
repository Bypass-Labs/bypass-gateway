//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type darwinRoutingBrokerFakeAuthenticator struct {
	mu     sync.Mutex
	calls  int
	err    error
	failAt int
	uid    uint32
}

type darwinManagedPreferencesFakeProvider struct {
	mu          sync.Mutex
	managed     darwinManagedPreferences
	exists      bool
	err         error
	calls       int
	hadDeadline bool
}

func (provider *darwinManagedPreferencesFakeProvider) Load(
	ctx context.Context,
) (darwinManagedPreferences, bool, error) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.calls++
	_, provider.hadDeadline = ctx.Deadline()
	return provider.managed, provider.exists, provider.err
}

func (provider *darwinManagedPreferencesFakeProvider) snapshot() (int, bool) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return provider.calls, provider.hadDeadline
}

func (authenticator *darwinRoutingBrokerFakeAuthenticator) Authenticate(_ net.Conn,
	ownerUID uint32,
) (darwinRoutingBrokerPeerIdentity, error) {
	authenticator.mu.Lock()
	defer authenticator.mu.Unlock()
	authenticator.calls++
	authenticationErr := authenticator.err
	if authenticator.failAt > 0 && authenticator.calls != authenticator.failAt {
		authenticationErr = nil
	}
	uid := authenticator.uid
	if uid == 0 {
		uid = ownerUID
	}
	return darwinRoutingBrokerPeerIdentity{UID: uid, PID: 42, PIDVersion: 7}, authenticationErr
}

type darwinRoutingBrokerMemoryJournal struct {
	mu          sync.Mutex
	current     *darwinRoutingBrokerJournal
	stores      int
	removes     int
	loadErr     error
	failStoreAt int
	failRemove  bool
}

func (store *darwinRoutingBrokerMemoryJournal) Load() (darwinRoutingBrokerJournal, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.loadErr != nil {
		return darwinRoutingBrokerJournal{}, store.current != nil, store.loadErr
	}
	if store.current == nil {
		return darwinRoutingBrokerJournal{}, false, nil
	}
	copy := *store.current
	copy.Services = append([]darwinRoutingBrokerServiceSnapshot(nil), store.current.Services...)
	return copy, true, nil
}

func (store *darwinRoutingBrokerMemoryJournal) Store(journal darwinRoutingBrokerJournal) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.stores++
	if store.failStoreAt == store.stores {
		return errors.New("injected journal store failure")
	}
	copy := journal
	copy.Services = append([]darwinRoutingBrokerServiceSnapshot(nil), journal.Services...)
	store.current = &copy
	return nil
}

func (store *darwinRoutingBrokerMemoryJournal) Remove() error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.removes++
	if store.failRemove {
		return errors.New("injected journal removal failure")
	}
	store.current = nil
	return nil
}

func (store *darwinRoutingBrokerMemoryJournal) snapshot() (*darwinRoutingBrokerJournal, int, int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	var journal *darwinRoutingBrokerJournal
	if store.current != nil {
		copy := *store.current
		journal = &copy
	}
	return journal, store.stores, store.removes
}

type darwinRoutingBrokerFakeController struct {
	mu                     sync.Mutex
	services               []darwinRoutingBrokerServiceSnapshot
	prepareCalls           int
	activateCalls          int
	verifyCalls            int
	restoreCalls           int
	prepareErr             error
	activateErr            error
	verifyErr              error
	restoreErr             error
	restoreFailures        int
	restoreWaitForContext  bool
	activateWaitForContext bool
	restoreContextErrors   []error
	restored               chan struct{}
	restoreSignal          sync.Once
}

func (controller *darwinRoutingBrokerFakeController) Prepare(context.Context, string) (
	[]darwinRoutingBrokerServiceSnapshot, error,
) {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	controller.prepareCalls++
	return append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...), controller.prepareErr
}

func (controller *darwinRoutingBrokerFakeController) Activate(ctx context.Context,
	_ darwinRoutingBrokerJournal,
) error {
	controller.mu.Lock()
	controller.activateCalls++
	waitForContext := controller.activateWaitForContext
	activateErr := controller.activateErr
	controller.mu.Unlock()
	if waitForContext {
		<-ctx.Done()
		return ctx.Err()
	}
	return activateErr
}

func (controller *darwinRoutingBrokerFakeController) VerifyActive(context.Context,
	darwinRoutingBrokerJournal,
) error {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	controller.verifyCalls++
	return controller.verifyErr
}

func (controller *darwinRoutingBrokerFakeController) Restore(ctx context.Context,
	_ darwinRoutingBrokerJournal,
) error {
	controller.mu.Lock()
	controller.restoreCalls++
	controller.restoreContextErrors = append(controller.restoreContextErrors, ctx.Err())
	restoreErr := controller.restoreErr
	waitForContext := controller.restoreWaitForContext
	if controller.restoreFailures > 0 {
		controller.restoreFailures--
		restoreErr = errors.New("injected transient restore failure")
	}
	controller.mu.Unlock()
	controller.restoreSignal.Do(func() { close(controller.restored) })
	if waitForContext {
		<-ctx.Done()
		return ctx.Err()
	}
	return restoreErr
}

func (controller *darwinRoutingBrokerFakeController) counts() (int, int, int, int) {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return controller.prepareCalls, controller.activateCalls, controller.verifyCalls, controller.restoreCalls
}

func (controller *darwinRoutingBrokerFakeController) restoreContexts() []error {
	controller.mu.Lock()
	defer controller.mu.Unlock()
	return append([]error(nil), controller.restoreContextErrors...)
}

type darwinRoutingBrokerPipeDialer struct {
	server *darwinRoutingBrokerServer
	ctx    context.Context
}

func (dialer darwinRoutingBrokerPipeDialer) Dial(context.Context, uint32) (net.Conn, error) {
	serverConnection, clientConnection := net.Pipe()
	go dialer.server.handleConnection(dialer.ctx, serverConnection)
	return clientConnection, nil
}

func newDarwinRoutingBrokerFakeServer() (*darwinRoutingBrokerServer,
	*darwinRoutingBrokerFakeController, *darwinRoutingBrokerMemoryJournal,
) {
	controller := &darwinRoutingBrokerFakeController{
		services: []darwinRoutingBrokerServiceSnapshot{{
			ServiceID: darwinRoutingBrokerTestWiFiID, ServiceName: "Wi-Fi",
		}},
		restored: make(chan struct{}),
	}
	store := &darwinRoutingBrokerMemoryJournal{}
	server := &darwinRoutingBrokerServer{
		ownerUID: 501, authenticator: &darwinRoutingBrokerFakeAuthenticator{},
		controller: controller, journal: store,
		heartbeatTimeout: 100 * time.Millisecond, ioTimeout: 40 * time.Millisecond,
	}
	return server, controller, store
}

func TestDarwinRoutingBrokerLeaseHeartbeatAndReleaseTransaction(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		5*time.Millisecond, 50*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}
	darwinRoutingBrokerWaitFor(t, time.Second, func() bool {
		_, _, verifies, _ := controller.counts()
		return verifies >= 2
	})
	releaseContext, cancelRelease := context.WithTimeout(context.Background(), time.Second)
	defer cancelRelease()
	if err := lease.Release(releaseContext); err != nil {
		t.Fatal(err)
	}
	select {
	case <-lease.Done():
	case <-time.After(time.Second):
		t.Fatal("lease loop did not stop after release")
	}
	prepare, activate, _, restore := controller.counts()
	if prepare != 1 || activate != 1 || restore != 1 {
		t.Fatalf("controller counts prepare=%d activate=%d restore=%d", prepare, activate, restore)
	}
	journal, _, removes := store.snapshot()
	if journal != nil || removes != 1 {
		t.Fatalf("journal remains after release: %+v removes=%d", journal, removes)
	}
}

func TestDarwinRoutingBrokerClientDisconnectRestoresWithoutRelease(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lease, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		5*time.Millisecond, 50*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.connection.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-controller.restored:
	case <-time.After(time.Second):
		t.Fatal("disconnect did not restore routing")
	}
	journal, _, _ := store.snapshot()
	if journal != nil {
		t.Fatalf("journal remains after successful disconnect restore: %+v", journal)
	}
}

func TestDarwinRoutingBrokerHeartbeatTimeoutRestoresLease(t *testing.T) {
	server, controller, _ := newDarwinRoutingBrokerFakeServer()
	server.heartbeatTimeout = 25 * time.Millisecond
	server.ioTimeout = 5 * time.Millisecond
	serverConnection, clientConnection := net.Pipe()
	defer clientConnection.Close()
	go server.handleConnection(context.Background(), serverConnection)
	request := darwinRoutingBrokerRequest{
		SchemaVersion: 1, Operation: darwinRoutingBrokerAcquire,
		SessionID: darwinRoutingBrokerTestSession, PACURL: "http://127.0.0.1:8401/proxy.pac",
	}
	if err := writeCanonicalDarwinRoutingBrokerFrame(clientConnection, request); err != nil {
		t.Fatal(err)
	}
	if response, err := readCanonicalDarwinRoutingBrokerResponse(clientConnection); err != nil || response.Status != "active" {
		t.Fatalf("acquire response %+v err=%v", response, err)
	}
	select {
	case <-controller.restored:
	case <-time.After(time.Second):
		t.Fatal("heartbeat timeout did not restore routing")
	}
}

func TestDarwinRoutingBrokerStartupRecoveryPrecedesNewLease(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	journal := darwinRoutingBrokerTestJournalForServices(
		append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...),
		"http://127.0.0.1:8401/proxy.pac",
	)
	journal.Phase = darwinRoutingBrokerJournalActive
	store.current = &journal
	if err := server.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _, _, restores := controller.counts()
	current, _, removes := store.snapshot()
	if restores != 1 || current != nil || removes != 1 {
		t.Fatalf("startup recovery restore=%d journal=%+v removes=%d", restores, current, removes)
	}
}

func TestDarwinRoutingBrokerMissingOwnerStillRecoversBeforeSocketAuthorization(t *testing.T) {
	for _, test := range []struct {
		name      string
		loadOwner func(uint32) (darwinRoutingBrokerInstallationOwner, error)
	}{
		{
			name: "missing owner",
			loadOwner: func(uint32) (darwinRoutingBrokerInstallationOwner, error) {
				return darwinRoutingBrokerInstallationOwner{}, os.ErrNotExist
			},
		},
		{
			name: "corrupt owner",
			loadOwner: func(uint32) (darwinRoutingBrokerInstallationOwner, error) {
				return darwinRoutingBrokerInstallationOwner{}, errors.New("owner record is not canonical")
			},
		},
		{
			name: "mismatched owner uid",
			loadOwner: func(journalUID uint32) (darwinRoutingBrokerInstallationOwner, error) {
				return darwinRoutingBrokerInstallationOwner{
					UserName: "replacement", UID: journalUID + 1, Home: "/Users/replacement",
					GeneratedUID: darwinRoutingBrokerTestSetID,
				}, nil
			},
		},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			server, controller, store := newDarwinRoutingBrokerFakeServer()
			server.authenticator = nil
			journal := darwinRoutingBrokerTestJournalForServices(
				append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...),
				"http://127.0.0.1:8401/proxy.pac",
			)
			journal.Phase = darwinRoutingBrokerJournalActive
			store.current = &journal
			factoryCalled := false
			_, recoveryErr, authorizationErr := recoverAndAuthorizeDarwinRoutingBroker(
				context.Background(), server,
				func() (darwinRoutingBrokerInstallationOwner, error) {
					_, _, _, restores := controller.counts()
					current, _, removes := store.snapshot()
					if restores != 1 || current != nil || removes != 1 {
						t.Fatalf("owner load ran before recovery: restores=%d journal=%+v removes=%d",
							restores, current, removes)
					}
					return test.loadOwner(journal.OwnerUID)
				},
				func(darwinRoutingBrokerInstallationOwner) (darwinRoutingBrokerPeerAuthenticator, error) {
					factoryCalled = true
					return &darwinRoutingBrokerFakeAuthenticator{}, nil
				},
			)
			if recoveryErr != nil || authorizationErr == nil {
				t.Fatalf("startup result recovery=%v authorization=%v", recoveryErr, authorizationErr)
			}
			if test.name == "mismatched owner uid" && factoryCalled {
				t.Fatal("mismatched owner reached peer-authenticator construction")
			}
			if server.authenticator != nil || server.validate() == nil {
				t.Fatal("broker became socket-servable without a valid matching installation owner")
			}
		})
	}
}

func TestDarwinRoutingBrokerCorruptJournalRemainsFailClosed(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	server.authenticator = nil
	journal := darwinRoutingBrokerTestJournalForServices(
		append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...),
		"http://127.0.0.1:8401/proxy.pac",
	)
	store.current = &journal
	store.loadErr = errors.New("invalid protected journal")
	ownerLoaded := false
	_, recoveryErr, startupErr := recoverAndAuthorizeDarwinRoutingBroker(
		context.Background(), server,
		func() (darwinRoutingBrokerInstallationOwner, error) {
			ownerLoaded = true
			return darwinRoutingBrokerInstallationOwner{}, nil
		},
		func(darwinRoutingBrokerInstallationOwner) (darwinRoutingBrokerPeerAuthenticator, error) {
			return &darwinRoutingBrokerFakeAuthenticator{}, nil
		},
	)
	if recoveryErr != nil || startupErr == nil || ownerLoaded {
		t.Fatalf("corrupt-journal startup recovery=%v startup=%v owner_loaded=%t",
			recoveryErr, startupErr, ownerLoaded)
	}
	_, _, _, restores := controller.counts()
	current, _, removes := store.snapshot()
	if restores != 0 || current == nil || removes != 0 || server.authenticator != nil {
		t.Fatalf("corrupt journal was touched or authority published: restores=%d journal=%+v removes=%d auth=%T",
			restores, current, removes, server.authenticator)
	}
}

func TestDarwinRoutingBrokerActivationFailureRollsBackDurableJournal(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	controller.activateErr = errors.New("injected activation failure")
	ctx := context.Background()
	_, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, 500*time.Millisecond,
	)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "activation_failed" {
		t.Fatalf("activation error = %v", err)
	}
	_, _, _, restores := controller.counts()
	journal, _, _ := store.snapshot()
	if restores != 1 || journal != nil {
		t.Fatalf("activation rollback restore=%d journal=%+v", restores, journal)
	}
}

func TestDarwinRoutingBrokerActivationTimeoutUsesFreshRollbackAndBlocksReacquire(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	server.ioTimeout = 5 * time.Millisecond
	server.heartbeatTimeout = 25 * time.Millisecond
	controller.activateWaitForContext = true
	controller.restoreErr = errors.New("injected restore failure")
	ctx := context.Background()
	_, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, 100*time.Millisecond,
	)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "activation_failed" {
		t.Fatalf("activation timeout error = %v", err)
	}
	contexts := controller.restoreContexts()
	if len(contexts) != 1 || contexts[0] != nil {
		t.Fatalf("rollback did not receive a fresh live context: %+v", contexts)
	}
	journal, stores, removes := store.snapshot()
	if journal == nil || journal.Phase != darwinRoutingBrokerJournalRestorePending || removes != 0 {
		t.Fatalf("failed rollback journal=%+v stores=%d removes=%d", journal, stores, removes)
	}
	darwinRoutingBrokerWaitFor(t, time.Second, func() bool {
		server.leaseMu.Lock()
		defer server.leaseMu.Unlock()
		return server.leaseConn == nil && server.leaseSession == ""
	})
	prepare, activate, verify, restore := controller.counts()
	_, err = acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, 100*time.Millisecond,
	)
	if !errors.As(err, &remote) || remote.Code != "recovery_required" {
		t.Fatalf("reacquire with unresolved journal error = %v", err)
	}
	prepareAfter, activateAfter, verifyAfter, restoreAfter := controller.counts()
	journalAfter, storesAfter, removesAfter := store.snapshot()
	if prepareAfter != prepare || activateAfter != activate || verifyAfter != verify ||
		restoreAfter <= restore || storesAfter-stores != restoreAfter-restore || removesAfter != removes {
		t.Fatalf("reacquire touched authority: before=%d/%d/%d/%d stores=%d removes=%d after=%d/%d/%d/%d stores=%d removes=%d",
			prepare, activate, verify, restore, stores, removes,
			prepareAfter, activateAfter, verifyAfter, restoreAfter, storesAfter, removesAfter)
	}
	if journalAfter == nil || journalAfter.SessionID != journal.SessionID ||
		journalAfter.Phase != darwinRoutingBrokerJournalRestorePending {
		t.Fatalf("reacquire overwrote recovery journal: before=%+v after=%+v", journal, journalAfter)
	}
}

func TestDarwinRoutingBrokerAcquireRetriesTransientPendingRecovery(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	journal := darwinRoutingBrokerTestJournalForServices(
		append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...),
		"http://127.0.0.1:8401/proxy.pac",
	)
	journal.Phase = darwinRoutingBrokerJournalRestorePending
	store.current = &journal
	controller.restoreFailures = 1
	ctx := context.Background()
	lease, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, journal.PACURL,
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	prepare, activate, _, restore := controller.counts()
	if restore != 2 || prepare != 1 || activate != 1 {
		t.Fatalf("transient recovery/acquire counts prepare=%d activate=%d restore=%d", prepare, activate, restore)
	}
	releaseContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := lease.Release(releaseContext); err != nil {
		t.Fatal(err)
	}
}

func TestDarwinRoutingBrokerWaitsForReceiptWithoutBlockingPostinstallProbe(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	reconciler, _ := newDarwinInstallTestReconciler(t,
		canonicalDarwinInstallTestMarker("awaiting_receipt", strings.Repeat("3", 32), uint32(os.Getuid())))
	waiting := make(chan struct{})
	server.installReady = func(ctx context.Context) error {
		close(waiting)
		return reconciler.waitForCompletion(ctx)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type result struct {
		lease *darwinRoutingBrokerLease
		err   error
	}
	completed := make(chan result, 1)
	dialer := darwinRoutingBrokerPipeDialer{server: server, ctx: ctx}
	go func() {
		lease, err := acquireDarwinRoutingBrokerLeaseWithDialer(ctx, 501,
			"http://127.0.0.1:8401/proxy.pac", dialer, time.Second, 2*time.Second)
		completed <- result{lease, err}
	}()
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("acquisition did not wait for receipt reconciliation")
	}
	prepare, activate, _, _ := controller.counts()
	journal, _, _ := store.snapshot()
	if prepare != 0 || activate != 0 || journal != nil {
		t.Fatal("routing activated before the install receipt reconciled")
	}
	if err := performDarwinRoutingBrokerMaintenanceWithDialer(ctx, 501,
		darwinRoutingBrokerProbe, dialer, time.Second); err != nil {
		t.Fatalf("pending acquisition blocked the postinstall broker probe: %v", err)
	}
	reconciler.validateTopology = func(context.Context, darwinInstallTransaction) error {
		if journal, _, _ := store.snapshot(); journal != nil {
			return errors.New("receipt cannot reconcile with active routing journal")
		}
		return nil
	}
	if done, err := reconciler.reconcile(ctx, darwinInstallTestOwner()); err != nil || !done {
		t.Fatalf("receipt reconciliation failed: done=%t err=%v", done, err)
	}
	select {
	case acquired := <-completed:
		if acquired.err != nil {
			t.Fatal(acquired.err)
		}
		prepare, activate, _, _ = controller.counts()
		if prepare != 1 || activate != 1 {
			t.Fatalf("receipt completion did not activate exactly once: prepare=%d activate=%d", prepare, activate)
		}
		if err := acquired.lease.Release(ctx); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("receipt completion did not release the waiting acquisition")
	}
}

func TestDarwinRoutingBrokerInstallWaitFailureDoesNotMutateRouting(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	server.ioTimeout = 5 * time.Millisecond
	server.installReady = func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}
	ctx := context.Background()
	dialer := darwinRoutingBrokerPipeDialer{server: server, ctx: ctx}
	_, err := acquireDarwinRoutingBrokerLeaseWithDialer(ctx, 501,
		"http://127.0.0.1:8401/proxy.pac", dialer, time.Second, time.Second)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "activation_failed" {
		t.Fatalf("pending install did not fail within its deadline: %v", err)
	}
	prepare, activate, _, _ := controller.counts()
	journal, _, _ := store.snapshot()
	if prepare != 0 || activate != 0 || journal != nil {
		t.Fatal("failed install wait mutated routing")
	}
	if err := performDarwinRoutingBrokerMaintenanceWithDialer(ctx, 501,
		darwinRoutingBrokerProbe, dialer, time.Second); err != nil {
		t.Fatalf("failed install wait retained a lease claim: %v", err)
	}
}

func TestDarwinRoutingBrokerReauthenticatesClientAfterInstallWait(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	server.authenticator = &darwinRoutingBrokerFakeAuthenticator{
		failAt: 3, err: errors.New("client exited while waiting for install"),
	}
	server.installReady = func(context.Context) error { return nil }
	ctx := context.Background()
	_, err := acquireDarwinRoutingBrokerLeaseWithDialer(ctx, 501,
		"http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx}, time.Second, time.Second)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "peer_unauthorized" {
		t.Fatalf("client that exited during installation was accepted: %v", err)
	}
	prepare, activate, _, _ := controller.counts()
	journal, _, _ := store.snapshot()
	if prepare != 0 || activate != 0 || journal != nil {
		t.Fatal("exited client mutated routing after install completion")
	}
}

func TestDarwinRoutingBrokerPendingRecoveryIsBoundedAndReleasesClaim(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	server.ioTimeout = 5 * time.Millisecond
	server.heartbeatTimeout = 25 * time.Millisecond
	journal := darwinRoutingBrokerTestJournalForServices(
		append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...),
		"http://127.0.0.1:8401/proxy.pac",
	)
	journal.Phase = darwinRoutingBrokerJournalRestorePending
	store.current = &journal
	controller.restoreWaitForContext = true
	ctx := context.Background()
	started := time.Now()
	_, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, journal.PACURL,
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, 250*time.Millisecond,
	)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "recovery_required" {
		t.Fatalf("bounded pending recovery error = %v", err)
	}
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("pending recovery exceeded bounded operation context: %s", elapsed)
	}
	// A second authenticated request must reach journal inspection rather than
	// observing a lease claim stranded by the canceled controller.
	err = performDarwinRoutingBrokerMaintenanceWithDialer(
		ctx, 501, darwinRoutingBrokerProbe,
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx}, 250*time.Millisecond,
	)
	if !errors.As(err, &remote) || remote.Code != "recovery_required" {
		t.Fatalf("probe after canceled recovery did not reacquire authority: %v", err)
	}
}

func TestDarwinRoutingBrokerAuthenticatedProbeAndRecover(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	ctx := context.Background()
	dialer := darwinRoutingBrokerPipeDialer{server: server, ctx: ctx}
	if err := performDarwinRoutingBrokerMaintenanceWithDialer(
		ctx, 501, darwinRoutingBrokerProbe, dialer, time.Second,
	); err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(
		append([]darwinRoutingBrokerServiceSnapshot(nil), controller.services...),
		"http://127.0.0.1:8401/proxy.pac",
	)
	journal.Phase = darwinRoutingBrokerJournalRestorePending
	store.current = &journal
	err := performDarwinRoutingBrokerMaintenanceWithDialer(
		ctx, 501, darwinRoutingBrokerProbe, dialer, time.Second,
	)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "recovery_required" {
		t.Fatalf("probe with recovery journal error = %v", err)
	}
	_, _, _, restoresBefore := controller.counts()
	if restoresBefore != 0 {
		t.Fatal("non-mutating probe attempted recovery")
	}
	if err := performDarwinRoutingBrokerMaintenanceWithDialer(
		ctx, 501, darwinRoutingBrokerRecover, dialer, time.Second,
	); err != nil {
		t.Fatal(err)
	}
	current, _, removes := store.snapshot()
	_, _, _, restores := controller.counts()
	if current != nil || removes != 1 || restores != 1 {
		t.Fatalf("recover result journal=%+v removes=%d restores=%d", current, removes, restores)
	}
}

type darwinRoutingBrokerBlockingJournalLoad struct {
	darwinRoutingBrokerJournalStore
	first   sync.Once
	entered chan struct{}
	release chan struct{}
}

func (store *darwinRoutingBrokerBlockingJournalLoad) Load() (darwinRoutingBrokerJournal, bool, error) {
	store.first.Do(func() {
		close(store.entered)
		<-store.release
	})
	return store.darwinRoutingBrokerJournalStore.Load()
}

// lease_busy does not by itself prove that a native PAC lease or recovery
// journal exists. Both maintenance operations hold the same exclusive claim.
func TestDarwinRoutingBrokerProbeBusyDuringCleanMaintenance(t *testing.T) {
	for _, operation := range []darwinRoutingBrokerOperation{darwinRoutingBrokerProbe, darwinRoutingBrokerRecover} {
		t.Run(string(operation), func(t *testing.T) {
			server, controller, store := newDarwinRoutingBrokerFakeServer()
			blocked := &darwinRoutingBrokerBlockingJournalLoad{
				darwinRoutingBrokerJournalStore: store,
				entered:                         make(chan struct{}), release: make(chan struct{}),
			}
			server.journal = blocked
			var release sync.Once
			unblock := func() { release.Do(func() { close(blocked.release) }) }
			defer unblock()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			dialer := darwinRoutingBrokerPipeDialer{server: server, ctx: ctx}
			first := make(chan error, 1)
			go func() {
				first <- performDarwinRoutingBrokerMaintenanceWithDialer(ctx, 501, operation, dialer, time.Second)
			}()
			select {
			case <-blocked.entered:
			case <-ctx.Done():
				t.Fatal("maintenance did not reach journal inspection")
			}
			err := performDarwinRoutingBrokerMaintenanceWithDialer(ctx, 501, darwinRoutingBrokerProbe, dialer, time.Second)
			var remote *darwinRoutingBrokerRemoteError
			if !errors.As(err, &remote) || remote.Code != "lease_busy" {
				t.Fatalf("concurrent clean maintenance probe error = %v", err)
			}
			unblock()
			select {
			case err := <-first:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("maintenance did not finish")
			}
			if err := performDarwinRoutingBrokerMaintenanceWithDialer(ctx, 501, darwinRoutingBrokerProbe, dialer, time.Second); err != nil {
				t.Fatalf("probe after clean maintenance = %v", err)
			}
			journal, stores, removes := store.snapshot()
			prepare, activate, verify, restore := controller.counts()
			if journal != nil || stores+removes+prepare+activate+verify+restore != 0 {
				t.Fatal("clean maintenance created a native transaction")
			}
		})
	}
}

func TestDarwinRoutingBrokerManagedDefaultsAreAuthenticatedAndLeaseIndependent(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	provider := &darwinManagedPreferencesFakeProvider{
		exists: true,
		managed: darwinManagedPreferences{
			tenantURL:   "https://managed.example",
			appID:       "managed-app",
			updateCheck: darwinManagedUpdateCheckDisable,
		},
	}
	server.managedDefaults = provider
	claimedServer, claimedClient := net.Pipe()
	defer claimedServer.Close()
	defer claimedClient.Close()
	server.leaseSession = darwinRoutingBrokerTestSession
	server.leaseConn = claimedServer

	managed, exists, err := fetchDarwinManagedPreferencesFromBrokerWithDialer(
		context.Background(), 501,
		darwinRoutingBrokerPipeDialer{server: server, ctx: context.Background()},
		time.Second,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !exists || managed != provider.managed {
		t.Fatalf("managed defaults = %+v, exists=%t", managed, exists)
	}
	if calls, hadDeadline := provider.snapshot(); calls != 1 || !hadDeadline {
		t.Fatalf("managed provider calls=%d deadline=%t", calls, hadDeadline)
	}
	server.leaseMu.Lock()
	leaseSession, leaseConnection := server.leaseSession, server.leaseConn
	server.leaseMu.Unlock()
	if leaseSession != darwinRoutingBrokerTestSession || leaseConnection != claimedServer {
		t.Fatal("managed-defaults lookup changed the active routing lease")
	}
	prepare, activate, verify, restore := controller.counts()
	journal, stores, removes := store.snapshot()
	if prepare+activate+verify+restore+stores+removes != 0 || journal != nil {
		t.Fatalf("managed-defaults lookup touched routing authority: controller=%d/%d/%d/%d journal=%+v stores=%d removes=%d",
			prepare, activate, verify, restore, journal, stores, removes)
	}
}

func TestDarwinRoutingBrokerManagedDefaultsAbsentInvalidAndUnavailableAreValueFree(t *testing.T) {
	secret := "managed-app-secret-do-not-disclose"
	tests := []struct {
		name       string
		provider   darwinManagedPreferencesProvider
		wantExists bool
		wantErr    bool
	}{
		{name: "absent", provider: &darwinManagedPreferencesFakeProvider{}},
		{
			name: "provider error",
			provider: &darwinManagedPreferencesFakeProvider{
				err: errors.New("injected provider error containing " + secret),
			},
			wantErr: true,
		},
		{
			name: "invalid provider values",
			provider: &darwinManagedPreferencesFakeProvider{
				exists: true,
				managed: darwinManagedPreferences{
					tenantURL: "https://managed.example", appID: secret,
					updateCheck: "invalid",
				},
			},
			wantErr: true,
		},
		{name: "missing provider", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, controller, store := newDarwinRoutingBrokerFakeServer()
			server.managedDefaults = test.provider
			managed, exists, err := fetchDarwinManagedPreferencesFromBrokerWithDialer(
				context.Background(), 501,
				darwinRoutingBrokerPipeDialer{server: server, ctx: context.Background()},
				time.Second,
			)
			if (err != nil) != test.wantErr || exists != test.wantExists ||
				managed != (darwinManagedPreferences{}) {
				t.Fatalf("result managed=%+v exists=%t err=%v", managed, exists, err)
			}
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Fatal("managed-defaults client error disclosed a managed value")
			}
			prepare, activate, verify, restore := controller.counts()
			journal, stores, removes := store.snapshot()
			if prepare+activate+verify+restore+stores+removes != 0 || journal != nil {
				t.Fatal("managed-defaults failure touched routing authority")
			}
		})
	}
}

func TestDarwinRoutingBrokerUnauthorizedPeerCannotReadManagedDefaults(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		t.Run(fmt.Sprintf("authentication_%d", failAt), func(t *testing.T) {
			server, controller, store := newDarwinRoutingBrokerFakeServer()
			provider := &darwinManagedPreferencesFakeProvider{
				exists: true,
				managed: darwinManagedPreferences{
					tenantURL: "https://managed.example", appID: "managed-app",
					updateCheck: darwinManagedUpdateCheckUnspecified,
				},
			}
			server.managedDefaults = provider
			authenticator := server.authenticator.(*darwinRoutingBrokerFakeAuthenticator)
			authenticator.err = errors.New("unauthorized")
			authenticator.failAt = failAt
			_, _, err := fetchDarwinManagedPreferencesFromBrokerWithDialer(
				context.Background(), 501,
				darwinRoutingBrokerPipeDialer{server: server, ctx: context.Background()},
				100*time.Millisecond,
			)
			if err == nil {
				t.Fatal("unauthorized peer read managed defaults")
			}
			if calls, _ := provider.snapshot(); calls != 0 {
				t.Fatal("unauthorized peer reached the managed-defaults provider")
			}
			prepare, activate, verify, restore := controller.counts()
			journal, stores, removes := store.snapshot()
			if prepare+activate+verify+restore+stores+removes != 0 || journal != nil {
				t.Fatal("unauthorized managed-defaults lookup touched routing authority")
			}
		})
	}
}

func TestDarwinRoutingBrokerFailedRestoreRetainsRecoveryJournal(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	controller.restoreErr = errors.New("injected restore failure")
	ctx := context.Background()
	lease, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, 100*time.Millisecond,
	)
	if err != nil {
		t.Fatal(err)
	}
	releaseContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = lease.Release(releaseContext)
	var remote *darwinRoutingBrokerRemoteError
	if !errors.As(err, &remote) || remote.Code != "restore_failed" {
		t.Fatalf("release error = %v", err)
	}
	journal, _, removes := store.snapshot()
	if journal == nil || journal.Phase != darwinRoutingBrokerJournalRestorePending || removes != 0 {
		t.Fatalf("failed restore journal=%+v removes=%d", journal, removes)
	}
}

func TestDarwinRoutingBrokerUnauthorizedPeerCannotInspectOrMutate(t *testing.T) {
	server, controller, store := newDarwinRoutingBrokerFakeServer()
	authenticator := server.authenticator.(*darwinRoutingBrokerFakeAuthenticator)
	authenticator.err = errors.New("unauthorized")
	ctx := context.Background()
	_, err := acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, 501, "http://127.0.0.1:8401/proxy.pac",
		darwinRoutingBrokerPipeDialer{server: server, ctx: ctx},
		time.Second, 100*time.Millisecond,
	)
	if err == nil {
		t.Fatal("unauthorized peer acquired a lease")
	}
	prepare, activate, verify, restore := controller.counts()
	journal, stores, removes := store.snapshot()
	if prepare+activate+verify+restore+stores+removes != 0 || journal != nil {
		t.Fatalf("unauthorized peer reached authority: controller=%d/%d/%d/%d journal=%+v stores=%d removes=%d",
			prepare, activate, verify, restore, journal, stores, removes)
	}
}

func TestDarwinRoutingBrokerSingleLeaseRejectsConcurrentOwnerProcess(t *testing.T) {
	server, controller, _ := newDarwinRoutingBrokerFakeServer()
	server.heartbeatTimeout = time.Second
	firstServer, firstClient := net.Pipe()
	defer firstClient.Close()
	go server.handleConnection(context.Background(), firstServer)
	acquire := darwinRoutingBrokerRequest{
		SchemaVersion: 1, Operation: darwinRoutingBrokerAcquire,
		SessionID: darwinRoutingBrokerTestSession, PACURL: "http://127.0.0.1:8401/proxy.pac",
	}
	if err := writeCanonicalDarwinRoutingBrokerFrame(firstClient, acquire); err != nil {
		t.Fatal(err)
	}
	if response, err := readCanonicalDarwinRoutingBrokerResponse(firstClient); err != nil || response.Status != "active" {
		t.Fatalf("first response %+v err=%v", response, err)
	}
	secondServer, secondClient := net.Pipe()
	defer secondClient.Close()
	go server.handleConnection(context.Background(), secondServer)
	acquire.SessionID = "ffeeddccbbaa99887766554433221100"
	if err := writeCanonicalDarwinRoutingBrokerFrame(secondClient, acquire); err != nil {
		t.Fatal(err)
	}
	response, err := readCanonicalDarwinRoutingBrokerResponse(secondClient)
	if err != nil || response.Status != "error" || response.Code != "lease_busy" {
		t.Fatalf("second response %+v err=%v", response, err)
	}
	_ = firstClient.Close()
	select {
	case <-controller.restored:
	case <-time.After(time.Second):
		t.Fatal("first lease disconnect did not restore")
	}
}

func darwinRoutingBrokerWaitFor(t *testing.T, timeout time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for routing broker condition")
		}
		time.Sleep(time.Millisecond)
	}
}
