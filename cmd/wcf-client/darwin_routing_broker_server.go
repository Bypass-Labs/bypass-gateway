//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

const (
	darwinRoutingBrokerHeartbeatTimeout = 20 * time.Second
	darwinRoutingBrokerIOTimeout        = 5 * time.Second
)

var errDarwinRoutingBrokerRecoveryRequired = errors.New("routing broker recovery journal must be resolved before acquisition")

type darwinRoutingBrokerPeerAuthenticator interface {
	Authenticate(net.Conn, uint32) (darwinRoutingBrokerPeerIdentity, error)
}

type darwinRoutingBrokerPeerIdentity struct {
	UID        uint32
	PID        int32
	PIDVersion uint32
	CDHash     [20]byte
}

type darwinRoutingBrokerPACController interface {
	Prepare(context.Context, string) ([]darwinRoutingBrokerServiceSnapshot, error)
	Activate(context.Context, darwinRoutingBrokerJournal) error
	VerifyActive(context.Context, darwinRoutingBrokerJournal) error
	Restore(context.Context, darwinRoutingBrokerJournal) error
}

type darwinManagedPreferencesProvider interface {
	Load(context.Context) (darwinManagedPreferences, bool, error)
}

type darwinRoutingBrokerServer struct {
	ownerUID         uint32
	authenticator    darwinRoutingBrokerPeerAuthenticator
	controller       darwinRoutingBrokerPACController
	journal          darwinRoutingBrokerJournalStore
	managedDefaults  darwinManagedPreferencesProvider
	installReady     func(context.Context) error
	heartbeatTimeout time.Duration
	ioTimeout        time.Duration

	leaseMu      sync.Mutex
	leaseSession string
	leaseConn    net.Conn
	handlers     sync.WaitGroup
}

func (server *darwinRoutingBrokerServer) validate() error {
	if err := server.validateRecovery(); err != nil || server.authenticator == nil {
		return errors.New("routing broker server configuration is incomplete")
	}
	return server.validateTimeouts()
}

// Recovery deliberately does not depend on a live installation-owner account
// or a peer authenticator. The root daemon must be able to undo a durable
// machine-wide PAC transaction after that account has been deleted or renamed.
func (server *darwinRoutingBrokerServer) validateRecovery() error {
	if server == nil || server.ownerUID == 0 || server.controller == nil || server.journal == nil {
		return errors.New("routing broker recovery configuration is incomplete")
	}
	return server.validateTimeouts()
}

func (server *darwinRoutingBrokerServer) validateTimeouts() error {
	if server.heartbeatTimeout <= 0 {
		server.heartbeatTimeout = darwinRoutingBrokerHeartbeatTimeout
	}
	if server.ioTimeout <= 0 {
		server.ioTimeout = darwinRoutingBrokerIOTimeout
	}
	if server.heartbeatTimeout <= server.ioTimeout {
		return errors.New("routing broker heartbeat timeout must exceed its I/O timeout")
	}
	return nil
}

func (server *darwinRoutingBrokerServer) Recover(ctx context.Context) error {
	if err := server.validateRecovery(); err != nil {
		return err
	}
	journal, exists, err := server.journal.Load()
	if err != nil || !exists {
		return err
	}
	if journal.OwnerUID != server.ownerUID {
		return errors.New("routing broker journal belongs to another installation owner")
	}
	return server.restoreJournal(ctx, &journal)
}

func (server *darwinRoutingBrokerServer) Serve(ctx context.Context, listener net.Listener) error {
	if err := server.validate(); err != nil {
		return err
	}
	if listener == nil {
		return errors.New("routing broker listener is nil")
	}
	closed := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			server.closeActiveConnection()
		case <-closed:
		}
	}()
	defer close(closed)
	defer func() {
		_ = listener.Close()
		server.closeActiveConnection()
		server.handlers.Wait()
	}()
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return ctx.Err()
			}
			return fmt.Errorf("accept routing broker connection: %w", err)
		}
		server.handlers.Add(1)
		go func() {
			defer server.handlers.Done()
			server.handleConnection(ctx, connection)
		}()
	}
}

func (server *darwinRoutingBrokerServer) handleConnection(ctx context.Context, connection net.Conn) {
	defer connection.Close()
	identity, err := server.authenticator.Authenticate(connection, server.ownerUID)
	if err != nil || identity.UID != server.ownerUID {
		return
	}
	_ = connection.SetReadDeadline(time.Now().Add(server.ioTimeout))
	request, err := readCanonicalDarwinRoutingBrokerRequest(connection)
	if err != nil {
		server.writeErrorResponse(connection, "protocol_invalid")
		return
	}
	identity, err = server.authenticator.Authenticate(connection, server.ownerUID)
	if err != nil || identity.UID != server.ownerUID {
		server.writeErrorResponse(connection, "peer_unauthorized")
		return
	}
	if request.Operation == darwinRoutingBrokerReadManagedDefaults {
		server.handleManagedDefaultsRequest(ctx, connection)
		return
	}
	if request.Operation == darwinRoutingBrokerProbe || request.Operation == darwinRoutingBrokerRecover {
		server.handleMaintenanceRequest(connection, request)
		return
	}
	if request.Operation != darwinRoutingBrokerAcquire {
		server.writeErrorResponse(connection, "acquire_required")
		return
	}
	// Do not claim the lease while waiting: postinstall must still be able to
	// probe the clean broker before it can hand off receipt reconciliation.
	if server.installReady != nil {
		installContext, cancel := context.WithTimeout(ctx, server.ioTimeout*4)
		err := server.installReady(installContext)
		cancel()
		if err != nil {
			server.writeErrorResponse(connection, "activation_failed")
			return
		}
		// Package installation may have stopped this client while it waited.
		identity, err = server.authenticator.Authenticate(connection, server.ownerUID)
		if err != nil || identity.UID != server.ownerUID {
			server.writeErrorResponse(connection, "peer_unauthorized")
			return
		}
	}
	if !server.claimLease(request.SessionID, connection) {
		server.writeErrorResponse(connection, "lease_busy")
		return
	}
	defer server.dropLease(request.SessionID, connection)

	journal, err := server.activateLease(ctx, request)
	if err != nil {
		code := "activation_failed"
		if errors.Is(err, errDarwinRoutingBrokerRecoveryRequired) {
			code = "recovery_required"
		}
		server.dropLease(request.SessionID, connection)
		server.writeErrorResponse(connection, code)
		return
	}
	restoreRequired := true
	defer func() {
		if restoreRequired {
			restoreContext, cancel := context.WithTimeout(context.Background(), server.ioTimeout*4)
			defer cancel()
			_ = server.restoreJournal(restoreContext, &journal)
		}
	}()
	if err := server.writeResponse(connection, darwinRoutingBrokerResponse{
		SchemaVersion: darwinRoutingBrokerProtocolSchema, Status: "active",
	}); err != nil {
		return
	}

	for {
		_ = connection.SetReadDeadline(time.Now().Add(server.heartbeatTimeout))
		request, err = readCanonicalDarwinRoutingBrokerRequest(connection)
		if err != nil {
			return
		}
		identity, err = server.authenticator.Authenticate(connection, server.ownerUID)
		if err != nil || identity.UID != server.ownerUID {
			server.writeErrorResponse(connection, "peer_unauthorized")
			return
		}
		if request.SessionID != journal.SessionID {
			server.writeErrorResponse(connection, "session_mismatch")
			return
		}
		switch request.Operation {
		case darwinRoutingBrokerPing:
			verifyContext, cancel := context.WithTimeout(ctx, server.ioTimeout)
			err := server.controller.VerifyActive(verifyContext, journal)
			cancel()
			if err != nil {
				server.writeErrorResponse(connection, "routing_changed")
				return
			}
			if err := server.writeResponse(connection, darwinRoutingBrokerResponse{
				SchemaVersion: darwinRoutingBrokerProtocolSchema, Status: "alive",
			}); err != nil {
				return
			}
		case darwinRoutingBrokerRelease:
			restoreContext, cancel := context.WithTimeout(context.Background(), server.ioTimeout*4)
			err := server.restoreJournal(restoreContext, &journal)
			cancel()
			restoreRequired = false
			server.dropLease(request.SessionID, connection)
			if err != nil {
				server.writeErrorResponse(connection, "restore_failed")
				return
			}
			_ = server.writeResponse(connection, darwinRoutingBrokerResponse{
				SchemaVersion: darwinRoutingBrokerProtocolSchema, Status: "released",
			})
			return
		default:
			server.writeErrorResponse(connection, "operation_invalid")
			return
		}
	}
}

func (server *darwinRoutingBrokerServer) handleManagedDefaultsRequest(
	ctx context.Context,
	connection net.Conn,
) {
	writeResponse := func(response darwinRoutingBrokerManagedDefaultsResponse) {
		if validateDarwinRoutingBrokerManagedDefaultsResponse(response) != nil {
			response = darwinRoutingBrokerManagedDefaultsResponse{
				SchemaVersion: darwinRoutingBrokerProtocolSchema,
				Status:        "error",
				Code:          "managed_preferences_invalid",
			}
		}
		_ = connection.SetWriteDeadline(time.Now().Add(server.ioTimeout))
		_ = writeCanonicalDarwinRoutingBrokerManagedDefaultsFrame(connection, response)
	}
	if server.managedDefaults == nil {
		writeResponse(darwinRoutingBrokerManagedDefaultsResponse{
			SchemaVersion: darwinRoutingBrokerProtocolSchema,
			Status:        "error",
			Code:          "managed_preferences_unavailable",
		})
		return
	}
	loadContext, cancel := context.WithTimeout(ctx, server.ioTimeout)
	managed, exists, err := server.managedDefaults.Load(loadContext)
	cancel()
	if err != nil {
		writeResponse(darwinRoutingBrokerManagedDefaultsResponse{
			SchemaVersion: darwinRoutingBrokerProtocolSchema,
			Status:        "error",
			Code:          "managed_preferences_invalid",
		})
		return
	}
	if !exists {
		writeResponse(darwinRoutingBrokerManagedDefaultsResponse{
			SchemaVersion: darwinRoutingBrokerProtocolSchema,
			Status:        "absent",
		})
		return
	}
	writeResponse(darwinRoutingBrokerManagedDefaultsResponse{
		SchemaVersion: darwinRoutingBrokerProtocolSchema,
		Status:        "available",
		Defaults: &darwinRoutingBrokerManagedDefaults{
			TenantURL:   managed.tenantURL,
			AppID:       managed.appID,
			UpdateCheck: managed.updateCheck,
		},
	})
}

func (server *darwinRoutingBrokerServer) handleMaintenanceRequest(connection net.Conn,
	request darwinRoutingBrokerRequest,
) {
	if !server.claimLease(request.SessionID, connection) {
		server.writeErrorResponse(connection, "lease_busy")
		return
	}
	respond := func(response darwinRoutingBrokerResponse) {
		server.dropLease(request.SessionID, connection)
		_ = server.writeResponse(connection, response)
	}
	respondError := func(code string) {
		server.dropLease(request.SessionID, connection)
		server.writeErrorResponse(connection, code)
	}
	if request.Operation == darwinRoutingBrokerProbe {
		_, exists, err := server.journal.Load()
		if err != nil {
			respondError("recovery_failed")
			return
		}
		if exists {
			respondError("recovery_required")
			return
		}
		respond(darwinRoutingBrokerResponse{
			SchemaVersion: darwinRoutingBrokerProtocolSchema, Status: "ready",
		})
		return
	}
	recoveryContext, cancel := context.WithTimeout(context.Background(), server.ioTimeout*4)
	err := server.Recover(recoveryContext)
	cancel()
	if err != nil {
		respondError("recovery_failed")
		return
	}
	if _, exists, err := server.journal.Load(); err != nil || exists {
		respondError("recovery_failed")
		return
	}
	respond(darwinRoutingBrokerResponse{
		SchemaVersion: darwinRoutingBrokerProtocolSchema, Status: "recovered",
	})
}

func (server *darwinRoutingBrokerServer) activateLease(ctx context.Context,
	request darwinRoutingBrokerRequest,
) (darwinRoutingBrokerJournal, error) {
	operationContext, cancel := context.WithTimeout(ctx, server.ioTimeout*4)
	defer cancel()
	if _, exists, err := server.journal.Load(); err != nil {
		return darwinRoutingBrokerJournal{}, fmt.Errorf("inspect routing broker recovery journal: %w", err)
	} else if exists {
		if err := server.retryPendingRecovery(operationContext); err != nil {
			return darwinRoutingBrokerJournal{}, errors.Join(errDarwinRoutingBrokerRecoveryRequired, err)
		}
	}
	services, err := server.controller.Prepare(operationContext, request.PACURL)
	if err != nil {
		return darwinRoutingBrokerJournal{}, err
	}
	journal := darwinRoutingBrokerJournal{
		SchemaVersion: darwinRoutingBrokerJournalSchema,
		OwnerUID:      server.ownerUID,
		Phase:         darwinRoutingBrokerJournalPrepared,
		SessionID:     request.SessionID,
		PACURL:        request.PACURL,
		Services:      services,
	}
	canonicalizeDarwinRoutingBrokerServices(journal.Services)
	if err := validateDarwinRoutingBrokerJournal(journal); err != nil {
		return journal, err
	}
	if err := server.journal.Store(journal); err != nil {
		return journal, fmt.Errorf("persist routing broker prepare journal: %w", err)
	}
	if err := server.controller.Activate(operationContext, journal); err != nil {
		return journal, errors.Join(err, server.rollbackJournal(&journal))
	}
	journal.Phase = darwinRoutingBrokerJournalActive
	if err := server.journal.Store(journal); err != nil {
		return journal, errors.Join(err, server.rollbackJournal(&journal))
	}
	return journal, nil
}

func (server *darwinRoutingBrokerServer) retryPendingRecovery(ctx context.Context) error {
	var recoveryErr error
	for attempt := 0; attempt < 3; attempt++ {
		recoveryErr = server.Recover(ctx)
		if recoveryErr == nil {
			if _, exists, err := server.journal.Load(); err != nil {
				return err
			} else if !exists {
				return nil
			}
			recoveryErr = errors.New("routing broker recovery left its journal present")
		}
		if attempt < 2 {
			delay := time.Duration(attempt+1) * 50 * time.Millisecond
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return errors.Join(recoveryErr, ctx.Err())
			case <-timer.C:
			}
		}
	}
	return recoveryErr
}

func (server *darwinRoutingBrokerServer) rollbackJournal(
	journal *darwinRoutingBrokerJournal,
) error {
	restoreContext, cancel := context.WithTimeout(context.Background(), server.ioTimeout*4)
	defer cancel()
	return server.restoreJournal(restoreContext, journal)
}

func (server *darwinRoutingBrokerServer) restoreJournal(ctx context.Context,
	journal *darwinRoutingBrokerJournal,
) error {
	if journal == nil {
		return errors.New("routing broker restore journal is nil")
	}
	journal.Phase = darwinRoutingBrokerJournalRestorePending
	markErr := server.journal.Store(*journal)
	restoreErr := server.controller.Restore(ctx, *journal)
	if restoreErr != nil {
		return errors.Join(markErr, restoreErr)
	}
	removeErr := server.journal.Remove()
	return errors.Join(markErr, removeErr)
}

func (server *darwinRoutingBrokerServer) claimLease(sessionID string, connection net.Conn) bool {
	server.leaseMu.Lock()
	defer server.leaseMu.Unlock()
	if server.leaseSession != "" || server.leaseConn != nil {
		return false
	}
	server.leaseSession = sessionID
	server.leaseConn = connection
	return true
}

func (server *darwinRoutingBrokerServer) dropLease(sessionID string, connection net.Conn) {
	server.leaseMu.Lock()
	defer server.leaseMu.Unlock()
	if server.leaseSession == sessionID && server.leaseConn == connection {
		server.leaseSession = ""
		server.leaseConn = nil
	}
}

func (server *darwinRoutingBrokerServer) closeActiveConnection() {
	server.leaseMu.Lock()
	defer server.leaseMu.Unlock()
	if server.leaseConn != nil {
		_ = server.leaseConn.Close()
	}
}

func (server *darwinRoutingBrokerServer) writeResponse(connection net.Conn,
	response darwinRoutingBrokerResponse,
) error {
	_ = connection.SetWriteDeadline(time.Now().Add(server.ioTimeout))
	return writeCanonicalDarwinRoutingBrokerFrame(connection, response)
}

func (server *darwinRoutingBrokerServer) writeErrorResponse(connection net.Conn, code string) {
	if !validDarwinRoutingBrokerErrorCode(code) {
		code = "internal_error"
	}
	_ = server.writeResponse(connection, darwinRoutingBrokerResponse{
		SchemaVersion: darwinRoutingBrokerProtocolSchema,
		Status:        "error",
		Code:          code,
	})
}
