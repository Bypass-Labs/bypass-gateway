//go:build darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

const (
	darwinRoutingBrokerHeartbeatInterval = 5 * time.Second
	darwinManagedDefaultsClientIOTimeout = 10 * time.Second
	// Acquisition can wait 20 seconds for package receipt reconciliation, then
	// consume a 20-second activation budget and a 20-second rollback budget.
	// Keep the client deadline strictly beyond that bounded worst case.
	darwinRoutingBrokerClientIOTimeout = 80 * time.Second
)

type darwinRoutingBrokerDialer interface {
	Dial(context.Context, uint32) (net.Conn, error)
}

type darwinRoutingBrokerUnixDialer struct{}

type darwinRoutingBrokerRemoteError struct {
	Code string
}

func (failure *darwinRoutingBrokerRemoteError) Error() string {
	if failure == nil || !validDarwinRoutingBrokerErrorCode(failure.Code) {
		return "routing broker returned an invalid failure"
	}
	return "routing broker refused the request: " + failure.Code
}

type darwinRoutingBrokerLease struct {
	connection        net.Conn
	sessionID         string
	pacURL            string
	heartbeatInterval time.Duration
	ioTimeout         time.Duration
	releaseRequest    chan chan error
	checkRequest      chan chan error
	done              chan struct{}

	stateMu sync.Mutex
	err     error

	releaseOnce     sync.Once
	releaseComplete chan struct{}
	releaseErr      error
}

func acquireDarwinRoutingBrokerLease(ctx context.Context, pacURL string) (*darwinRoutingBrokerLease, error) {
	return acquireDarwinRoutingBrokerLeaseWithDialer(
		ctx, uint32(os.Getuid()), pacURL, darwinRoutingBrokerUnixDialer{},
		darwinRoutingBrokerHeartbeatInterval, darwinRoutingBrokerClientIOTimeout,
	)
}

func probeDarwinRoutingBroker(ctx context.Context) error {
	return performDarwinRoutingBrokerMaintenanceWithDialer(
		ctx, uint32(os.Getuid()), darwinRoutingBrokerProbe,
		darwinRoutingBrokerUnixDialer{}, darwinRoutingBrokerClientIOTimeout,
	)
}

func recoverDarwinRoutingBroker(ctx context.Context) error {
	return performDarwinRoutingBrokerMaintenanceWithDialer(
		ctx, uint32(os.Getuid()), darwinRoutingBrokerRecover,
		darwinRoutingBrokerUnixDialer{}, darwinRoutingBrokerClientIOTimeout,
	)
}

func fetchDarwinManagedPreferencesFromBroker(
	ctx context.Context,
) (darwinManagedPreferences, bool, error) {
	return fetchDarwinManagedPreferencesFromBrokerWithDialer(
		ctx,
		uint32(os.Getuid()),
		darwinRoutingBrokerUnixDialer{},
		darwinManagedDefaultsClientIOTimeout,
	)
}

func fetchDarwinManagedPreferencesFromBrokerWithDialer(
	ctx context.Context,
	ownerUID uint32,
	dialer darwinRoutingBrokerDialer,
	ioTimeout time.Duration,
) (darwinManagedPreferences, bool, error) {
	if ctx == nil || ownerUID == 0 || dialer == nil || ioTimeout <= 0 {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker client configuration is invalid")
	}
	sessionID, err := newDarwinRoutingBrokerSessionID()
	if err != nil {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker session is unavailable")
	}
	connection, err := dialer.Dial(ctx, ownerUID)
	if err != nil {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker is unavailable")
	}
	defer connection.Close()
	deadline := time.Now().Add(ioTimeout)
	if contextDeadline, exists := ctx.Deadline(); exists && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker deadline is unavailable")
	}
	request := darwinRoutingBrokerRequest{
		SchemaVersion: darwinRoutingBrokerProtocolSchema,
		Operation:     darwinRoutingBrokerReadManagedDefaults,
		SessionID:     sessionID,
	}
	if err := writeCanonicalDarwinRoutingBrokerFrame(connection, request); err != nil {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker request failed")
	}
	response, err := readCanonicalDarwinRoutingBrokerManagedDefaultsResponse(connection)
	if err != nil {
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker response is invalid")
	}
	switch response.Status {
	case "absent":
		return darwinManagedPreferences{}, false, nil
	case "available":
		managed := darwinManagedPreferences{
			tenantURL:   response.Defaults.TenantURL,
			appID:       response.Defaults.AppID,
			updateCheck: response.Defaults.UpdateCheck,
		}
		if err := validateDarwinManagedPreferences(managed); err != nil {
			return darwinManagedPreferences{}, false,
				errors.New("managed preferences broker response is invalid")
		}
		return managed, true, nil
	case "error":
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker refused the request")
	default:
		return darwinManagedPreferences{}, false,
			errors.New("managed preferences broker response is invalid")
	}
}

func performDarwinRoutingBrokerMaintenanceWithDialer(ctx context.Context, ownerUID uint32,
	operation darwinRoutingBrokerOperation, dialer darwinRoutingBrokerDialer, ioTimeout time.Duration,
) error {
	if ownerUID == 0 || dialer == nil || ioTimeout <= 0 ||
		(operation != darwinRoutingBrokerProbe && operation != darwinRoutingBrokerRecover) {
		return errors.New("routing broker maintenance client configuration is invalid")
	}
	sessionID, err := newDarwinRoutingBrokerSessionID()
	if err != nil {
		return err
	}
	connection, err := dialer.Dial(ctx, ownerUID)
	if err != nil {
		return fmt.Errorf("connect to routing broker: %w", err)
	}
	defer connection.Close()
	deadline := time.Now().Add(ioTimeout)
	if contextDeadline, exists := ctx.Deadline(); exists && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
	request := darwinRoutingBrokerRequest{
		SchemaVersion: darwinRoutingBrokerProtocolSchema,
		Operation:     operation,
		SessionID:     sessionID,
	}
	if err := writeCanonicalDarwinRoutingBrokerFrame(connection, request); err != nil {
		return err
	}
	response, err := readCanonicalDarwinRoutingBrokerResponse(connection)
	if err != nil {
		return err
	}
	if response.Status == "error" {
		return &darwinRoutingBrokerRemoteError{Code: response.Code}
	}
	wanted := "ready"
	if operation == darwinRoutingBrokerRecover {
		wanted = "recovered"
	}
	if response.Status != wanted {
		return errors.New("routing broker returned an unexpected maintenance state")
	}
	return nil
}

func acquireDarwinRoutingBrokerLeaseWithDialer(ctx context.Context, ownerUID uint32, pacURL string,
	dialer darwinRoutingBrokerDialer, heartbeatInterval, ioTimeout time.Duration,
) (*darwinRoutingBrokerLease, error) {
	if ownerUID == 0 || dialer == nil || heartbeatInterval <= 0 || ioTimeout <= 0 {
		return nil, errors.New("routing broker client configuration is invalid")
	}
	canonical, err := canonicalDarwinRoutingBrokerPACURL(pacURL)
	if err != nil || canonical != pacURL {
		return nil, errors.New("routing broker client PAC URL is invalid")
	}
	sessionID, err := newDarwinRoutingBrokerSessionID()
	if err != nil {
		return nil, err
	}
	connection, err := dialer.Dial(ctx, ownerUID)
	if err != nil {
		return nil, fmt.Errorf("connect to routing broker: %w", err)
	}
	lease := &darwinRoutingBrokerLease{
		connection: connection, sessionID: sessionID, pacURL: pacURL,
		heartbeatInterval: heartbeatInterval, ioTimeout: ioTimeout,
		releaseRequest: make(chan chan error), checkRequest: make(chan chan error), done: make(chan struct{}),
		releaseComplete: make(chan struct{}),
	}
	if err := lease.exchange(ctx, darwinRoutingBrokerAcquire, "active"); err != nil {
		_ = connection.Close()
		return nil, err
	}
	go lease.run()
	return lease, nil
}

func (darwinRoutingBrokerUnixDialer) Dial(ctx context.Context, ownerUID uint32) (net.Conn, error) {
	if ownerUID == 0 {
		return nil, errors.New("routing broker owner UID is invalid")
	}
	if err := validateDarwinRoutingBrokerSocket(ownerUID); err != nil {
		return nil, err
	}
	connection, err := (&net.Dialer{}).DialContext(ctx, "unix", darwinRoutingBrokerSocketPath)
	if err != nil {
		return nil, err
	}
	return connection, nil
}

func validateDarwinRoutingBrokerSocket(ownerUID uint32) error {
	if ownerUID == 0 {
		return errors.New("routing broker socket owner is invalid")
	}
	if err := validateDarwinRoutingBrokerRuntimeDirectory(); err != nil {
		return err
	}
	info, err := os.Lstat(darwinRoutingBrokerSocketPath)
	if err != nil {
		return fmt.Errorf("inspect routing broker socket: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 ||
		info.Mode().Perm() != 0o600 || darwinRoutingBrokerFileUID(info) != ownerUID {
		return errors.New("routing broker socket is not the exact owner-only Unix socket")
	}
	return nil
}

func (lease *darwinRoutingBrokerLease) run() {
	ticker := time.NewTicker(lease.heartbeatInterval)
	defer ticker.Stop()
	defer lease.connection.Close()
	defer close(lease.done)
	for {
		select {
		case <-ticker.C:
			if err := lease.exchange(context.Background(), darwinRoutingBrokerPing, "alive"); err != nil {
				lease.setError(err)
				return
			}
		case result := <-lease.releaseRequest:
			err := lease.exchange(context.Background(), darwinRoutingBrokerRelease, "released")
			lease.setError(err)
			result <- err
			return
		case result := <-lease.checkRequest:
			err := lease.exchange(context.Background(), darwinRoutingBrokerPing, "alive")
			if err != nil {
				lease.setError(err)
				result <- err
				return
			}
			result <- nil
		}
	}
}

func (lease *darwinRoutingBrokerLease) exchange(ctx context.Context, operation darwinRoutingBrokerOperation,
	wantedStatus string,
) error {
	if lease == nil || lease.connection == nil {
		return errors.New("routing broker lease is unavailable")
	}
	request := darwinRoutingBrokerRequest{
		SchemaVersion: darwinRoutingBrokerProtocolSchema,
		Operation:     operation,
		SessionID:     lease.sessionID,
	}
	if operation == darwinRoutingBrokerAcquire {
		request.PACURL = lease.pacURL
	}
	if err := validateDarwinRoutingBrokerRequest(request); err != nil {
		return err
	}
	deadline := time.Now().Add(lease.ioTimeout)
	if contextDeadline, exists := ctx.Deadline(); exists && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = lease.connection.SetWriteDeadline(deadline)
	if err := writeCanonicalDarwinRoutingBrokerFrame(lease.connection, request); err != nil {
		return err
	}
	_ = lease.connection.SetReadDeadline(deadline)
	response, err := readCanonicalDarwinRoutingBrokerResponse(lease.connection)
	if err != nil {
		return err
	}
	if response.Status == "error" {
		return &darwinRoutingBrokerRemoteError{Code: response.Code}
	}
	if response.Status != wantedStatus {
		return errors.New("routing broker returned an unexpected success state")
	}
	return nil
}

func (lease *darwinRoutingBrokerLease) Done() <-chan struct{} {
	if lease == nil {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return lease.done
}

func (lease *darwinRoutingBrokerLease) Err() error {
	if lease == nil {
		return errors.New("routing broker lease is nil")
	}
	lease.stateMu.Lock()
	defer lease.stateMu.Unlock()
	return lease.err
}

func (lease *darwinRoutingBrokerLease) Release(ctx context.Context) error {
	if lease == nil {
		return nil
	}
	lease.releaseOnce.Do(func() {
		go func() {
			defer close(lease.releaseComplete)
			result := make(chan error, 1)
			select {
			case lease.releaseRequest <- result:
				lease.releaseErr = <-result
			case <-lease.done:
				lease.releaseErr = lease.Err()
				if lease.releaseErr == nil {
					lease.releaseErr = errors.New("routing broker lease ended before release")
				}
			}
		}()
	})
	select {
	case <-lease.releaseComplete:
		return lease.releaseErr
	case <-ctx.Done():
		_ = lease.connection.Close()
		return ctx.Err()
	}
}

func (lease *darwinRoutingBrokerLease) Check(ctx context.Context) error {
	if lease == nil {
		return errors.New("routing broker lease is nil")
	}
	result := make(chan error, 1)
	select {
	case lease.checkRequest <- result:
	case <-lease.done:
		return liveDarwinRoutingLeaseError(lease)
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		_ = lease.connection.Close()
		return ctx.Err()
	}
}

func (lease *darwinRoutingBrokerLease) setError(err error) {
	lease.stateMu.Lock()
	defer lease.stateMu.Unlock()
	lease.err = err
}
