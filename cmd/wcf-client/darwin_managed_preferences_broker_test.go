//go:build darwin

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type darwinManagedPreferencesScriptedDialer struct {
	dialErr error
	handle  func(net.Conn)
}

func (dialer darwinManagedPreferencesScriptedDialer) Dial(
	context.Context,
	uint32,
) (net.Conn, error) {
	if dialer.dialErr != nil {
		return nil, dialer.dialErr
	}
	server, client := net.Pipe()
	go func() {
		defer server.Close()
		if dialer.handle != nil {
			dialer.handle(server)
		}
	}()
	return client, nil
}

func TestDarwinManagedPreferencesBrokerClientSendsOnlyTypedReadRequest(t *testing.T) {
	requestResult := make(chan darwinRoutingBrokerRequest, 1)
	dialer := darwinManagedPreferencesScriptedDialer{handle: func(connection net.Conn) {
		request, err := readCanonicalDarwinRoutingBrokerRequest(connection)
		if err != nil {
			requestResult <- darwinRoutingBrokerRequest{}
			return
		}
		requestResult <- request
		_ = writeCanonicalDarwinRoutingBrokerManagedDefaultsFrame(
			connection,
			darwinRoutingBrokerManagedDefaultsResponse{
				SchemaVersion: darwinRoutingBrokerProtocolSchema,
				Status:        "available",
				Defaults: &darwinRoutingBrokerManagedDefaults{
					TenantURL:   "https://managed.example",
					AppID:       "managed-app",
					UpdateCheck: darwinManagedUpdateCheckDisable,
				},
			},
		)
	}}
	managed, exists, err := fetchDarwinManagedPreferencesFromBrokerWithDialer(
		context.Background(), 501, dialer, time.Second,
	)
	if err != nil || !exists {
		t.Fatalf("broker fetch managed=%+v exists=%t err=%v", managed, exists, err)
	}
	if managed != (darwinManagedPreferences{
		tenantURL: "https://managed.example", appID: "managed-app",
		updateCheck: darwinManagedUpdateCheckDisable,
	}) {
		t.Fatalf("broker returned unexpected typed defaults: %+v", managed)
	}
	request := <-requestResult
	if request.Operation != darwinRoutingBrokerReadManagedDefaults || request.PACURL != "" ||
		request.SchemaVersion != darwinRoutingBrokerProtocolSchema ||
		validateDarwinRoutingBrokerSessionID(request.SessionID) != nil {
		t.Fatalf("managed-defaults request was not the closed read-only operation: %+v", request)
	}
}

func TestDarwinManagedPreferencesBrokerClientRejectsMalformedResponseWithoutValueLeak(t *testing.T) {
	secret := "managed-app-secret-do-not-log"
	tests := []struct {
		name   string
		dialer darwinRoutingBrokerDialer
	}{
		{
			name: "dial failure",
			dialer: darwinManagedPreferencesScriptedDialer{
				dialErr: errors.New("dial failure containing " + secret),
			},
		},
		{
			name: "unknown response field",
			dialer: darwinManagedPreferencesScriptedDialer{handle: func(connection net.Conn) {
				_, _ = readCanonicalDarwinRoutingBrokerRequest(connection)
				payload := []byte(`{"schema_version":1,"status":"absent","value":"` + secret + `"}`)
				_, _ = connection.Write(darwinRoutingBrokerTestFrame(payload))
			}},
		},
		{
			name: "invalid typed value",
			dialer: darwinManagedPreferencesScriptedDialer{handle: func(connection net.Conn) {
				_, _ = readCanonicalDarwinRoutingBrokerRequest(connection)
				_ = writeCanonicalDarwinRoutingBrokerManagedDefaultsFrame(
					connection,
					darwinRoutingBrokerManagedDefaultsResponse{
						SchemaVersion: 1,
						Status:        "available",
						Defaults: &darwinRoutingBrokerManagedDefaults{
							TenantURL: "https://managed.example", AppID: secret,
							UpdateCheck: "invalid",
						},
					},
				)
			}},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			managed, exists, err := fetchDarwinManagedPreferencesFromBrokerWithDialer(
				context.Background(), 501, test.dialer, time.Second,
			)
			if err == nil || exists || managed != (darwinManagedPreferences{}) {
				t.Fatalf("malformed broker result managed=%+v exists=%t err=%v", managed, exists, err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("broker client error disclosed managed data")
			}
		})
	}
}

func TestDarwinManagedPreferencesBrokerClientTimeoutIsBounded(t *testing.T) {
	received := make(chan struct{})
	dialer := darwinManagedPreferencesScriptedDialer{handle: func(connection net.Conn) {
		_, _ = readCanonicalDarwinRoutingBrokerRequest(connection)
		close(received)
		var sink bytes.Buffer
		_, _ = sink.ReadFrom(connection)
	}}
	started := time.Now()
	_, _, err := fetchDarwinManagedPreferencesFromBrokerWithDialer(
		context.Background(), 501, dialer, 20*time.Millisecond,
	)
	if err == nil {
		t.Fatal("silent broker did not time out")
	}
	select {
	case <-received:
	default:
		t.Fatal("timeout occurred before the bounded request was sent")
	}
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("managed-defaults broker timeout was not bounded: %s", elapsed)
	}
}
