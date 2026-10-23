//go:build darwin

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"testing"
)

const darwinRoutingBrokerTestSession = "00112233445566778899aabbccddeeff"

func TestDarwinRoutingBrokerPACURLCanonicalAllowlist(t *testing.T) {
	t.Parallel()
	for _, candidate := range []string{
		"http://127.0.0.1:8401/proxy.pac",
		"http://localhost:1/proxy.pac",
		"http://[::1]:65535/proxy.pac",
		"http://127.0.0.1:8401/proxy.pac?v=" + strings.Repeat("a", 64),
		"http://[::1]:8401/proxy.pac?v=" + strings.Repeat("0", 64),
	} {
		candidate := candidate
		t.Run(candidate, func(t *testing.T) {
			t.Parallel()
			canonical, err := canonicalDarwinRoutingBrokerPACURL(candidate)
			if err != nil || canonical != candidate {
				t.Fatalf("canonical PAC rejected: got %q, err %v", canonical, err)
			}
		})
	}
	for _, candidate := range []string{
		"", " http://127.0.0.1:8401/proxy.pac", "HTTP://127.0.0.1:8401/proxy.pac",
		"http://127.0.0.1:08401/proxy.pac", "http://127.0.0.1:0/proxy.pac",
		"http://127.0.0.1:65536/proxy.pac", "http://127.0.0.2:8401/proxy.pac",
		"http://LOCALHOST:8401/proxy.pac", "http://[0:0:0:0:0:0:0:1]:8401/proxy.pac",
		"https://127.0.0.1:8401/proxy.pac", "http://user@127.0.0.1:8401/proxy.pac",
		"http://127.0.0.1:8401/not-proxy.pac", "http://127.0.0.1:8401/proxy.pac?x=1",
		"http://127.0.0.1:8401/proxy.pac#x", "http://127.0.0.1/proxy.pac",
		"http://127.0.0.1:8401//proxy.pac", "http://127.0.0.1:8401/%70roxy.pac",
		"http://127.0.0.1:8401/proxy.pac?", "http://127.0.0.1:8401/proxy.pac?v=",
		"http://127.0.0.1:8401/proxy.pac?v=" + strings.Repeat("A", 64),
		"http://127.0.0.1:8401/proxy.pac?v=" + strings.Repeat("a", 63),
		"http://127.0.0.1:8401/proxy.pac?v=" + strings.Repeat("a", 64) + "&v=1",
		"http://127.0.0.1:8401/proxy.pac?v=" + strings.Repeat("%61", 64),
	} {
		candidate := candidate
		t.Run("reject_"+strings.ReplaceAll(candidate, "/", "_"), func(t *testing.T) {
			t.Parallel()
			if canonical, err := canonicalDarwinRoutingBrokerPACURL(candidate); err == nil {
				t.Fatalf("non-canonical PAC accepted as %q", canonical)
			}
		})
	}
}

func TestDarwinRoutingBrokerRequestIsClosedAndOperationBound(t *testing.T) {
	t.Parallel()
	valid := darwinRoutingBrokerRequest{
		SchemaVersion: darwinRoutingBrokerProtocolSchema,
		Operation:     darwinRoutingBrokerAcquire,
		SessionID:     darwinRoutingBrokerTestSession,
		PACURL:        "http://127.0.0.1:8401/proxy.pac",
	}
	if err := validateDarwinRoutingBrokerRequest(valid); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*darwinRoutingBrokerRequest){
		"schema":  func(request *darwinRoutingBrokerRequest) { request.SchemaVersion = 2 },
		"session": func(request *darwinRoutingBrokerRequest) { request.SessionID = strings.ToUpper(request.SessionID) },
		"op":      func(request *darwinRoutingBrokerRequest) { request.Operation = "networksetup" },
		"pac":     func(request *darwinRoutingBrokerRequest) { request.PACURL = "https://foreign.example/pac" },
	} {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			request := valid
			mutate(&request)
			if err := validateDarwinRoutingBrokerRequest(request); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
	for _, operation := range []darwinRoutingBrokerOperation{
		darwinRoutingBrokerPing, darwinRoutingBrokerRelease,
		darwinRoutingBrokerProbe, darwinRoutingBrokerRecover,
		darwinRoutingBrokerReadManagedDefaults,
	} {
		request := valid
		request.Operation = operation
		request.PACURL = ""
		if err := validateDarwinRoutingBrokerRequest(request); err != nil {
			t.Fatalf("%s rejected: %v", operation, err)
		}
		request.PACURL = valid.PACURL
		if err := validateDarwinRoutingBrokerRequest(request); err == nil {
			t.Fatalf("%s accepted PAC mutation data", operation)
		}
	}
}

func TestDarwinRoutingBrokerManagedDefaultsResponseIsClosedAndTyped(t *testing.T) {
	t.Parallel()
	valid := []darwinRoutingBrokerManagedDefaultsResponse{
		{
			SchemaVersion: darwinRoutingBrokerProtocolSchema,
			Status:        "available",
			Defaults: &darwinRoutingBrokerManagedDefaults{
				TenantURL:   "https://managed.example",
				AppID:       "managed-app",
				UpdateCheck: darwinManagedUpdateCheckDisable,
			},
		},
		{
			SchemaVersion: darwinRoutingBrokerProtocolSchema,
			Status:        "available",
			Defaults: &darwinRoutingBrokerManagedDefaults{
				UpdateCheck: darwinManagedUpdateCheckAllow,
			},
		},
		{SchemaVersion: darwinRoutingBrokerProtocolSchema, Status: "absent"},
		{
			SchemaVersion: darwinRoutingBrokerProtocolSchema,
			Status:        "error",
			Code:          "managed_preferences_invalid",
		},
	}
	for _, response := range valid {
		if err := validateDarwinRoutingBrokerManagedDefaultsResponse(response); err != nil {
			t.Fatalf("valid managed-defaults response rejected: %+v: %v", response, err)
		}
		var frame bytes.Buffer
		if err := writeCanonicalDarwinRoutingBrokerManagedDefaultsFrame(&frame, response); err != nil {
			t.Fatal(err)
		}
		decoded, err := readCanonicalDarwinRoutingBrokerManagedDefaultsResponse(&frame)
		if err != nil || !reflect.DeepEqual(decoded, response) {
			t.Fatalf("managed-defaults round trip got %+v, err %v", decoded, err)
		}
	}

	invalid := []darwinRoutingBrokerManagedDefaultsResponse{
		{},
		{SchemaVersion: 2, Status: "absent"},
		{SchemaVersion: 1, Status: "unknown"},
		{SchemaVersion: 1, Status: "available"},
		{SchemaVersion: 1, Status: "available", Code: "failure", Defaults: valid[0].Defaults},
		{SchemaVersion: 1, Status: "available", Defaults: &darwinRoutingBrokerManagedDefaults{
			TenantURL: "https://managed.example", UpdateCheck: darwinManagedUpdateCheckUnspecified,
		}},
		{SchemaVersion: 1, Status: "available", Defaults: &darwinRoutingBrokerManagedDefaults{
			TenantURL: "http://foreign.example", AppID: "managed-app",
			UpdateCheck: darwinManagedUpdateCheckUnspecified,
		}},
		{SchemaVersion: 1, Status: "available", Defaults: &darwinRoutingBrokerManagedDefaults{
			TenantURL: "https://managed.example", AppID: "-invalid",
			UpdateCheck: darwinManagedUpdateCheckUnspecified,
		}},
		{SchemaVersion: 1, Status: "available", Defaults: &darwinRoutingBrokerManagedDefaults{
			UpdateCheck: "sometimes",
		}},
		{SchemaVersion: 1, Status: "absent", Code: "failure"},
		{SchemaVersion: 1, Status: "absent", Defaults: valid[1].Defaults},
		{SchemaVersion: 1, Status: "error"},
		{SchemaVersion: 1, Status: "error", Code: "Failure"},
		{SchemaVersion: 1, Status: "error", Code: "failure"},
		{SchemaVersion: 1, Status: "error", Code: "failure", Defaults: valid[1].Defaults},
	}
	for _, response := range invalid {
		if err := validateDarwinRoutingBrokerManagedDefaultsResponse(response); err == nil {
			t.Fatalf("invalid managed-defaults response accepted: %+v", response)
		}
	}
}

func TestDarwinRoutingBrokerManagedDefaultsFrameRejectsNoncanonicalAndOversizedData(t *testing.T) {
	t.Parallel()
	for name, payload := range map[string][]byte{
		"unknown":   []byte(`{"schema_version":1,"status":"absent","extra":true}`),
		"reordered": []byte(`{"status":"absent","schema_version":1}`),
		"duplicate": []byte(`{"schema_version":1,"status":"absent","status":"absent"}`),
		"trailing":  []byte(`{"schema_version":1,"status":"absent"}{}`),
	} {
		name, payload := name, payload
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := readCanonicalDarwinRoutingBrokerManagedDefaultsResponse(
				bytes.NewReader(darwinRoutingBrokerTestFrame(payload)),
			); err == nil {
				t.Fatal("non-canonical managed-defaults response accepted")
			}
		})
	}
	var oversizedHeader [4]byte
	binary.BigEndian.PutUint32(oversizedHeader[:], darwinManagedDefaultsFrameMaxBytes+1)
	if _, err := readCanonicalDarwinRoutingBrokerManagedDefaultsResponse(
		bytes.NewReader(oversizedHeader[:]),
	); err == nil {
		t.Fatal("oversized managed-defaults response accepted")
	}
	oversized := darwinRoutingBrokerManagedDefaultsResponse{
		SchemaVersion: 1,
		Status:        "available",
		Defaults: &darwinRoutingBrokerManagedDefaults{
			TenantURL: "https://" + strings.Repeat("x", darwinManagedDefaultsFrameMaxBytes),
			AppID:     "managed-app", UpdateCheck: darwinManagedUpdateCheckUnspecified,
		},
	}
	if err := writeCanonicalDarwinRoutingBrokerManagedDefaultsFrame(io.Discard, oversized); err == nil {
		t.Fatal("oversized managed-defaults frame was written")
	}
}

func TestDarwinRoutingBrokerFrameRequiresCanonicalStructJSON(t *testing.T) {
	t.Parallel()
	request := darwinRoutingBrokerRequest{
		SchemaVersion: 1, Operation: darwinRoutingBrokerAcquire,
		SessionID: darwinRoutingBrokerTestSession, PACURL: "http://127.0.0.1:8401/proxy.pac",
	}
	var frame bytes.Buffer
	if err := writeCanonicalDarwinRoutingBrokerFrame(&frame, request); err != nil {
		t.Fatal(err)
	}
	decoded, err := readCanonicalDarwinRoutingBrokerRequest(&frame)
	if err != nil || decoded != request {
		t.Fatalf("frame round trip got %+v, err %v", decoded, err)
	}
	canonical, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for name, payload := range map[string][]byte{
		"unknown":    append(bytes.TrimSuffix(canonical, []byte("}")), []byte(`,"service":"Wi-Fi"}`)...),
		"whitespace": append([]byte(" "), canonical...),
		"reordered":  []byte(`{"operation":"acquire","schema_version":1,"session_id":"00112233445566778899aabbccddeeff","pac_url":"http://127.0.0.1:8401/proxy.pac"}`),
		"duplicate":  []byte(`{"schema_version":1,"operation":"acquire","session_id":"00112233445566778899aabbccddeeff","pac_url":"http://127.0.0.1:8401/proxy.pac","pac_url":"http://127.0.0.1:8401/proxy.pac"}`),
		"trailing":   append(append([]byte{}, canonical...), []byte(`{}`)...),
	} {
		name, payload := name, payload
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			framed := darwinRoutingBrokerTestFrame(payload)
			if _, err := readCanonicalDarwinRoutingBrokerRequest(bytes.NewReader(framed)); err == nil {
				t.Fatal("non-canonical request frame accepted")
			}
		})
	}
}

func TestDarwinRoutingBrokerFrameBoundsAndShortWriter(t *testing.T) {
	t.Parallel()
	for _, size := range []uint32{0, darwinRoutingBrokerFrameMaxBytes + 1} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], size)
		if _, err := readDarwinRoutingBrokerFrame(bytes.NewReader(header[:])); err == nil {
			t.Fatalf("frame size %d accepted", size)
		}
	}
	writer := &darwinRoutingBrokerShortWriter{limit: 3}
	response := darwinRoutingBrokerResponse{SchemaVersion: 1, Status: "alive"}
	if err := writeCanonicalDarwinRoutingBrokerFrame(writer, response); err != nil {
		t.Fatal(err)
	}
	decoded, err := readCanonicalDarwinRoutingBrokerResponse(bytes.NewReader(writer.buffer.Bytes()))
	if err != nil || decoded != response {
		t.Fatalf("short-writer round trip got %+v, err %v", decoded, err)
	}
	if err := writeCanonicalDarwinRoutingBrokerFrame(io.Discard, strings.Repeat("x", 2048)); err == nil {
		t.Fatal("oversized encoded frame accepted")
	}
}

func darwinRoutingBrokerTestFrame(payload []byte) []byte {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return frame
}

type darwinRoutingBrokerShortWriter struct {
	limit  int
	buffer bytes.Buffer
}

func (writer *darwinRoutingBrokerShortWriter) Write(payload []byte) (int, error) {
	if len(payload) > writer.limit {
		payload = payload[:writer.limit]
	}
	return writer.buffer.Write(payload)
}
