// Command enrollment-smoke-gateway is a deterministic, loopback-only gateway
// used by release CI to exercise the installed native client's enrollment wire
// protocol. It never accepts a non-loopback listen address or external secrets.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const enrollmentSchemaVersion = 1

type enrollmentRequest struct {
	SchemaVersion  int             `json:"schema_version"`
	ClientVersion  string          `json:"client_version"`
	ClientBuild    string          `json:"client_build"`
	ExpectedTenant string          `json:"expected_tenant_id,omitempty"`
	AppID          string          `json:"app_id"`
	DeviceID       string          `json:"device_id"`
	Device         json.RawMessage `json:"device"`
}

type scenarioState struct {
	Attempts        int             `json:"attempts"`
	UniqueDevices   map[string]bool `json:"-"`
	UniqueDeviceIDs int             `json:"unique_device_ids"`
	SchemaVersions  []int           `json:"schema_versions"`
	ClientVersions  []string        `json:"client_versions"`
	ClientBuilds    []string        `json:"client_builds"`
	ExpectedTenants []string        `json:"expected_tenants"`
}

type smokeGateway struct {
	expectedVersion string
	expectedBuild   string

	mu        sync.Mutex
	scenarios map[string]*scenarioState
}

func newSmokeGateway(expectedVersion, expectedBuild string) *smokeGateway {
	return &smokeGateway{
		expectedVersion: strings.TrimSpace(expectedVersion),
		expectedBuild:   strings.TrimSpace(expectedBuild),
		scenarios:       make(map[string]*scenarioState),
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:18431", "loopback listen address")
	expectedVersion := flag.String("expected-version", "", "required client version, when set")
	expectedBuild := flag.String("expected-build", "", "required client build identifier, when set")
	flag.Parse()

	host, _, err := net.SplitHostPort(*listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || !ip.IsLoopback() {
		log.Fatal("enrollment smoke gateway must listen on a numeric loopback address")
	}

	server := &http.Server{
		Addr:              *listenAddr,
		Handler:           newSmokeGateway(*expectedVersion, *expectedBuild),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	log.Printf("native enrollment smoke gateway listening on %s", *listenAddr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (g *smokeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/health":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.Method == http.MethodGet && r.URL.Path == "/report":
		g.writeReport(w)
	case r.Method == http.MethodPost && r.URL.Path == "/api/client/enroll":
		g.handleEnrollment(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "code": "not_found"})
	}
}

func (g *smokeGateway) handleEnrollment(w http.ResponseWriter, r *http.Request) {
	correlationID := strings.TrimSpace(r.Header.Get("X-Correlation-ID"))
	if parsed, err := uuid.Parse(correlationID); err != nil || parsed == uuid.Nil {
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "a valid correlation ID is required", uuid.NewString())
		return
	}
	defer r.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	var request enrollmentRequest
	if err := decoder.Decode(&request); err != nil {
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "invalid enrollment request", correlationID)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "invalid enrollment request", correlationID)
		return
	}
	if request.SchemaVersion != enrollmentSchemaVersion || strings.TrimSpace(request.ClientVersion) == "" ||
		strings.TrimSpace(request.ClientBuild) == "" || strings.TrimSpace(request.DeviceID) == "" || len(request.Device) == 0 {
		writeEnrollmentError(w, http.StatusBadRequest, "unsupported_client_version", "unsupported enrollment schema or client build", correlationID)
		return
	}
	if g.expectedVersion != "" && request.ClientVersion != g.expectedVersion {
		writeEnrollmentError(w, http.StatusBadRequest, "unsupported_client_version", "unexpected client version", correlationID)
		return
	}
	if g.expectedBuild != "" && request.ClientBuild != g.expectedBuild {
		writeEnrollmentError(w, http.StatusBadRequest, "unsupported_client_version", "unexpected client build", correlationID)
		return
	}

	state := g.record(request)
	switch request.AppID {
	case "smoke-new-app":
		writeEnrollmentSuccess(w, "tenant-new", correlationID)
	case "smoke-existing-app":
		writeEnrollmentSuccess(w, "tenant-existing", correlationID)
	case "smoke-retry-app":
		if state.Attempts == 1 {
			writeEnrollmentError(w, http.StatusServiceUnavailable, "enrollment_unavailable", "enrollment service unavailable", correlationID)
			return
		}
		writeEnrollmentSuccess(w, "tenant-retry", correlationID)
	case "smoke-expired-app":
		writeEnrollmentError(w, http.StatusGone, "expired_invitation", "enrollment credential has expired", correlationID)
	case "smoke-mismatch-app":
		if request.ExpectedTenant == "" {
			writeEnrollmentSuccess(w, "tenant-mismatch-original", correlationID)
			return
		}
		writeEnrollmentError(w, http.StatusConflict, "tenant_mismatch", "app_id belongs to a different tenant", correlationID)
	default:
		writeEnrollmentError(w, http.StatusUnauthorized, "unknown_app_id", "invalid app_id", correlationID)
	}
}

func (g *smokeGateway) record(request enrollmentRequest) scenarioState {
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.scenarios[request.AppID]
	if state == nil {
		state = &scenarioState{UniqueDevices: make(map[string]bool)}
		g.scenarios[request.AppID] = state
	}
	state.Attempts++
	state.UniqueDevices[request.DeviceID] = true
	state.UniqueDeviceIDs = len(state.UniqueDevices)
	state.SchemaVersions = append(state.SchemaVersions, request.SchemaVersion)
	state.ClientVersions = append(state.ClientVersions, request.ClientVersion)
	state.ClientBuilds = append(state.ClientBuilds, request.ClientBuild)
	state.ExpectedTenants = append(state.ExpectedTenants, request.ExpectedTenant)
	return *state
}

func (g *smokeGateway) writeReport(w http.ResponseWriter) {
	g.mu.Lock()
	keys := make([]string, 0, len(g.scenarios))
	for key := range g.scenarios {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	report := make(map[string]scenarioState, len(keys))
	for _, key := range keys {
		state := *g.scenarios[key]
		state.SchemaVersions = append([]int(nil), state.SchemaVersions...)
		state.ClientVersions = append([]string(nil), state.ClientVersions...)
		state.ClientBuilds = append([]string(nil), state.ClientBuilds...)
		state.ExpectedTenants = append([]string(nil), state.ExpectedTenants...)
		report[key] = state
	}
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"scenarios": report})
}

func writeEnrollmentSuccess(w http.ResponseWriter, tenantID, correlationID string) {
	w.Header().Set("X-Correlation-ID", correlationID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "schema_version": enrollmentSchemaVersion, "gateway_version": "release-smoke-gateway",
		"supported_schema_versions": []int{enrollmentSchemaVersion}, "correlation_id": correlationID,
		"project_id": tenantID, "auth_token": smokeAccessToken(tenantID), "refresh_token": "smoke-refresh-token",
		"email": "device:release-smoke",
	})
}

func smokeAccessToken(tenantID string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]string{"aud": "aifw://" + tenantID, "sub": "device:release-smoke"})
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c21va2Utc2lnbmF0dXJl"
}

func writeEnrollmentError(w http.ResponseWriter, status int, code, message, correlationID string) {
	w.Header().Set("X-Correlation-ID", correlationID)
	writeJSON(w, status, map[string]any{
		"ok": false, "code": code, "message": message, "error": message, "correlation_id": correlationID,
		"schema_version": enrollmentSchemaVersion, "gateway_version": "release-smoke-gateway",
		"supported_schema_versions": []int{enrollmentSchemaVersion},
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
