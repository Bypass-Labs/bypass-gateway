// Command enrollment-smoke-gateway is a deterministic, loopback-only gateway
// used by release CI to exercise the installed native client's enrollment wire
// protocol. It never accepts a non-loopback listen address or external secrets.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/google/uuid"
)

const (
	enrollmentSchemaVersion   = 1
	policyBundleSchemaVersion = 2
	smokePolicyVersion        = "pv_release_smoke_v1"
	smokePolicyKeyID          = "release-smoke-ed25519-v1"
	smokeEvidenceProofDomain  = "WCF_EVIDENCE_PROOF_V1"
)

var smokePolicySigningKey = func() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("WCF deterministic release smoke policy key v1"))
	return ed25519.NewKeyFromSeed(seed[:])
}()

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

type smokeClientRole struct {
	Name        string   `json:"name"`
	Sensitive   bool     `json:"sensitive"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
	ModelsAllow []string `json:"models_allow"`
	TokensDay   int      `json:"tokens_per_day"`
	RPM         int      `json:"requests_per_minute"`
	PIIPolicy   string   `json:"pii_policy"`
	Mode        string   `json:"mode"`
}

type smokeManagedRule struct {
	ID               string `json:"id"`
	Version          string `json:"version"`
	Status           string `json:"status"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
	OverrideLocked   bool   `json:"override_locked"`
}

type smokeRuleConditions struct {
	Applications []string `json:"applications"`
	Roles        []string `json:"roles"`
	DataTypes    []string `json:"data_types"`
	Keywords     []string `json:"keywords"`
}

type smokeCustomRule struct {
	ID               string              `json:"id"`
	Version          int64               `json:"version"`
	Status           string              `json:"status"`
	ConfiguredAction string              `json:"configured_action"`
	EffectiveAction  string              `json:"effective_action"`
	Conditions       smokeRuleConditions `json:"conditions"`
	Exceptions       smokeRuleConditions `json:"exceptions"`
}

type smokeTrafficExclusion struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type smokeEvidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// smokePolicyBundle mirrors the installed client's strict v2 wire contract.
// Field order is load-bearing because bundle_version hashes its unsigned JSON.
type smokePolicyBundle struct {
	SchemaVersion          int                                `json:"schema_version"`
	BundleVersion          string                             `json:"bundle_version"`
	PolicyVersion          string                             `json:"policy_version"`
	AssignedRole           string                             `json:"assigned_role"`
	Policies               []smokeClientRole                  `json:"policies"`
	ApplicationPolicy      applicationpolicy.Snapshot         `json:"application_policy"`
	ManagedRulePackVersion string                             `json:"managed_rule_pack_version"`
	ManagedRules           []smokeManagedRule                 `json:"managed_rules"`
	CustomRules            []smokeCustomRule                  `json:"custom_rules"`
	TrafficModes           map[string]string                  `json:"traffic_modes,omitempty"`
	TrafficExclusions      map[string][]smokeTrafficExclusion `json:"traffic_exclusions,omitempty"`
	EvidenceProof          *smokeEvidenceProof                `json:"evidence_proof,omitempty"`
}

type smokeJWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	Alg     string `json:"alg"`
	Use     string `json:"use"`
	KeyID   string `json:"kid"`
	X       string `json:"x"`
}

type smokeJWKSet struct {
	Keys []smokeJWK `json:"keys"`
}

type smokeGateway struct {
	expectedVersion string
	expectedBuild   string

	mu                    sync.Mutex
	scenarios             map[string]*scenarioState
	trafficExclusionStage string
}

func newSmokeGateway(expectedVersion, expectedBuild string) *smokeGateway {
	return &smokeGateway{
		expectedVersion:       strings.TrimSpace(expectedVersion),
		expectedBuild:         strings.TrimSpace(expectedBuild),
		scenarios:             make(map[string]*scenarioState),
		trafficExclusionStage: "initial",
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
	case r.Method == http.MethodGet && r.URL.Path == "/api/org/jwks":
		g.writeJWKS(w)
	case r.Method == http.MethodGet && r.URL.Path == "/api/client/policy-bundle":
		g.handlePolicyBundle(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/control/traffic-exclusions":
		g.handleTrafficExclusionControl(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/client/enroll":
		g.handleEnrollment(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "code": "not_found"})
	}
}

func (g *smokeGateway) handleTrafficExclusionControl(w http.ResponseWriter, r *http.Request) {
	stage := strings.TrimSpace(r.URL.Query().Get("stage"))
	if stage != "initial" && stage != "replacement" && stage != "removed" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_stage"})
		return
	}
	g.mu.Lock()
	g.trafficExclusionStage = stage
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stage": stage})
}

func (g *smokeGateway) handlePolicyBundle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("schema_version") != "2" {
		writeJSON(w, http.StatusNotAcceptable, map[string]any{
			"ok": false, "code": "unsupported_policy_bundle_schema",
			"supported_schema_versions": []int{policyBundleSchemaVersion},
		})
		return
	}
	tenantID, ok := smokeScenarioTenant(strings.TrimSpace(r.URL.Query().Get("app_id")))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "unknown_app_id"})
		return
	}
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if deviceID == "" || len(deviceID) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_device_id"})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+smokeAccessToken(tenantID) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}

	g.mu.Lock()
	trafficExclusionStage := g.trafficExclusionStage
	g.mu.Unlock()
	bundle, err := newSmokePolicyBundle(tenantID, deviceID, trafficExclusionStage)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "code": "policy_bundle_failed"})
		return
	}
	w.Header().Set("ETag", `"`+bundle.BundleVersion+`"`)
	writeJSON(w, http.StatusOK, bundle)
}

func (g *smokeGateway) writeJWKS(w http.ResponseWriter) {
	publicKey := smokePolicySigningKey.Public().(ed25519.PublicKey)
	writeJSON(w, http.StatusOK, smokeJWKSet{Keys: []smokeJWK{{
		KeyType: "OKP",
		Curve:   "Ed25519",
		Alg:     "EdDSA",
		Use:     "sig",
		KeyID:   smokePolicyKeyID,
		X:       base64.RawURLEncoding.EncodeToString(publicKey),
	}}})
}

func smokeScenarioTenant(appID string) (string, bool) {
	switch appID {
	case "smoke-new-app":
		return "tenant-new", true
	case "smoke-existing-app":
		return "tenant-existing", true
	case "smoke-retry-app":
		return "tenant-retry", true
	case "smoke-mismatch-app":
		return "tenant-mismatch-original", true
	default:
		return "", false
	}
}

func newSmokePolicyBundle(tenantID, deviceID, trafficExclusionStage string) (smokePolicyBundle, error) {
	services := []applicationpolicy.Service{{
		ID: "claude", Domain: "claude.ai", Intent: applicationpolicy.IntentInherit,
	}}
	serviceJSON, err := json.Marshal(services)
	if err != nil {
		return smokePolicyBundle{}, err
	}
	serviceHash := sha256.Sum256(serviceJSON)
	applicationVersion := smokePolicyVersion + ".apps_" + hex.EncodeToString(serviceHash[:6])

	ruleSet := builtin.MustLoad()
	managed := make([]smokeManagedRule, 0, len(ruleSet.Rules)+len(ruleSet.Combos))
	appendRule := func(id string, severity rules.Severity, failClosed bool) {
		action := "monitor"
		if failClosed || severity >= rules.SevHigh {
			action = "block"
		}
		managed = append(managed, smokeManagedRule{
			ID: id, Version: ruleSet.Version, Status: "active",
			ConfiguredAction: action, EffectiveAction: action, OverrideLocked: failClosed,
		})
	}
	for _, rule := range ruleSet.Rules {
		appendRule(rule.ID, rule.Severity, rule.FailClosed)
	}
	for _, combo := range ruleSet.Combos {
		appendRule(combo.ID, combo.Severity, combo.FailClosed)
	}

	bundle := smokePolicyBundle{
		SchemaVersion: policyBundleSchemaVersion,
		PolicyVersion: smokePolicyVersion,
		AssignedRole:  "release-smoke",
		Policies: []smokeClientRole{{
			Name: "release-smoke", ToolsAllow: []string{}, ToolsDeny: []string{},
			ScopesAllow: []string{}, ScopesDeny: []string{}, TopicsDeny: []string{}, ModelsAllow: []string{},
			PIIPolicy: "log", Mode: "monitor",
		}},
		ApplicationPolicy: applicationpolicy.Snapshot{
			Version: applicationVersion, Mode: applicationpolicy.ModeMonitor, Services: services,
		},
		ManagedRulePackVersion: ruleSet.Version,
		ManagedRules:           managed,
		CustomRules: []smokeCustomRule{{
			ID: "release-smoke-block", Version: 1, Status: "active",
			ConfiguredAction: "block", EffectiveAction: "block",
			Conditions: smokeRuleConditions{Keywords: []string{"wcf-release-smoke-block"}},
		}},
		TrafficModes: map[string]string{"windows": "all_plus_exclusions"},
	}
	switch trafficExclusionStage {
	case "initial":
		bundle.TrafficExclusions = map[string][]smokeTrafficExclusion{"windows": {
			{Type: "host", Value: "example.com"},
			{Type: "path", Value: "/internal"},
			{Type: "contains", Value: "direct-token"},
			{Type: "regex", Value: `^https://secure\.[^/]+/private`},
		}}
	case "replacement":
		bundle.TrafficExclusions = map[string][]smokeTrafficExclusion{"windows": {
			{Type: "path", Value: "/replacement"},
		}}
	case "removed":
		// Preserve all_plus_exclusions while removing every carve-out so the
		// installed client must refresh its PAC without a process restart.
	default:
		return smokePolicyBundle{}, fmt.Errorf("unsupported traffic exclusion smoke stage %q", trafficExclusionStage)
	}
	bundle.BundleVersion, err = computeSmokePolicyBundleVersion(bundle)
	if err != nil {
		return smokePolicyBundle{}, err
	}
	payload, err := encodeSmokeEvidenceProofPayload(tenantID, deviceID, "pb", bundle.PolicyVersion, bundle.BundleVersion)
	if err != nil {
		return smokePolicyBundle{}, err
	}
	bundle.EvidenceProof = &smokeEvidenceProof{
		Version: "1", KeyID: smokePolicyKeyID,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(smokePolicySigningKey, payload)),
	}
	return bundle, nil
}

func computeSmokePolicyBundleVersion(bundle smokePolicyBundle) (string, error) {
	bundle.BundleVersion = ""
	bundle.EvidenceProof = nil
	raw, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	return "pb_" + hex.EncodeToString(hash[:16]), nil
}

func encodeSmokeEvidenceProofPayload(tenantID, deviceID, surface, policyVersion, bundleVersion string) ([]byte, error) {
	if tenantID == "" || deviceID == "" || surface != "pb" || policyVersion == "" || bundleVersion == "" {
		return nil, errors.New("policy proof tuple is incomplete")
	}
	values := []string{tenantID, deviceID, surface, policyVersion, bundleVersion}
	total := len(smokeEvidenceProofDomain)
	for _, value := range values {
		if len(value) > 1<<16 {
			return nil, errors.New("policy proof tuple field is too long")
		}
		total += 4 + len(value)
	}
	payload := make([]byte, 0, total)
	payload = append(payload, smokeEvidenceProofDomain...)
	var length [4]byte
	for _, value := range values {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	return payload, nil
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
