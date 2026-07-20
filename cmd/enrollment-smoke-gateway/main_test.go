package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/google/uuid"
)

func TestSmokeGatewayExercisesDeterministicEnrollmentScenarios(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	request := func(appID, deviceID, expectedTenant string) *httptest.ResponseRecorder {
		payload, err := json.Marshal(enrollmentRequest{
			SchemaVersion: 1, ClientVersion: "1.2.3", ClientBuild: "build-abc",
			ExpectedTenant: expectedTenant, AppID: appID, DeviceID: deviceID, Device: json.RawMessage(`{"hostname":"test"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(payload))
		req.Header.Set("X-Correlation-ID", uuid.NewString())
		res := httptest.NewRecorder()
		gateway.ServeHTTP(res, req)
		return res
	}

	if res := request("smoke-new-app", "device-new", ""); res.Code != http.StatusOK {
		t.Fatalf("new enrollment = %d %s", res.Code, res.Body.String())
	} else {
		var response struct {
			AuthToken string `json:"auth_token"`
		}
		if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(response.AuthToken, ".")
		if len(parts) != 3 {
			t.Fatalf("smoke access token is not JWT-shaped: %q", response.AuthToken)
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || !strings.Contains(string(payload), `"aud":"aifw://tenant-new"`) {
			t.Fatalf("smoke token audience payload = %q err=%v", payload, err)
		}
	}
	if res := request("smoke-existing-app", "device-existing", ""); res.Code != http.StatusOK {
		t.Fatalf("existing enrollment = %d %s", res.Code, res.Body.String())
	}
	if res := request("smoke-existing-app", "device-existing", "tenant-existing"); res.Code != http.StatusOK {
		t.Fatalf("repeat enrollment = %d %s", res.Code, res.Body.String())
	}
	if res := request("smoke-retry-app", "device-retry", ""); res.Code != http.StatusServiceUnavailable {
		t.Fatalf("retry first response = %d %s", res.Code, res.Body.String())
	}
	if res := request("smoke-retry-app", "device-retry", ""); res.Code != http.StatusOK {
		t.Fatalf("retry second response = %d %s", res.Code, res.Body.String())
	}
	if res := request("smoke-expired-app", "device-expired", ""); res.Code != http.StatusGone {
		t.Fatalf("expired response = %d %s", res.Code, res.Body.String())
	}
	if res := request("smoke-mismatch-app", "device-mismatch", ""); res.Code != http.StatusOK {
		t.Fatalf("mismatch seed response = %d %s", res.Code, res.Body.String())
	}
	if res := request("smoke-mismatch-app", "device-mismatch", "tenant-mismatch-original"); res.Code != http.StatusConflict {
		t.Fatalf("mismatch response = %d %s", res.Code, res.Body.String())
	}

	report := httptest.NewRecorder()
	gateway.ServeHTTP(report, httptest.NewRequest(http.MethodGet, "/report", nil))
	var result struct {
		Scenarios map[string]scenarioState `json:"scenarios"`
	}
	if err := json.NewDecoder(report.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if state := result.Scenarios["smoke-existing-app"]; state.Attempts != 2 || state.UniqueDeviceIDs != 1 {
		t.Fatalf("existing scenario report = %+v", state)
	}
	if state := result.Scenarios["smoke-retry-app"]; state.Attempts != 2 || state.UniqueDeviceIDs != 1 {
		t.Fatalf("retry scenario report = %+v", state)
	}
}

func TestSmokeGatewayRejectsWrongClientBuildBeforeRecordingAttempt(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "expected-build")
	payload, err := json.Marshal(enrollmentRequest{
		SchemaVersion: 1, ClientVersion: "1.2.3", ClientBuild: "wrong-build",
		AppID: "smoke-new-app", DeviceID: "device-new", Device: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(payload))
	req.Header.Set("X-Correlation-ID", uuid.NewString())
	res := httptest.NewRecorder()
	gateway.ServeHTTP(res, req)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("wrong build response = %d %s", res.Code, res.Body.String())
	}
	if len(gateway.scenarios) != 0 {
		t.Fatalf("wrong build was recorded as a scenario: %+v", gateway.scenarios)
	}
}

func TestSmokeGatewayServesDeterministicSignedV2PolicyForEnrolledClient(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	enrollmentPayload, err := json.Marshal(enrollmentRequest{
		SchemaVersion: 1, ClientVersion: "1.2.3", ClientBuild: "build-abc",
		AppID: "smoke-new-app", DeviceID: "device-new", Device: json.RawMessage(`{"hostname":"test"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(enrollmentPayload))
	enrollReq.Header.Set("X-Correlation-ID", uuid.NewString())
	enrollRes := httptest.NewRecorder()
	gateway.ServeHTTP(enrollRes, enrollReq)
	if enrollRes.Code != http.StatusOK {
		t.Fatalf("enrollment = %d %s", enrollRes.Code, enrollRes.Body.String())
	}
	var enrollment struct {
		TenantID string `json:"project_id"`
		Token    string `json:"auth_token"`
	}
	if err := json.NewDecoder(enrollRes.Body).Decode(&enrollment); err != nil {
		t.Fatal(err)
	}

	policyPath := "/api/client/policy-bundle?schema_version=2&app_id=smoke-new-app&device_id=device-new"
	requestPolicy := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, policyPath, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		gateway.ServeHTTP(res, req)
		return res
	}

	first := requestPolicy(enrollment.Token)
	if first.Code != http.StatusOK {
		t.Fatalf("policy bundle = %d %s", first.Code, first.Body.String())
	}
	second := requestPolicy(enrollment.Token)
	if second.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), second.Body.Bytes()) {
		t.Fatalf("policy bundle was not deterministic: first=%q second=%q", first.Body.Bytes(), second.Body.Bytes())
	}
	var bundle smokePolicyBundle
	if err := json.Unmarshal(first.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.SchemaVersion != policyBundleSchemaVersion || bundle.PolicyVersion != smokePolicyVersion ||
		bundle.BundleVersion == "" || bundle.EvidenceProof == nil || bundle.EvidenceProof.KeyID != smokePolicyKeyID {
		t.Fatalf("policy bundle identity = %+v", bundle)
	}
	if bundle.TrafficModes["windows"] != "all_plus_exclusions" ||
		len(bundle.TrafficExclusions["windows"]) != 4 {
		t.Fatalf("initial Windows traffic exclusions = %+v", bundle.TrafficExclusions)
	}
	if first.Header().Get("ETag") != `"`+bundle.BundleVersion+`"` {
		t.Fatalf("ETag = %q", first.Header().Get("ETag"))
	}
	if _, err := applicationpolicy.Validate(bundle.ApplicationPolicy); err != nil {
		t.Fatalf("application policy is invalid: %v", err)
	}
	ruleSet := builtin.MustLoad()
	if bundle.ManagedRulePackVersion != ruleSet.Version ||
		len(bundle.ManagedRules) != len(ruleSet.Rules)+len(ruleSet.Combos) || len(bundle.CustomRules) != 1 ||
		bundle.CustomRules[0].ID != "release-smoke-block" || bundle.CustomRules[0].EffectiveAction != "block" {
		t.Fatalf("managed rule bundle = version %q rules %d custom %d", bundle.ManagedRulePackVersion, len(bundle.ManagedRules), len(bundle.CustomRules))
	}

	unsigned := bundle
	unsigned.BundleVersion = ""
	unsigned.EvidenceProof = nil
	unsignedJSON, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(unsignedJSON)
	expectedVersion := "pb_" + hex.EncodeToString(hash[:16])
	if bundle.BundleVersion != expectedVersion {
		t.Fatalf("bundle version = %q, want %q", bundle.BundleVersion, expectedVersion)
	}

	jwksRes := httptest.NewRecorder()
	gateway.ServeHTTP(jwksRes, httptest.NewRequest(http.MethodGet, "/api/org/jwks", nil))
	if jwksRes.Code != http.StatusOK {
		t.Fatalf("JWKS = %d %s", jwksRes.Code, jwksRes.Body.String())
	}
	var jwks smokeJWKSet
	if err := json.NewDecoder(jwksRes.Body).Decode(&jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 || jwks.Keys[0].KeyType != "OKP" || jwks.Keys[0].Curve != "Ed25519" ||
		jwks.Keys[0].Alg != "EdDSA" || jwks.Keys[0].Use != "sig" || jwks.Keys[0].KeyID != bundle.EvidenceProof.KeyID {
		t.Fatalf("JWKS = %+v", jwks)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(jwks.Keys[0].X)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("JWKS public key = %q err=%v", jwks.Keys[0].X, err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(bundle.EvidenceProof.Signature)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(smokeEvidenceProofDomain)
	for _, value := range []string{enrollment.TenantID, "device-new", "pb", bundle.PolicyVersion, bundle.BundleVersion} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), payload, signature) {
		t.Fatal("policy bundle evidence proof did not verify against the published JWKS")
	}

	setExclusionStage := func(stage string) {
		t.Helper()
		res := httptest.NewRecorder()
		gateway.ServeHTTP(res, httptest.NewRequest(http.MethodPost,
			"/control/traffic-exclusions?stage="+stage, nil))
		if res.Code != http.StatusOK {
			t.Fatalf("set traffic exclusion stage %q = %d %s", stage, res.Code, res.Body.String())
		}
	}
	setExclusionStage("replacement")
	replacementResponse := requestPolicy(enrollment.Token)
	var replacement smokePolicyBundle
	if replacementResponse.Code != http.StatusOK {
		t.Fatalf("replacement policy bundle = %d %s", replacementResponse.Code, replacementResponse.Body.String())
	}
	if err := json.Unmarshal(replacementResponse.Body.Bytes(), &replacement); err != nil {
		t.Fatal(err)
	}
	if replacement.BundleVersion == bundle.BundleVersion || len(replacement.TrafficExclusions["windows"]) != 1 ||
		replacement.TrafficExclusions["windows"][0] != (smokeTrafficExclusion{Type: "path", Value: "/replacement"}) {
		t.Fatalf("replacement Windows traffic exclusions = %+v", replacement.TrafficExclusions)
	}
	setExclusionStage("removed")
	removedResponse := requestPolicy(enrollment.Token)
	var removed smokePolicyBundle
	if removedResponse.Code != http.StatusOK {
		t.Fatalf("removed policy bundle = %d %s", removedResponse.Code, removedResponse.Body.String())
	}
	if err := json.Unmarshal(removedResponse.Body.Bytes(), &removed); err != nil {
		t.Fatal(err)
	}
	if removed.BundleVersion == replacement.BundleVersion || removed.TrafficModes["windows"] != "all_plus_exclusions" ||
		len(removed.TrafficExclusions) != 0 {
		t.Fatalf("removed Windows traffic exclusions = modes %+v exclusions %+v", removed.TrafficModes, removed.TrafficExclusions)
	}

	if unauthorized := requestPolicy(""); unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized policy response = %d %s", unauthorized.Code, unauthorized.Body.String())
	}
	unsupported := httptest.NewRecorder()
	gateway.ServeHTTP(unsupported, httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=1&app_id=smoke-new-app&device_id=device-new", nil))
	if unsupported.Code != http.StatusNotAcceptable {
		t.Fatalf("unsupported policy schema = %d %s", unsupported.Code, unsupported.Body.String())
	}
}
