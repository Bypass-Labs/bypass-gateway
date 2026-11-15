package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/detection/rules/legacyv1014"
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
		var header struct {
			Algorithm string `json:"alg"`
			KeyID     string `json:"kid"`
		}
		headerPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
		if err != nil || json.Unmarshal(headerPayload, &header) != nil ||
			header.Algorithm != "EdDSA" || header.KeyID != smokePolicyKeyID {
			t.Fatalf("smoke token signing header = %q err=%v", headerPayload, err)
		}
		var claims struct {
			Issuer         string `json:"iss"`
			TokenUse       string `json:"token_use"`
			DeviceID       string `json:"device_id"`
			PolicyFailOpen *bool  `json:"policy_fail_open"`
		}
		if err := json.Unmarshal(payload, &claims); err != nil || claims.Issuer != "wcf-gateway" ||
			claims.TokenUse != "access" || claims.DeviceID != "device-new" ||
			claims.PolicyFailOpen == nil || *claims.PolicyFailOpen {
			t.Fatalf("smoke token fail-safe claims = %+v err=%v", claims, err)
		}
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !ed25519.Verify(smokePolicySigningKey.Public().(ed25519.PublicKey),
			[]byte(parts[0]+"."+parts[1]), signature) {
			t.Fatal("smoke token did not carry a valid gateway signature")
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

func TestSmokeGatewayDesktopRefreshRotatesTokensAfterExplicitExpiry(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	deviceID := "desktop-refresh-device"
	enrollmentPayload, err := json.Marshal(enrollmentRequest{
		SchemaVersion: 1, ClientVersion: "1.2.3", ClientBuild: "build-abc",
		AppID: "smoke-new-app", DeviceID: deviceID, Device: json.RawMessage(`{"hostname":"test"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	enrollRequest := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(enrollmentPayload))
	enrollRequest.Header.Set("X-Correlation-ID", uuid.NewString())
	enrollResponse := httptest.NewRecorder()
	gateway.ServeHTTP(enrollResponse, enrollRequest)
	if enrollResponse.Code != http.StatusOK {
		t.Fatalf("enrollment = %d %s", enrollResponse.Code, enrollResponse.Body.String())
	}
	var initial struct {
		AccessToken  string `json:"auth_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(enrollResponse.Body).Decode(&initial); err != nil {
		t.Fatal(err)
	}

	policyPath := "/api/client/policy-bundle?schema_version=2&capability=" + policyCapabilityPriorityAdminV1 +
		"&app_id=smoke-new-app&device_id=" + deviceID
	requestPolicy := func(token string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, policyPath, nil)
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, request)
		return response
	}
	if response := requestPolicy(initial.AccessToken); response.Code != http.StatusOK {
		t.Fatalf("initial policy = %d %s", response.Code, response.Body.String())
	}

	expireRequest := httptest.NewRequest(http.MethodPost,
		"/control/desktop-token-expiry?app_id=smoke-new-app&device_id="+deviceID, nil)
	expireRequest.RemoteAddr = "127.0.0.1:41001"
	expireResponse := httptest.NewRecorder()
	gateway.ServeHTTP(expireResponse, expireRequest)
	if expireResponse.Code != http.StatusOK {
		t.Fatalf("expire control = %d %s", expireResponse.Code, expireResponse.Body.String())
	}
	if response := requestPolicy(initial.AccessToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("expired access token = %d %s", response.Code, response.Body.String())
	}

	refreshPayload, err := json.Marshal(smokeRefreshRequest{
		AppID: "smoke-new-app", DeviceID: deviceID, RefreshToken: initial.RefreshToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	refreshRequest := httptest.NewRequest(http.MethodPost, "/api/client/refresh", bytes.NewReader(refreshPayload))
	refreshResponse := httptest.NewRecorder()
	gateway.ServeHTTP(refreshResponse, refreshRequest)
	if refreshResponse.Code != http.StatusOK {
		t.Fatalf("refresh = %d %s", refreshResponse.Code, refreshResponse.Body.String())
	}
	var rotated struct {
		AccessToken  string `json:"auth_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(refreshResponse.Body).Decode(&rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.AccessToken == "" || rotated.RefreshToken == "" || rotated.AccessToken == initial.AccessToken ||
		rotated.RefreshToken == initial.RefreshToken {
		t.Fatalf("desktop refresh did not rotate both credentials: initial=%+v rotated=%+v", initial, rotated)
	}
	if response := requestPolicy(initial.AccessToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("old access token after rotation = %d %s", response.Code, response.Body.String())
	}
	if response := requestPolicy(rotated.AccessToken); response.Code != http.StatusOK {
		t.Fatalf("rotated access token = %d %s", response.Code, response.Body.String())
	}

	replayRequest := httptest.NewRequest(http.MethodPost, "/api/client/refresh", bytes.NewReader(refreshPayload))
	replayResponse := httptest.NewRecorder()
	gateway.ServeHTTP(replayResponse, replayRequest)
	if replayResponse.Code != http.StatusUnauthorized {
		t.Fatalf("refresh-token replay = %d %s", replayResponse.Code, replayResponse.Body.String())
	}

	reportResponse := httptest.NewRecorder()
	gateway.ServeHTTP(reportResponse, httptest.NewRequest(http.MethodGet, "/report", nil))
	var report struct {
		DesktopDevices   []smokeDesktopIdentityReport  `json:"desktop_devices"`
		DesktopRefreshes []smokeDesktopLifecycleRecord `json:"desktop_refreshes"`
	}
	if err := json.NewDecoder(reportResponse.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if len(report.DesktopDevices) != 1 || report.DesktopDevices[0].Generation != 2 ||
		report.DesktopDevices[0].RefreshCount != 1 || report.DesktopDevices[0].AccessExpired ||
		len(report.DesktopRefreshes) != 1 || report.DesktopRefreshes[0].Generation != 2 {
		t.Fatalf("desktop refresh report = %+v / %+v", report.DesktopDevices, report.DesktopRefreshes)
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

	policyPath := "/api/client/policy-bundle?schema_version=2&app_id=smoke-new-app&device_id=device-new&capability=" + policyCapabilityPriorityAdminV1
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
		len(bundle.ManagedRules) != len(ruleSet.Rules)+len(ruleSet.Combos) || len(bundle.CustomRules) != 7 ||
		bundle.CustomRules[0].ID != "release-smoke-block" || bundle.CustomRules[0].EffectiveAction != "block" || bundle.CustomRules[0].Priority != 10 ||
		bundle.CustomRules[1].ID != "release-smoke-monitor" || bundle.CustomRules[1].EffectiveAction != "monitor" || bundle.CustomRules[1].Priority != 20 ||
		len(bundle.CustomRules[5].Exceptions.Keywords) != 1 ||
		bundle.CustomRules[6].ID != "release-smoke-priority-override" || bundle.CustomRules[6].Version != 2 ||
		bundle.CustomRules[6].ConfiguredAction != "monitor" || bundle.CustomRules[6].EffectiveAction != "block" ||
		bundle.CustomRules[6].Priority != 5 || len(bundle.CustomRules[6].Conditions.Keywords) != 1 ||
		bundle.CustomRules[6].Conditions.Keywords[0] != "wcf-release-smoke-priority-override" {
		t.Fatalf("managed rule bundle = version %q rules %d custom %d", bundle.ManagedRulePackVersion, len(bundle.ManagedRules), len(bundle.CustomRules))
	}
	for _, rule := range bundle.ManagedRules {
		if rule.Priority <= 0 || rule.OverrideLocked {
			t.Fatalf("managed rule priority/control = %+v", rule)
		}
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

	setTrafficMode := func(mode string) smokePolicyBundle {
		t.Helper()
		res := httptest.NewRecorder()
		gateway.ServeHTTP(res, httptest.NewRequest(http.MethodPost,
			"/control/traffic-mode?mode="+mode, nil))
		if res.Code != http.StatusOK {
			t.Fatalf("set Windows traffic mode %q = %d %s", mode, res.Code, res.Body.String())
		}
		policyResponse := requestPolicy(enrollment.Token)
		if policyResponse.Code != http.StatusOK {
			t.Fatalf("%s policy bundle = %d %s", mode, policyResponse.Code, policyResponse.Body.String())
		}
		var modeBundle smokePolicyBundle
		if err := json.Unmarshal(policyResponse.Body.Bytes(), &modeBundle); err != nil {
			t.Fatal(err)
		}
		return modeBundle
	}
	aiOnly := setTrafficMode("ai_only")
	all := setTrafficMode("all")
	restored := setTrafficMode("all_plus_exclusions")
	if aiOnly.TrafficModes["windows"] != "ai_only" || len(aiOnly.TrafficExclusions) != 0 ||
		all.TrafficModes["windows"] != "all" || len(all.TrafficExclusions) != 0 ||
		restored.TrafficModes["windows"] != "all_plus_exclusions" || len(restored.TrafficExclusions["windows"]) != 4 {
		t.Fatalf("Windows routing cycle = ai_only %+v/%+v all %+v/%+v restored %+v/%+v",
			aiOnly.TrafficModes, aiOnly.TrafficExclusions, all.TrafficModes, all.TrafficExclusions,
			restored.TrafficModes, restored.TrafficExclusions)
	}
	if aiOnly.BundleVersion == bundle.BundleVersion || all.BundleVersion == aiOnly.BundleVersion ||
		restored.BundleVersion != bundle.BundleVersion {
		t.Fatalf("Windows routing bundle versions = initial %q ai_only %q all %q restored %q",
			bundle.BundleVersion, aiOnly.BundleVersion, all.BundleVersion, restored.BundleVersion)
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

	setMacOSTraffic := func(path string) smokePolicyBundle {
		t.Helper()
		res := httptest.NewRecorder()
		gateway.ServeHTTP(res, httptest.NewRequest(http.MethodPost, path, nil))
		if res.Code != http.StatusOK {
			t.Fatalf("set macOS traffic control %q = %d %s", path, res.Code, res.Body.String())
		}
		policyResponse := requestPolicy(enrollment.Token)
		if policyResponse.Code != http.StatusOK {
			t.Fatalf("macOS policy bundle = %d %s", policyResponse.Code, policyResponse.Body.String())
		}
		var macBundle smokePolicyBundle
		if err := json.Unmarshal(policyResponse.Body.Bytes(), &macBundle); err != nil {
			t.Fatal(err)
		}
		return macBundle
	}
	macInitial := setMacOSTraffic("/control/traffic-mode?platform=macos&mode=all_plus_exclusions")
	if macInitial.TrafficModes["macos"] != "all_plus_exclusions" ||
		len(macInitial.TrafficExclusions["macos"]) != 4+len(smokeMacOSOperatorSafetyExclusions) ||
		macInitial.TrafficExclusions["macos"][0] != (smokeTrafficExclusion{Type: "host", Value: "excluded-ai.test"}) ||
		macInitial.EvidenceProof == nil {
		t.Fatalf("initial macOS traffic policy = modes %+v exclusions %+v proof %+v",
			macInitial.TrafficModes, macInitial.TrafficExclusions, macInitial.EvidenceProof)
	}
	macProofPayload, err := encodeSmokeEvidenceProofPayload(
		enrollment.TenantID, "device-new", "pb", macInitial.PolicyVersion, macInitial.BundleVersion,
	)
	if err != nil {
		t.Fatal(err)
	}
	macSignature, err := base64.RawURLEncoding.DecodeString(macInitial.EvidenceProof.Signature)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(publicKey), macProofPayload, macSignature) {
		t.Fatalf("macOS routing bundle evidence proof did not verify: %v", err)
	}
	macAIOnly := setMacOSTraffic("/control/traffic-mode?platform=macos&mode=ai_only")
	macAll := setMacOSTraffic("/control/traffic-mode?platform=macos&mode=all")
	macRestored := setMacOSTraffic("/control/traffic-mode?platform=macos&mode=all_plus_exclusions")
	if macAIOnly.TrafficModes["macos"] != "ai_only" || len(macAIOnly.TrafficExclusions["macos"]) != 0 ||
		macAll.TrafficModes["macos"] != "all" || len(macAll.TrafficExclusions["macos"]) != 0 ||
		macRestored.TrafficModes["macos"] != "all_plus_exclusions" ||
		len(macRestored.TrafficExclusions["macos"]) != 4+len(smokeMacOSOperatorSafetyExclusions) {
		t.Fatalf("macOS routing cycle = ai_only %+v/%+v all %+v/%+v restored %+v/%+v",
			macAIOnly.TrafficModes, macAIOnly.TrafficExclusions, macAll.TrafficModes, macAll.TrafficExclusions,
			macRestored.TrafficModes, macRestored.TrafficExclusions)
	}
	macReplacement := setMacOSTraffic("/control/traffic-exclusions?platform=macos&stage=replacement")
	if len(macReplacement.TrafficExclusions["macos"]) != 2+len(smokeMacOSOperatorSafetyExclusions) ||
		macReplacement.TrafficExclusions["macos"][0] != (smokeTrafficExclusion{Type: "path", Value: "/replacement"}) ||
		macReplacement.TrafficExclusions["macos"][1] != (smokeTrafficExclusion{Type: "host", Value: "unlisted-ai.test"}) {
		t.Fatalf("replacement macOS traffic exclusions = %+v", macReplacement.TrafficExclusions)
	}
	macRemoved := setMacOSTraffic("/control/traffic-exclusions?platform=macos&stage=removed")
	if macRemoved.TrafficModes["macos"] != "all_plus_exclusions" ||
		len(macRemoved.TrafficExclusions["macos"]) != len(smokeMacOSOperatorSafetyExclusions) {
		t.Fatalf("removed macOS traffic exclusions = modes %+v exclusions %+v", macRemoved.TrafficModes, macRemoved.TrafficExclusions)
	}
	for _, safety := range smokeMacOSOperatorSafetyExclusions {
		found := false
		for _, actual := range macRemoved.TrafficExclusions["macos"] {
			if actual == safety {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("removed macOS test carve-outs also removed operator safety exclusion %+v", safety)
		}
	}
	invalidPlatform := httptest.NewRecorder()
	gateway.ServeHTTP(invalidPlatform, httptest.NewRequest(http.MethodPost,
		"/control/traffic-mode?platform=linux&mode=all", nil))
	if invalidPlatform.Code != http.StatusBadRequest {
		t.Fatalf("invalid traffic platform = %d %s", invalidPlatform.Code, invalidPlatform.Body.String())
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
	legacyRequest := httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=2&app_id=smoke-new-app&device_id=device-new", nil)
	legacyRequest.Header.Set("Authorization", "Bearer "+enrollment.Token)
	legacyResponse := httptest.NewRecorder()
	gateway.ServeHTTP(legacyResponse, legacyRequest)
	if legacyResponse.Code != http.StatusOK || bytes.Contains(legacyResponse.Body.Bytes(), []byte(`"priority"`)) {
		t.Fatalf("legacy policy capability = %d %s", legacyResponse.Code, legacyResponse.Body.String())
	}
	var legacy smokePolicyBundle
	if err := json.Unmarshal(legacyResponse.Body.Bytes(), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.BundleVersion == bundle.BundleVersion {
		t.Fatal("legacy and priority-capable bundles unexpectedly share a hash")
	}
	legacyVersion, err := computeSmokePolicyBundleVersion(legacy)
	if err != nil || legacy.BundleVersion != legacyVersion {
		t.Fatalf("legacy bundle hash = %q, want %q (err=%v)", legacy.BundleVersion, legacyVersion, err)
	}
	legacyRuleSet := legacyv1014.MustLoad()
	if legacy.ManagedRulePackVersion != legacyv1014.Version ||
		len(legacy.ManagedRules) != len(legacyRuleSet.Rules)+len(legacyRuleSet.Combos) {
		t.Fatalf("legacy managed pack = version %q rules %d, want frozen v1.0.14 %q rules %d",
			legacy.ManagedRulePackVersion, len(legacy.ManagedRules), legacyv1014.Version, len(legacyRuleSet.Rules)+len(legacyRuleSet.Combos))
	}
	sourceHash := sha256.Sum256(legacyv1014.RawYAML())
	if got, want := hex.EncodeToString(sourceHash[:]), "29dd6b3a2cabd3bb09c6c70c4b9a9ede28321c3bfa55a595d67fcc7f696247e8"; got != want {
		t.Fatalf("legacy managed pack source SHA-256 = %q, want %q", got, want)
	}
	type legacyRuleMetadata struct {
		severity   uint8
		failClosed bool
	}
	legacyExpected := make(map[string]legacyRuleMetadata, len(legacy.ManagedRules))
	for _, rule := range legacyRuleSet.Rules {
		legacyExpected[rule.ID] = legacyRuleMetadata{severity: uint8(rule.Severity), failClosed: rule.FailClosed}
	}
	for _, rule := range legacyRuleSet.Combos {
		legacyExpected[rule.ID] = legacyRuleMetadata{severity: uint8(rule.Severity), failClosed: rule.FailClosed}
	}
	seenLegacy := make(map[string]bool, len(legacy.ManagedRules))
	for _, control := range legacy.ManagedRules {
		metadata, ok := legacyExpected[control.ID]
		action := "monitor"
		if metadata.failClosed || metadata.severity >= uint8(3) {
			action = "block"
		}
		if !ok || seenLegacy[control.ID] || control.Version != legacyv1014.Version || control.Status != "active" ||
			control.ConfiguredAction != action || control.EffectiveAction != action || control.OverrideLocked != metadata.failClosed {
			t.Fatalf("legacy managed control does not match frozen v1.0.14 pack: %+v metadata=%+v known=%v", control, metadata, ok)
		}
		seenLegacy[control.ID] = true
	}
	invalidCapability := httptest.NewRecorder()
	gateway.ServeHTTP(invalidCapability, httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=2&app_id=smoke-new-app&device_id=device-new&capability=future", nil))
	if invalidCapability.Code != http.StatusNotAcceptable {
		t.Fatalf("invalid policy capability = %d %s", invalidCapability.Code, invalidCapability.Body.String())
	}
}

func TestSmokeGatewaySelectsExactNoCapabilityManagedPackByShippedVersion(t *testing.T) {
	tests := []struct {
		version string
		want    string
	}{
		{version: "1.0.14", want: legacyv1014.Version},
		{version: "1.0.15", want: builtin.MustLoad().Version},
		{version: "1.0.16", want: builtin.MustLoad().Version},
		{version: "1.0.17", want: builtin.MustLoad().Version},
		{version: "v1.0.17", want: legacyv1014.Version},
		{version: "1.2.3", want: legacyv1014.Version},
	}
	for _, tc := range tests {
		t.Run(tc.version, func(t *testing.T) {
			gateway := newSmokeGateway(tc.version, "build-exact")
			credentials := enrollSmokeDesktop(
				t, gateway, "smoke-new-app", "device-exact", tc.version, "build-exact",
			)
			response, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, false)
			if bytes.Contains(response.Body.Bytes(), []byte(`"priority"`)) {
				t.Fatalf("no-capability bundle exposed negotiated priority fields: %s", response.Body.String())
			}
			if bundle.ManagedRulePackVersion != tc.want {
				t.Fatalf("managed pack version = %q, want %q", bundle.ManagedRulePackVersion, tc.want)
			}
			ruleSet := legacyv1014.MustLoad()
			if tc.want == builtin.MustLoad().Version {
				ruleSet = builtin.MustLoad()
			}
			if len(bundle.ManagedRules) != len(ruleSet.Rules)+len(ruleSet.Combos) {
				t.Fatalf("managed controls = %d, want %d", len(bundle.ManagedRules), len(ruleSet.Rules)+len(ruleSet.Combos))
			}
			for _, control := range bundle.ManagedRules {
				if control.Version != tc.want || control.Priority != 0 {
					t.Fatalf("no-capability managed control is not exact: %+v", control)
				}
				if tc.want == builtin.MustLoad().Version && control.OverrideLocked {
					t.Fatalf("v1.0.15-v1.0.17 control retained the v1.0.14 safety lock: %+v", control)
				}
			}
		})
	}
}

func TestSmokeDesktopPriorityOverrideFixtureUsesExactLocalFiveTenTwentyOrder(t *testing.T) {
	bundle, err := newSmokePolicyBundle("tenant-new", "device-priority-order")
	if err != nil {
		t.Fatal(err)
	}
	custom := make(map[string]smokeCustomRule, len(bundle.CustomRules))
	for _, rule := range bundle.CustomRules {
		custom[rule.ID] = rule
	}
	override := custom["release-smoke-priority-override"]
	data := custom["release-smoke-data"]
	monitor := custom["release-smoke-monitor"]
	if override.Version != 2 || override.ConfiguredAction != "monitor" || override.EffectiveAction != "block" ||
		override.Priority != 5 || data.Priority != 10 || monitor.Priority != 20 {
		t.Fatalf("local deterministic custom precedence = override=%+v data=%+v monitor=%+v", override, data, monitor)
	}
	// This compact 5/10/20 vector exists only for deterministic native QA. The
	// production v2 descriptor contract remains the distinct 5/20/50 vector.
	managedPriority := 0
	for _, rule := range bundle.ManagedRules {
		if rule.ID == "R-EN-PII-003" {
			managedPriority = rule.Priority
			break
		}
	}
	if managedPriority != 40 {
		t.Fatalf("managed API-key control priority = %d, want 40", managedPriority)
	}

	applicationDecision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, "claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	orderedRuleIDs := []string{
		"release-smoke-priority-override",
		"release-smoke-data",
		"release-smoke-monitor",
		"R-EN-PII-003",
	}
	event := smokeUsageEvent{
		UsageSchemaVersion: smokeUsageSchemaVersion,
		RequestID:          uuid.NewString(), DeviceID: "device-priority-order", AppID: "smoke-new-app",
		Source: smokeDesktopUsageSource(), Version: "1.2.3", Provider: "Claude",
		Model: "claude-wcf-linux-smoke", Host: "claude.ai", Path: "/v1/messages",
		StatusCode: http.StatusForbidden, Verdict: "block", Detection: override.ID,
		MatchedRules:  append([]string{"application-policy"}, orderedRuleIDs...),
		PolicyVersion: bundle.PolicyVersion, BundleVersion: bundle.BundleVersion,
		ApplicationPolicyVersion: bundle.ApplicationPolicy.Version,
		ApplicationID:            applicationDecision.ServiceID,
		ApplicationIntent:        applicationDecision.Intent,
		ApplicationDisposition:   applicationDecision.Disposition,
		ApplicationReason:        applicationDecision.ReasonCode,
		EvidenceProof:            bundle.EvidenceProof,
	}
	for _, ruleID := range orderedRuleIDs {
		event.RuleOutcomes = append(event.RuleOutcomes, smokeDesktopOutcomeFor(t, bundle, ruleID))
	}
	if !event.RuleOutcomes[0].OverrideApplied {
		t.Fatalf("priority override outcome = %+v", event.RuleOutcomes[0])
	}
	if err := validateSmokeUsageEvidence(event, bundle, "1.2.3"); err != nil {
		t.Fatalf("exact local priority/override evidence was rejected: %v", err)
	}

	misordered := event
	misordered.MatchedRules = append([]string(nil), event.MatchedRules...)
	misordered.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
	misordered.MatchedRules[2], misordered.MatchedRules[3] = misordered.MatchedRules[3], misordered.MatchedRules[2]
	misordered.RuleOutcomes[1], misordered.RuleOutcomes[2] = misordered.RuleOutcomes[2], misordered.RuleOutcomes[1]
	if err := validateSmokeUsageEvidence(misordered, bundle, "1.2.3"); err == nil {
		t.Fatal("misordered local 5/10/20 evidence was accepted")
	}

	tamperedOverride := event
	tamperedOverride.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
	tamperedOverride.RuleOutcomes[0].OverrideApplied = false
	if err := validateSmokeUsageEvidence(tamperedOverride, bundle, "1.2.3"); err == nil {
		t.Fatal("priority outcome without the signed override marker was accepted")
	}
}

func TestSmokeGatewayRecordsOnlyAuthenticatedPolicyBoundUsage(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(t, gateway, "smoke-new-app", "device-new", "1.2.3", "build-abc")
	_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
	_, legacyBundle := fetchSmokeDesktopBundle(t, gateway, credentials, false)
	applicationDecision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, "claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	event := smokeUsageEvent{
		UsageSchemaVersion: smokeUsageSchemaVersion,
		RequestID:          uuid.NewString(), DeviceID: "device-new", Hostname: "linux-smoke",
		Username: "smoke", AppID: "smoke-new-app", Source: smokeDesktopUsageSource(), Version: "1.2.3",
		Provider: "anthropic", Host: "claude.ai", Path: "/api/wcf-release-smoke",
		StatusCode: http.StatusForbidden, Verdict: "block", Detection: "custom_rule",
		MatchedRules: []string{"application-policy", "release-smoke-block"}, PolicyVersion: bundle.PolicyVersion,
		BundleVersion: bundle.BundleVersion, EvidenceProof: bundle.EvidenceProof,
		ApplicationPolicyVersion: bundle.ApplicationPolicy.Version, ApplicationID: applicationDecision.ServiceID,
		ApplicationIntent: applicationDecision.Intent, ApplicationDisposition: applicationDecision.Disposition,
		ApplicationReason: applicationDecision.ReasonCode,
		RuleOutcomes: []smokeUsageRuleOutcome{{
			RuleID: "release-smoke-block", RuleVersion: "1", ConfiguredAction: "block",
			EffectiveAction: "block", Outcome: "block",
		}},
	}
	post := func(value smokeUsageEvent, token string) *httptest.ResponseRecorder {
		body, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/client/usage", bytes.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res := httptest.NewRecorder()
		gateway.ServeHTTP(res, req)
		return res
	}

	if res := post(event, "wrong"); res.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token = %d %s", res.Code, res.Body.String())
	}
	tampered := event
	tampered.BundleVersion = "pb_tampered"
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered evidence = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.Version = "9.9.9"
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered client version = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.ApplicationPolicyVersion = ""
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing application evidence = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.ApplicationID = "forged-application"
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("mismatched application evidence = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.MatchedRules = []string{"application-policy", "forged-pseudo-rule"}
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("arbitrary pseudo rule = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.MatchedRules = []string{"release-smoke-block"}
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing application marker = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
	tampered.RuleOutcomes[0].EffectiveAction = "monitor"
	tampered.RuleOutcomes[0].Outcome = "monitor"
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered rule action = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.MatchedRules = []string{"application-policy", "release-smoke-block", "release-smoke-monitor"}
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing rule outcome = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.MatchedRules = []string{"application-policy", "release-smoke-monitor", "release-smoke-block"}
	tampered.RuleOutcomes = []smokeUsageRuleOutcome{
		{
			RuleID: "release-smoke-monitor", RuleVersion: "1", ConfiguredAction: "monitor",
			EffectiveAction: "monitor", Outcome: "monitor",
		},
		event.RuleOutcomes[0],
	}
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("misordered priority evidence = %d %s", res.Code, res.Body.String())
	}
	tampered = event
	tampered.MatchedRules = []string{"application-policy", "release-smoke-block", "release-smoke-application"}
	tampered.RuleOutcomes = []smokeUsageRuleOutcome{
		event.RuleOutcomes[0],
		{
			RuleID: "release-smoke-application", RuleVersion: "1", ConfiguredAction: "block",
			EffectiveAction: "block", Outcome: "block",
		},
	}
	if res := post(tampered, smokeAccessToken("tenant-new")); res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("misordered equal-priority rule IDs = %d %s", res.Code, res.Body.String())
	}
	if res := post(event, smokeAccessToken("tenant-new")); res.Code != http.StatusAccepted {
		t.Fatalf("valid usage = %d %s", res.Code, res.Body.String())
	}
	legacyEvent := event
	legacyEvent.RequestID = uuid.NewString()
	legacyEvent.BundleVersion = legacyBundle.BundleVersion
	legacyEvent.EvidenceProof = legacyBundle.EvidenceProof
	if res := post(legacyEvent, smokeAccessToken("tenant-new")); res.Code != http.StatusAccepted {
		t.Fatalf("valid legacy usage = %d %s", res.Code, res.Body.String())
	}
	applicationOnly := event
	applicationOnly.RequestID = uuid.NewString()
	applicationOnly.StatusCode = http.StatusOK
	applicationOnly.Verdict = "observe"
	applicationOnly.Detection = "application policy monitor"
	applicationOnly.MatchedRules = []string{"application-policy"}
	applicationOnly.RuleOutcomes = nil
	if res := post(applicationOnly, smokeAccessToken("tenant-new")); res.Code != http.StatusAccepted {
		t.Fatalf("valid application-only monitor baseline = %d %s", res.Code, res.Body.String())
	}

	report := httptest.NewRecorder()
	gateway.ServeHTTP(report, httptest.NewRequest(http.MethodGet, "/report", nil))
	var result struct {
		UsageEvents []smokeUsageEvent `json:"usage_events"`
	}
	if err := json.NewDecoder(report.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.UsageEvents) != 3 || result.UsageEvents[0].RequestID != event.RequestID ||
		len(result.UsageEvents[0].RuleOutcomes) != 1 || result.UsageEvents[0].RuleOutcomes[0].Outcome != "block" {
		t.Fatalf("usage report = %+v", result.UsageEvents)
	}
}

func TestSmokeUsageValidatorAcceptsAllowWithoutApplicationObservation(t *testing.T) {
	bundle, err := newSmokePolicyBundle("tenant-new", "device-new")
	if err != nil {
		t.Fatal(err)
	}
	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeAllowlist
	bundle.ApplicationPolicy.Services[0].Intent = applicationpolicy.IntentAllow
	decision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, "claude.ai")
	if err != nil || decision.Disposition != applicationpolicy.DispositionAllow {
		t.Fatalf("allowed application decision = %+v err=%v", decision, err)
	}
	event := smokeUsageEvent{
		UsageSchemaVersion: smokeUsageSchemaVersion,
		RequestID:          uuid.NewString(), DeviceID: "device-new", AppID: "smoke-new-app",
		Source: smokeDesktopUsageSource(), Version: "1.2.3", Provider: "anthropic",
		Host: "claude.ai", Path: "/v1/messages", StatusCode: http.StatusOK,
		PolicyVersion: bundle.PolicyVersion, BundleVersion: bundle.BundleVersion,
	}
	if err := validateSmokeUsageEvidence(event, bundle, "1.2.3"); err != nil {
		t.Fatalf("signed Allow without application observation was rejected: %v", err)
	}
	tampered := event
	tampered.Verdict = "observe"
	if err := validateSmokeUsageEvidence(tampered, bundle, "1.2.3"); err == nil {
		t.Fatal("allowed application accepted a fabricated observation verdict")
	}
}

func TestSmokeGatewayDesktopPolicyPhasesAreEnrolledDeviceBoundAndUsageValidated(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	phaseRequest := func(appID, deviceID, phase, token, remoteAddr string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", bytes.NewReader(mustSmokeJSON(t,
			smokePolicyPhaseRequest{AppID: appID, DeviceID: deviceID, Phase: phase},
		)))
		request.RemoteAddr = remoteAddr
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, request)
		return response
	}

	token := smokeAccessToken("tenant-new")
	if response := phaseRequest("smoke-new-app", "desktop-device-a", "denylist", token, "127.0.0.1:41234"); response.Code != http.StatusUnauthorized {
		t.Fatalf("unenrolled desktop phase mutation = %d %s", response.Code, response.Body.String())
	}
	if response := phaseRequest("smoke-new-app", "", "denylist", token, "127.0.0.1:41234"); response.Code != http.StatusBadRequest {
		t.Fatalf("missing desktop phase device = %d %s", response.Code, response.Body.String())
	}
	if response := phaseRequest("smoke-existing-app", "desktop-device-a", "denylist", token, "127.0.0.1:41234"); response.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched desktop phase app/bearer = %d %s", response.Code, response.Body.String())
	}
	wrongSyncGateway := newSmokeGateway("1.2.3", "build-abc")
	wrongSyncRequest := httptest.NewRequest(http.MethodGet,
		"/api/client/policy-bundle?schema_version=2&app_id=smoke-new-app&device_id=desktop-wrong-sync&capability="+policyCapabilityPriorityAdminV1, nil)
	wrongSyncRequest.Header.Set("Authorization", "Bearer wrong")
	wrongSyncResponse := httptest.NewRecorder()
	wrongSyncGateway.ServeHTTP(wrongSyncResponse, wrongSyncRequest)
	if wrongSyncResponse.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-bearer desktop sync = %d %s", wrongSyncResponse.Code, wrongSyncResponse.Body.String())
	}
	wrongSyncPhase := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", bytes.NewReader(mustSmokeJSON(t,
		smokePolicyPhaseRequest{AppID: "smoke-new-app", DeviceID: "desktop-wrong-sync", Phase: "denylist"},
	)))
	wrongSyncPhase.RemoteAddr = "127.0.0.1:41234"
	wrongSyncPhase.Header.Set("Authorization", "Bearer "+token)
	wrongSyncPhaseResponse := httptest.NewRecorder()
	wrongSyncGateway.ServeHTTP(wrongSyncPhaseResponse, wrongSyncPhase)
	if wrongSyncPhaseResponse.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-bearer sync registered a desktop device = %d %s", wrongSyncPhaseResponse.Code, wrongSyncPhaseResponse.Body.String())
	}
	resumedGateway := newSmokeGateway("1.2.3", "build-abc")
	resumed := smokeDesktopTestCredentials{
		AppID: "smoke-new-app", TenantID: "tenant-new", DeviceID: "desktop-resumed", Token: token,
	}
	fetchSmokeDesktopBundle(t, resumedGateway, resumed, true)
	resumedRequest := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", bytes.NewReader(mustSmokeJSON(t,
		smokePolicyPhaseRequest{AppID: resumed.AppID, DeviceID: resumed.DeviceID, Phase: "denylist"},
	)))
	resumedRequest.RemoteAddr = "127.0.0.1:41234"
	resumedRequest.Header.Set("Authorization", "Bearer "+resumed.Token)
	resumedResponse := httptest.NewRecorder()
	resumedGateway.ServeHTTP(resumedResponse, resumedRequest)
	if resumedResponse.Code != http.StatusOK {
		t.Fatalf("authenticated resumed desktop phase mutation = %d %s", resumedResponse.Code, resumedResponse.Body.String())
	}
	resumedMismatch := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", bytes.NewReader(mustSmokeJSON(t,
		smokePolicyPhaseRequest{AppID: resumed.AppID, DeviceID: "desktop-other", Phase: "denylist"},
	)))
	resumedMismatch.RemoteAddr = "127.0.0.1:41234"
	resumedMismatch.Header.Set("Authorization", "Bearer "+resumed.Token)
	resumedMismatchResponse := httptest.NewRecorder()
	resumedGateway.ServeHTTP(resumedMismatchResponse, resumedMismatch)
	if resumedMismatchResponse.Code != http.StatusUnauthorized {
		t.Fatalf("resumed sync registered a mismatched device = %d %s", resumedMismatchResponse.Code, resumedMismatchResponse.Body.String())
	}
	first := enrollSmokeDesktop(t, gateway, "smoke-new-app", "desktop-device-a", "1.2.3", "build-abc")
	second := enrollSmokeDesktop(t, gateway, "smoke-new-app", "desktop-device-b", "1.2.3", "build-abc")
	if first.Token == "" || second.Token == "" || first.Token == second.Token || first.Token == token || second.Token == token {
		t.Fatal("desktop smoke credentials were not deterministic device-bound bearers")
	}
	if response := phaseRequest(first.AppID, first.DeviceID, "denylist", first.Token, "192.0.2.10:41234"); response.Code != http.StatusForbidden {
		t.Fatalf("non-loopback desktop phase mutation = %d %s", response.Code, response.Body.String())
	}
	if response := phaseRequest(first.AppID, first.DeviceID, "denylist", "wrong", "127.0.0.1:41234"); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong desktop phase bearer = %d %s", response.Code, response.Body.String())
	}
	if response := phaseRequest(first.AppID, first.DeviceID, "future", first.Token, "127.0.0.1:41234"); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown desktop phase = %d %s", response.Code, response.Body.String())
	}

	bundles := make(map[string]smokePolicyBundle)
	for _, phase := range []string{"monitor", "denylist", "allowlist", "rule-controls", "monitor"} {
		response := phaseRequest(first.AppID, first.DeviceID, phase, first.Token, "127.0.0.1:41234")
		if response.Code != http.StatusOK {
			t.Fatalf("set desktop phase %q = %d %s", phase, response.Code, response.Body.String())
		}
		var changed struct {
			Phase         string `json:"phase"`
			PolicyVersion string `json:"policy_version"`
			BundleVersion string `json:"bundle_version"`
		}
		if err := json.NewDecoder(response.Body).Decode(&changed); err != nil {
			t.Fatal(err)
		}
		bundleResponse, bundle := fetchSmokeDesktopBundle(t, gateway, first, true)
		if bundleResponse.Code != http.StatusOK || changed.Phase != phase ||
			changed.PolicyVersion != bundle.PolicyVersion || changed.BundleVersion != bundle.BundleVersion {
			t.Fatalf("desktop phase %q response/bundle mismatch: changed=%+v bundle=%+v", phase, changed, bundle)
		}
		if prior, exists := bundles[phase]; exists && prior.BundleVersion != bundle.BundleVersion {
			t.Fatalf("desktop phase %q was not deterministic: %q != %q", phase, prior.BundleVersion, bundle.BundleVersion)
		}
		bundles[phase] = bundle
	}

	if bundle := bundles["monitor"]; bundle.PolicyVersion != smokePolicyVersion ||
		bundle.ApplicationPolicy.Mode != applicationpolicy.ModeMonitor ||
		bundle.ApplicationPolicy.Services[0].Intent != applicationpolicy.IntentInherit {
		t.Fatalf("monitor desktop bundle = %+v", bundle)
	}
	if bundle := bundles["denylist"]; bundle.ApplicationPolicy.Mode != applicationpolicy.ModeDenylist ||
		bundle.ApplicationPolicy.Services[0].Intent != applicationpolicy.IntentBlock {
		t.Fatalf("denylist desktop bundle = %+v", bundle.ApplicationPolicy)
	}
	if bundle := bundles["allowlist"]; bundle.ApplicationPolicy.Mode != applicationpolicy.ModeAllowlist ||
		bundle.ApplicationPolicy.Services[0].Intent != applicationpolicy.IntentAllow {
		t.Fatalf("allowlist desktop bundle = %+v", bundle.ApplicationPolicy)
	}
	assertSmokeDesktopRuleControlPhase(t, bundles["rule-controls"])

	_, isolated := fetchSmokeDesktopBundle(t, gateway, second, true)
	if isolated.PolicyVersion != smokePolicyVersion || isolated.BundleVersion != bundles["monitor"].BundleVersion {
		t.Fatalf("second desktop device inherited another device's phase: %+v", isolated)
	}
	_, legacy := fetchSmokeDesktopBundle(t, gateway, first, false)
	if legacy.PolicyVersion != smokePolicyVersion || legacy.ApplicationPolicy.Mode != applicationpolicy.ModeMonitor {
		t.Fatalf("legacy desktop capability inherited mutable phase: %+v", legacy)
	}

	postUsage := func(event smokeUsageEvent) *httptest.ResponseRecorder {
		t.Helper()
		return smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", event, first.Token)
	}
	newEvent := func(bundle smokePolicyBundle, host, provider, verdict string, status int, ruleIDs ...string) smokeUsageEvent {
		t.Helper()
		decision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, host)
		if err != nil {
			t.Fatal(err)
		}
		event := smokeUsageEvent{
			UsageSchemaVersion: smokeUsageSchemaVersion, RequestID: uuid.NewString(),
			DeviceID: first.DeviceID, Hostname: "linux-smoke", Username: "smoke",
			AppID: first.AppID, Source: smokeDesktopUsageSource(), Version: "1.2.3",
			Provider: provider, Model: "claude-wcf-linux-smoke", Host: host, Path: "/v1/messages",
			StatusCode: status, Verdict: verdict, PolicyVersion: bundle.PolicyVersion,
			BundleVersion: bundle.BundleVersion, EvidenceProof: bundle.EvidenceProof,
			UserPrompt: "secret desktop phase prompt", AIResponse: "secret desktop phase response",
		}
		if decision.Disposition != applicationpolicy.DispositionAllow {
			event.MatchedRules = append(event.MatchedRules, "application-policy")
			event.ApplicationPolicyVersion = bundle.ApplicationPolicy.Version
			event.ApplicationID = decision.ServiceID
			event.ApplicationIntent = decision.Intent
			event.ApplicationDisposition = decision.Disposition
			event.ApplicationReason = decision.ReasonCode
		}
		for _, ruleID := range ruleIDs {
			event.MatchedRules = append(event.MatchedRules, ruleID)
			event.RuleOutcomes = append(event.RuleOutcomes, smokeDesktopOutcomeFor(t, bundle, ruleID))
		}
		return event
	}
	events := []smokeUsageEvent{
		newEvent(bundles["denylist"], "claude.ai", "Claude", "block", http.StatusForbidden),
		newEvent(bundles["allowlist"], "claude.ai", "Claude", "", http.StatusOK),
		newEvent(bundles["allowlist"], "unlisted-ai.test", "unlisted-application", "block", http.StatusForbidden),
		newEvent(bundles["rule-controls"], "claude.ai", "Claude", "block", http.StatusForbidden, "R-EN-PI-002"),
	}
	for _, event := range events {
		if response := postUsage(event); response.Code != http.StatusAccepted {
			t.Fatalf("valid historical desktop phase usage = %d %s event=%+v", response.Code, response.Body.String(), event)
		}
	}
	forgedAllow := events[1]
	forgedAllow.RequestID = uuid.NewString()
	forgedAllow.Verdict = "observe"
	if response := postUsage(forgedAllow); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("forged allowlist observation = %d %s", response.Code, response.Body.String())
	}

	report := smokeJSONRequest(t, gateway, http.MethodGet, "/report", nil, "")
	var reported struct {
		Phases []smokePolicyPhaseRecord `json:"desktop_policy_phases"`
		Usage  []smokeUsageEvent        `json:"usage_events"`
	}
	if err := json.NewDecoder(report.Body).Decode(&reported); err != nil {
		t.Fatal(err)
	}
	wantPhases := []string{"monitor", "denylist", "allowlist", "rule-controls", "monitor"}
	if len(reported.Phases) != len(wantPhases) || len(reported.Usage) != len(events) {
		t.Fatalf("desktop phase report = phases=%+v usage=%+v", reported.Phases, reported.Usage)
	}
	for index, phase := range wantPhases {
		if reported.Phases[index].Phase != phase || reported.Phases[index].AppID != first.AppID ||
			reported.Phases[index].DeviceID != first.DeviceID || reported.Phases[index].TenantID != first.TenantID {
			t.Fatalf("desktop phase record %d = %+v", index, reported.Phases[index])
		}
	}
	for index, event := range reported.Usage {
		if event.RequestID != events[index].RequestID || event.UserPrompt != "" || event.AIResponse != "" {
			t.Fatalf("desktop usage report did not preserve request identity and sanitize content: %+v", event)
		}
	}
}

func TestSmokeGatewayDesktopPhasesGrantOnlyTheirProbeModels(t *testing.T) {
	for _, phase := range smokeDesktopPolicyPhases() {
		t.Run(phase, func(t *testing.T) {
			bundle, err := newSmokePolicyBundlePhase("tenant-new", "desktop-model-grants", true, phase)
			if err != nil {
				t.Fatal(err)
			}
			wanted := []string{"claude-wcf-linux-smoke", "claude-wcf-macos-smoke", "claude-wcf-linux-allowed", "claude-smoke", "gemini-2.5-flash"}
			if phase == "role-model-block" || phase == "role-model-monitor" {
				wanted = []string{"claude-wcf-linux-allowed"}
			}
			if len(bundle.Policies) != 1 || strings.Join(bundle.Policies[0].ModelsAllow, "\x00") != strings.Join(wanted, "\x00") {
				t.Fatalf("%s model grants = %+v, want %v", phase, bundle.Policies, wanted)
			}
			for _, model := range []string{"claude-wcf-linux-denied", "unrelated-production-model"} {
				for _, grant := range bundle.Policies[0].ModelsAllow {
					if smokeModelMatches(grant, model) {
						t.Fatalf("%s unexpectedly granted %q", phase, model)
					}
				}
			}
		})
	}
}

func TestSmokeGatewayDesktopRoleRoutingPhasesAreDeterministicAndExtensionIsolated(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	desktop := enrollSmokeDesktop(t, gateway, "smoke-new-app", "desktop-role-routing", "1.2.3", "build-abc")
	extension := enrollSmokeExtension(t, gateway, "smoke-new-app", "extension-isolated")
	extensionResponse, _, extensionBefore, _ := fetchSmokeSensorBundle(t, gateway, extension, "")
	extensionETag := extensionResponse.Header().Get("ETag")
	if extensionETag == "" {
		t.Fatal("extension bundle omitted its ETag")
	}

	phaseRequest := func(phase string) smokePolicyBundle {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", bytes.NewReader(mustSmokeJSON(t,
			smokePolicyPhaseRequest{AppID: desktop.AppID, DeviceID: desktop.DeviceID, Phase: phase},
		)))
		request.RemoteAddr = "127.0.0.1:41234"
		request.Header.Set("Authorization", "Bearer "+desktop.Token)
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("set desktop role/routing phase %q = %d %s", phase, response.Code, response.Body.String())
		}
		_, bundle := fetchSmokeDesktopBundle(t, gateway, desktop, true)
		return bundle
	}

	bundles := make(map[string]smokePolicyBundle, len(smokeDesktopRoleRoutingPolicyPhases))
	for _, phase := range smokeDesktopRoleRoutingPolicyPhases {
		first := phaseRequest(phase)
		second := phaseRequest(phase)
		if first.PolicyVersion != second.PolicyVersion || first.BundleVersion != second.BundleVersion ||
			first.EvidenceProof == nil || second.EvidenceProof == nil || *first.EvidenceProof != *second.EvidenceProof {
			t.Fatalf("desktop role/routing phase %q was not deterministic: first=%+v second=%+v", phase, first, second)
		}
		if first.ApplicationPolicy.Mode != applicationpolicy.ModeDenylist ||
			first.ApplicationPolicy.Services[0].Intent != applicationpolicy.IntentInherit || len(first.Policies) != 1 ||
			first.Policies[0].Name != first.AssignedRole {
			t.Fatalf("desktop role/routing phase %q did not isolate application and role controls: %+v", phase, first)
		}
		bundles[phase] = first
	}
	if role := bundles["role-model-block"].Policies[0]; role.Mode != "block" ||
		len(role.ModelsAllow) != 1 || role.ModelsAllow[0] != "claude-wcf-linux-allowed" {
		t.Fatalf("model block role = %+v", role)
	}
	if role := bundles["role-model-monitor"].Policies[0]; role.Mode != "monitor" || len(role.ModelsAllow) != 1 {
		t.Fatalf("model monitor role = %+v", role)
	}
	if role := bundles["role-pii-block"].Policies[0]; role.Mode != "block" || role.PIIPolicy != "block" {
		t.Fatalf("PII block role = %+v", role)
	}
	if role := bundles["role-pii-monitor"].Policies[0]; role.Mode != "monitor" || role.PIIPolicy != "block" {
		t.Fatalf("PII monitor role = %+v", role)
	}
	if role := bundles["role-rpm"].Policies[0]; role.RPM != 1 || role.TokensDay != 0 {
		t.Fatalf("RPM role = %+v", role)
	}
	if role := bundles["role-token-budget"].Policies[0]; role.TokensDay != 16 || role.RPM != 0 {
		t.Fatalf("token role = %+v", role)
	}
	for phase, mode := range map[string]string{
		"routing-ai-only": "ai_only", "routing-all": "all", "routing-all-plus-exclusions": "all_plus_exclusions",
	} {
		if got := bundles[phase].TrafficModes; len(got) != 2 || got["linux"] != mode || got["windows"] != "all_plus_exclusions" {
			t.Fatalf("%s traffic_modes = %+v", phase, got)
		}
	}
	if got := bundles["routing-all-plus-exclusions"].TrafficExclusions; len(got) != 2 ||
		len(got["linux"]) != 1 || got["linux"][0] != (smokeTrafficExclusion{Type: "host", Value: "excluded-ai.test"}) ||
		len(got["windows"]) != 4 {
		t.Fatalf("all_plus_exclusions traffic_exclusions = %+v", got)
	}
	for _, phase := range []string{"routing-ai-only", "routing-all"} {
		if got := bundles[phase].TrafficExclusions; len(got) != 1 || len(got["windows"]) != 4 {
			t.Fatalf("%s traffic_exclusions = %+v", phase, got)
		}
	}

	// The extension endpoint accepts only the extension's four policy phases,
	// and a desktop mutation never alters its signed payload or ETag.
	forbiddenExtensionRequest := httptest.NewRequest(http.MethodPost, "/test/policy-phase", bytes.NewReader(mustSmokeJSON(t,
		smokePolicyPhaseRequest{AppID: extension.AppID, DeviceID: extension.DeviceID, Phase: "role-model-block"},
	)))
	forbiddenExtensionRequest.RemoteAddr = "127.0.0.1:41234"
	forbiddenExtensionRequest.Header.Set("Authorization", "Bearer "+extension.AccessToken)
	forbiddenExtensionPhase := httptest.NewRecorder()
	gateway.ServeHTTP(forbiddenExtensionPhase, forbiddenExtensionRequest)
	if forbiddenExtensionPhase.Code != http.StatusBadRequest {
		t.Fatalf("desktop-only phase reached extension endpoint = %d %s", forbiddenExtensionPhase.Code, forbiddenExtensionPhase.Body.String())
	}
	responseAfter, _, extensionAfter, _ := fetchSmokeSensorBundle(t, gateway, extension, extensionETag)
	sensorMonitorVersion, _ := smokeSensorPolicyVersion(smokeSensorDefaultPhase)
	if responseAfter.Code != http.StatusNotModified || responseAfter.Header().Get("ETag") != extensionETag ||
		extensionAfter.PolicyVersion != "" || extensionBefore.PolicyVersion != sensorMonitorVersion {
		t.Fatalf("desktop phase changed extension bundle: before=%+v after=%+v status=%d etag=%q", extensionBefore, extensionAfter, responseAfter.Code, responseAfter.Header().Get("ETag"))
	}
}

func TestSmokeDesktopRoleEvidenceIsAcceptedOnlyWhenDerivedFromSignedRolePhase(t *testing.T) {
	baseEvent := func(bundle smokePolicyBundle) smokeUsageEvent {
		t.Helper()
		return smokeUsageEvent{
			UsageSchemaVersion: smokeUsageSchemaVersion, RequestID: uuid.NewString(), DeviceID: "desktop-role-evidence",
			AppID: "smoke-new-app", Source: smokeDesktopUsageSource(), Version: "1.2.3", Provider: "Claude",
			Model: "claude-wcf-linux-denied", Host: "claude.ai", Path: "/v1/messages",
			PolicyVersion: bundle.PolicyVersion, BundleVersion: bundle.BundleVersion, EvidenceProof: bundle.EvidenceProof,
		}
	}
	tests := []struct {
		name      string
		phase     string
		status    int
		verdict   string
		detection string
	}{
		{name: "model block", phase: "role-model-block", status: http.StatusForbidden, verdict: "block", detection: "release-smoke"},
		{name: "model monitor", phase: "role-model-monitor", status: http.StatusOK, verdict: "would_block", detection: "release-smoke"},
		{name: "PII block", phase: "role-pii-block", status: http.StatusForbidden, verdict: "block", detection: "R-EN-PII-001"},
		{name: "PII monitor", phase: "role-pii-monitor", status: http.StatusOK, verdict: "would_block", detection: "R-EN-PII-001"},
		{name: "RPM", phase: "role-rpm", status: http.StatusTooManyRequests, verdict: "block", detection: `Role "release-smoke" allows 1 AI generation request per minute; retry in 60 seconds`},
		{name: "daily tokens", phase: "role-token-budget", status: http.StatusTooManyRequests, verdict: "block", detection: `Role "release-smoke" has 16 daily tokens remaining, but this request can use up to 128; reduce the request token limit or wait until 00:00 UTC`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bundle, err := newSmokePolicyBundlePhase("tenant-new", "desktop-role-evidence", true, tc.phase)
			if err != nil {
				t.Fatal(err)
			}
			event := baseEvent(bundle)
			event.StatusCode, event.Verdict, event.Detection = tc.status, tc.verdict, tc.detection
			if strings.HasPrefix(tc.phase, "role-pii-") {
				event.MatchedRules = []string{"R-EN-PII-001"}
				event.RuleOutcomes = []smokeUsageRuleOutcome{smokeDesktopOutcomeFor(t, bundle, "R-EN-PII-001")}
			}
			// Current v2 desktop telemetry omits legacy-role identity; the signed
			// role decision is still validated from the bounded event fields.
			if err := validateSmokeUsageEvidence(event, bundle, "1.2.3"); err != nil {
				t.Fatalf("derived role observation without optional marker: %v", err)
			}
			event.MatchedRules = append(event.MatchedRules, bundle.AssignedRole)
			if err := validateSmokeUsageEvidence(event, bundle, "1.2.3"); err != nil {
				t.Fatalf("derived signed role marker was rejected: %v", err)
			}

			forged := event
			forged.MatchedRules = []string{"forged-role"}
			if err := validateSmokeUsageEvidence(forged, bundle, "1.2.3"); err == nil {
				t.Fatal("forged role marker was accepted")
			}
		})
	}

	modelBundle, err := newSmokePolicyBundlePhase("tenant-new", "desktop-role-evidence", true, "role-model-block")
	if err != nil {
		t.Fatal(err)
	}
	allowed := baseEvent(modelBundle)
	allowed.Model = "claude-wcf-linux-allowed"
	allowed.StatusCode = http.StatusOK
	allowed.MatchedRules = []string{modelBundle.AssignedRole}
	if err := validateSmokeUsageEvidence(allowed, modelBundle, "1.2.3"); err == nil {
		t.Fatal("role marker for an allowlisted model was accepted")
	}

	rpmBundle, err := newSmokePolicyBundlePhase("tenant-new", "desktop-role-evidence", true, "role-rpm")
	if err != nil {
		t.Fatal(err)
	}
	forgedQuota := baseEvent(rpmBundle)
	forgedQuota.StatusCode = http.StatusTooManyRequests
	forgedQuota.Verdict = "block"
	forgedQuota.Detection = `Role "release-smoke" allows 99 AI generation requests per minute; retry in 1 second`
	forgedQuota.MatchedRules = []string{rpmBundle.AssignedRole}
	if err := validateSmokeUsageEvidence(forgedQuota, rpmBundle, "1.2.3"); err == nil {
		t.Fatal("forged quota limit evidence was accepted")
	}

	monitorBundle, err := newSmokePolicyBundlePhase("tenant-new", "desktop-role-evidence", true, "monitor")
	if err != nil {
		t.Fatal(err)
	}
	forgedBaseline := baseEvent(monitorBundle)
	forgedBaseline.StatusCode = http.StatusOK
	forgedBaseline.Verdict = "observe"
	forgedBaseline.Detection = "application monitor"
	forgedBaseline.MatchedRules = []string{"application-policy", monitorBundle.AssignedRole}
	forgedBaseline.ApplicationPolicyVersion = monitorBundle.ApplicationPolicy.Version
	forgedBaseline.ApplicationID = "claude"
	forgedBaseline.ApplicationIntent = applicationpolicy.IntentInherit
	forgedBaseline.ApplicationDisposition = applicationpolicy.DispositionMonitor
	forgedBaseline.ApplicationReason = "application_monitor_only"
	if err := validateSmokeUsageEvidence(forgedBaseline, monitorBundle, "1.2.3"); err == nil {
		t.Fatal("baseline bundle accepted an unrelated role marker")
	}
}

func TestSmokeGatewayDesktopRoleUsageRequiresIssuedBundleAndExactEvidence(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	credentials := enrollSmokeDesktop(
		t, gateway, "smoke-new-app", "desktop-issued-role", "1.2.3", "build-abc",
	)
	_, _ = fetchSmokeDesktopBundle(t, gateway, credentials, true)

	setPhase := func(phase string) {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/test/desktop-policy-phase", bytes.NewReader(mustSmokeJSON(t,
			smokePolicyPhaseRequest{AppID: credentials.AppID, DeviceID: credentials.DeviceID, Phase: phase},
		)))
		request.RemoteAddr = "127.0.0.1:41234"
		request.Header.Set("Authorization", "Bearer "+credentials.Token)
		response := httptest.NewRecorder()
		gateway.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("set phase %q = %d %s", phase, response.Code, response.Body.String())
		}
	}
	setAndIssue := func(phase string) smokePolicyBundle {
		t.Helper()
		setPhase(phase)
		_, bundle := fetchSmokeDesktopBundle(t, gateway, credentials, true)
		return bundle
	}
	post := func(event smokeUsageEvent) *httptest.ResponseRecorder {
		t.Helper()
		return smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", event, credentials.Token)
	}
	baseEvent := func(bundle smokePolicyBundle) smokeUsageEvent {
		t.Helper()
		return smokeUsageEvent{
			UsageSchemaVersion: smokeUsageSchemaVersion, RequestID: uuid.NewString(),
			DeviceID: credentials.DeviceID, Hostname: "linux-smoke", Username: "smoke",
			AppID: credentials.AppID, Source: smokeDesktopUsageSource(), Version: "1.2.3",
			Provider: "Claude", Model: "claude-wcf-linux-denied", Host: "claude.ai", Path: "/v1/messages",
			PolicyVersion: bundle.PolicyVersion, BundleVersion: bundle.BundleVersion, EvidenceProof: bundle.EvidenceProof,
		}
	}

	modelBundle := setAndIssue("role-model-block")
	modelEvent := baseEvent(modelBundle)
	modelEvent.StatusCode = http.StatusForbidden
	modelEvent.Verdict = "block"
	modelEvent.Detection = modelBundle.AssignedRole

	for name, mutate := range map[string]func(*smokeUsageEvent){
		"wrong host":     func(event *smokeUsageEvent) { event.Host = "unlisted-ai.test" },
		"wrong provider": func(event *smokeUsageEvent) { event.Provider = "forged-provider" },
		"wrong path":     func(event *smokeUsageEvent) { event.Path = "/v1/models" },
		"missing model":  func(event *smokeUsageEvent) { event.Model = "" },
	} {
		t.Run(name, func(t *testing.T) {
			tampered := modelEvent
			tampered.RequestID = uuid.NewString()
			mutate(&tampered)
			if response := post(tampered); response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("tampered destination = %d %s", response.Code, response.Body.String())
			}
		})
	}

	// The usage endpoint itself is POST-only. Usage schema v2 does not carry the
	// intercepted request method, so the gateway cannot validate that separate
	// method without a future versioned evidence field.
	nonPost := httptest.NewRequest(http.MethodGet, "/api/client/usage", bytes.NewReader(mustSmokeJSON(t, modelEvent)))
	nonPost.Header.Set("Authorization", "Bearer "+credentials.Token)
	nonPostResponse := httptest.NewRecorder()
	gateway.ServeHTTP(nonPostResponse, nonPost)
	if nonPostResponse.Code != http.StatusNotFound {
		t.Fatalf("non-POST usage upload = %d %s", nonPostResponse.Code, nonPostResponse.Body.String())
	}

	// A phase mutation does not prove the client received the corresponding
	// signed bundle. Evidence becomes admissible only after the bundle endpoint
	// actually serves that exact tuple to this device.
	setPhase("role-model-monitor")
	unissuedBundle, err := newSmokePolicyBundlePhase(
		credentials.TenantID, credentials.DeviceID, true, "role-model-monitor",
	)
	if err != nil {
		t.Fatal(err)
	}
	unissuedEvent := baseEvent(unissuedBundle)
	unissuedEvent.StatusCode = http.StatusOK
	unissuedEvent.Verdict = "would_block"
	unissuedEvent.Detection = unissuedBundle.AssignedRole
	if response := post(unissuedEvent); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unissued role bundle evidence = %d %s", response.Code, response.Body.String())
	}

	unenrolled := modelEvent
	unenrolled.RequestID = uuid.NewString()
	unenrolled.DeviceID = "desktop-never-enrolled"
	if response := post(unenrolled); response.Code != http.StatusUnauthorized {
		t.Fatalf("unenrolled device usage = %d %s", response.Code, response.Body.String())
	}
	otherCredentials := enrollSmokeDesktop(
		t, gateway, credentials.AppID, "desktop-other-issued-role", "1.2.3", "build-abc",
	)
	_, _ = fetchSmokeDesktopBundle(t, gateway, otherCredentials, true)
	crossDevice := modelEvent
	crossDevice.RequestID = uuid.NewString()
	crossDevice.DeviceID = otherCredentials.DeviceID
	if response := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", crossDevice, otherCredentials.Token); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-device issued bundle evidence = %d %s", response.Code, response.Body.String())
	}

	rpmBundle := setAndIssue("role-rpm")
	validRPM := baseEvent(rpmBundle)
	validRPM.StatusCode = http.StatusTooManyRequests
	validRPM.Verdict = "block"
	validRPM.Detection = `Role "release-smoke" allows 1 AI generation request per minute; retry in 60 seconds`
	for _, detection := range []string{
		`Role "release-smoke" allows 1 AI generation request per minute; retry in forged seconds`,
		`Role "release-smoke" allows 1 AI generation request per minute; retry in 0 seconds`,
		`Role "release-smoke" allows 1 AI generation request per minute; retry in 61 seconds`,
		`Role "release-smoke" allows 1 AI generation request per minute; retry in 1 seconds`,
		`Role "release-smoke" allows 99 AI generation requests per minute; retry in 1 second`,
	} {
		tampered := validRPM
		tampered.RequestID = uuid.NewString()
		tampered.Detection = detection
		if response := post(tampered); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("malformed RPM evidence %q = %d %s", detection, response.Code, response.Body.String())
		}
	}

	tokenBundle := setAndIssue("role-token-budget")
	validToken := baseEvent(tokenBundle)
	validToken.StatusCode = http.StatusTooManyRequests
	validToken.Verdict = "block"
	validToken.Detection = `Role "release-smoke" has 16 daily tokens remaining, but this request can use up to 128; reduce the request token limit or wait until 00:00 UTC`
	for _, detection := range []string{
		`Role "release-smoke" has 16 daily tokens remaining, but this request can use up to not-a-number; reduce the request token limit or wait until 00:00 UTC`,
		`Role "release-smoke" has 16 daily tokens remaining, but this request can use up to 16; reduce the request token limit or wait until 00:00 UTC`,
		`Role "release-smoke" has 16 daily tokens remaining, but this request can use up to 000128; reduce the request token limit or wait until 00:00 UTC`,
		`Role "release-smoke" has 16 daily tokens remaining, but this request can use up to 1000000000001; reduce the request token limit or wait until 00:00 UTC`,
	} {
		tampered := validToken
		tampered.RequestID = uuid.NewString()
		tampered.Detection = detection
		if response := post(tampered); response.Code != http.StatusUnprocessableEntity {
			t.Fatalf("malformed token evidence %q = %d %s", detection, response.Code, response.Body.String())
		}
	}

	// Exact issued identities remain valid after newer bundles activate because
	// usage upload is asynchronous. This also proves both strict quota grammars.
	for name, event := range map[string]smokeUsageEvent{
		"historical model": modelEvent,
		"historical RPM":   validRPM,
		"current token":    validToken,
	} {
		t.Run(name, func(t *testing.T) {
			event.RequestID = uuid.NewString()
			if response := post(event); response.Code != http.StatusAccepted {
				t.Fatalf("valid issued evidence = %d %s", response.Code, response.Body.String())
			}
		})
	}

	piiBundle := setAndIssue("role-pii-monitor")
	validPII := baseEvent(piiBundle)
	validPII.Model = "claude-wcf-linux-allowed"
	validPII.StatusCode = http.StatusOK
	validPII.Verdict = "would_block"
	validPII.Detection = "R-EN-PII-001"
	validPII.MatchedRules = []string{"R-EN-PII-001"}
	validPII.RuleOutcomes = []smokeUsageRuleOutcome{smokeDesktopOutcomeFor(t, piiBundle, "R-EN-PII-001")}
	if response := post(validPII); response.Code != http.StatusAccepted {
		t.Fatalf("valid issued PII evidence = %d %s", response.Code, response.Body.String())
	}
	invalidPII := validPII
	invalidPII.RequestID = uuid.NewString()
	invalidPII.Path = "/v1/models"
	if response := post(invalidPII); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PII role evidence outside generation path = %d %s", response.Code, response.Body.String())
	}
}

type smokeDesktopTestCredentials struct {
	AppID    string
	TenantID string
	DeviceID string
	Token    string
}

func enrollSmokeDesktop(
	t *testing.T,
	gateway *smokeGateway,
	appID, deviceID, clientVersion, clientBuild string,
) smokeDesktopTestCredentials {
	t.Helper()
	body := mustSmokeJSON(t, enrollmentRequest{
		SchemaVersion: enrollmentSchemaVersion, ClientVersion: clientVersion, ClientBuild: clientBuild,
		AppID: appID, DeviceID: deviceID, Device: json.RawMessage(`{"hostname":"desktop-smoke"}`),
	})
	request := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Correlation-ID", uuid.NewString())
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("desktop enrollment = %d %s", response.Code, response.Body.String())
	}
	var enrolled struct {
		TenantID string `json:"project_id"`
		Token    string `json:"auth_token"`
	}
	if err := json.NewDecoder(response.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}
	return smokeDesktopTestCredentials{
		AppID: appID, TenantID: enrolled.TenantID, DeviceID: deviceID, Token: enrolled.Token,
	}
}

func fetchSmokeDesktopBundle(
	t *testing.T,
	gateway *smokeGateway,
	credentials smokeDesktopTestCredentials,
	priorityAdmin bool,
) (*httptest.ResponseRecorder, smokePolicyBundle) {
	t.Helper()
	path := "/api/client/policy-bundle?schema_version=2&app_id=" + credentials.AppID + "&device_id=" + credentials.DeviceID
	if priorityAdmin {
		path += "&capability=" + policyCapabilityPriorityAdminV1
	}
	response := smokeJSONRequest(t, gateway, http.MethodGet, path, nil, credentials.Token)
	if response.Code != http.StatusOK {
		t.Fatalf("desktop policy bundle = %d %s", response.Code, response.Body.String())
	}
	var bundle smokePolicyBundle
	if err := json.NewDecoder(response.Body).Decode(&bundle); err != nil {
		t.Fatal(err)
	}
	return response, bundle
}

func smokeDesktopOutcomeFor(t *testing.T, bundle smokePolicyBundle, ruleID string) smokeUsageRuleOutcome {
	t.Helper()
	for _, rule := range bundle.ManagedRules {
		if rule.ID == ruleID {
			return smokeUsageRuleOutcome{
				RuleID: rule.ID, RuleVersion: rule.Version,
				ConfiguredAction: rule.ConfiguredAction, EffectiveAction: rule.EffectiveAction,
				Outcome: rule.EffectiveAction, OverrideApplied: rule.ConfiguredAction != rule.EffectiveAction,
			}
		}
	}
	for _, rule := range bundle.CustomRules {
		if rule.ID == ruleID {
			return smokeUsageRuleOutcome{
				RuleID: rule.ID, RuleVersion: fmt.Sprintf("%d", rule.Version),
				ConfiguredAction: rule.ConfiguredAction, EffectiveAction: rule.EffectiveAction,
				Outcome: rule.EffectiveAction, OverrideApplied: rule.ConfiguredAction != rule.EffectiveAction,
			}
		}
	}
	t.Fatalf("desktop rule %q was not found", ruleID)
	return smokeUsageRuleOutcome{}
}

func assertSmokeDesktopRuleControlPhase(t *testing.T, bundle smokePolicyBundle) {
	t.Helper()
	managed := make(map[string]smokeManagedRule, len(bundle.ManagedRules))
	for _, rule := range bundle.ManagedRules {
		managed[rule.ID] = rule
	}
	custom := make(map[string]smokeCustomRule, len(bundle.CustomRules))
	for _, rule := range bundle.CustomRules {
		custom[rule.ID] = rule
	}
	if managed["R-EN-PI-001"].Status != "disabled" ||
		managed["R-EN-PI-002"].ConfiguredAction != "monitor" || managed["R-EN-PI-002"].EffectiveAction != "block" ||
		managed["R-EN-PI-002"].Priority != 12 || managed["R-EN-PI-003"].EffectiveAction != "monitor" ||
		managed["R-EN-PI-003"].Priority != 10 || custom["release-smoke-monitor"].Priority != 5 ||
		custom["release-smoke-block"].Priority != 10 || custom["release-smoke-application"].Priority != 10 {
		t.Fatalf("desktop rule-control bundle managed=%+v custom=%+v", managed, custom)
	}
}

type smokeExtensionTestCredentials struct {
	AppID        string
	TenantID     string
	DeviceID     string
	AccessToken  string
	RefreshToken string
}

func enrollSmokeExtension(
	t *testing.T,
	gateway *smokeGateway,
	appID string,
	deviceID string,
) smokeExtensionTestCredentials {
	t.Helper()
	res := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/enroll", map[string]any{
		"app_id": appID, "device_id": deviceID,
		"device": map[string]any{
			"hostname": "browser-extension", "os": "Chrome smoke test",
			"os_version": "Mozilla/5.0 release smoke", "username": "browser@example.test",
		},
	}, "")
	if res.Code != http.StatusOK {
		t.Fatalf("extension enrollment = %d %s", res.Code, res.Body.String())
	}
	var response struct {
		TenantID    string `json:"project_id"`
		AccessToken string `json:"auth_token"`
		Refresh     string `json:"refresh_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.TenantID == "" || response.AccessToken == "" || response.Refresh == "" {
		t.Fatalf("extension credentials are incomplete: %+v", response)
	}
	return smokeExtensionTestCredentials{
		AppID: appID, TenantID: response.TenantID, DeviceID: deviceID,
		AccessToken: response.AccessToken, RefreshToken: response.Refresh,
	}
}

func smokeJSONRequest(
	t *testing.T,
	gateway *smokeGateway,
	method string,
	path string,
	value any,
	token string,
) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	var err error
	if value != nil {
		body, err = json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if value != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res := httptest.NewRecorder()
	gateway.ServeHTTP(res, req)
	return res
}

func fetchSmokeSensorBundle(
	t *testing.T,
	gateway *smokeGateway,
	credentials smokeExtensionTestCredentials,
	etag string,
) (*httptest.ResponseRecorder, smokeSignedSensorBundle, smokeSensorBundlePayload, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id="+credentials.AppID, nil)
	req.Header.Set("Authorization", "Bearer "+credentials.AccessToken)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res := httptest.NewRecorder()
	gateway.ServeHTTP(res, req)
	if res.Code == http.StatusNotModified {
		return res, smokeSignedSensorBundle{}, smokeSensorBundlePayload{}, nil
	}
	if res.Code != http.StatusOK {
		t.Fatalf("sensor bundle = %d %s", res.Code, res.Body.String())
	}
	var envelope smokeSignedSensorBundle
	if err := json.NewDecoder(res.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	signedPayload, err := base64.StdEncoding.DecodeString(envelope.SignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	var payload smokeSensorBundlePayload
	if err := json.Unmarshal(signedPayload, &payload); err != nil {
		t.Fatal(err)
	}
	return res, envelope, payload, signedPayload
}

func smokeOutcomeFor(t *testing.T, payload smokeSensorBundlePayload, ruleID string) smokeUsageRuleOutcome {
	t.Helper()
	for _, rule := range payload.ManagedRules {
		if rule.ID == ruleID {
			return smokeUsageRuleOutcome{
				RuleID: rule.ID, RuleVersion: rule.Version,
				ConfiguredAction: rule.ConfiguredAction, EffectiveAction: rule.EffectiveAction,
				Outcome: rule.EffectiveAction, OverrideApplied: rule.ConfiguredAction != rule.EffectiveAction,
			}
		}
	}
	for _, rule := range payload.CustomRules {
		if rule.ID == ruleID {
			return smokeUsageRuleOutcome{
				RuleID: rule.ID, RuleVersion: "1",
				ConfiguredAction: rule.ConfiguredAction, EffectiveAction: rule.EffectiveAction,
				Outcome: rule.EffectiveAction, OverrideApplied: rule.ConfiguredAction != rule.EffectiveAction,
			}
		}
	}
	t.Fatalf("rule %q was not found", ruleID)
	return smokeUsageRuleOutcome{}
}

func TestSmokeGatewayExtensionEnrollmentRefreshCORSAndSanitizedReport(t *testing.T) {
	gateway := newSmokeGateway("1.2.3", "build-abc")
	first := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-a")
	second := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-b")
	if first.AccessToken == second.AccessToken || first.RefreshToken == second.RefreshToken {
		t.Fatal("extension credentials were not bound to the device")
	}
	parts := strings.Split(first.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("extension access token is not JWT-shaped: %q", first.AccessToken)
	}
	claims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !bytes.Contains(claims, []byte(`"device_id":"ext-device-a"`)) ||
		!bytes.Contains(claims, []byte(`"token_use":"access"`)) {
		t.Fatalf("extension access claims = %q err=%v", claims, err)
	}

	badEnrollment := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/enroll", map[string]any{
		"app_id": "smoke-new-app", "device_id": "ext-device-c",
		"device": map[string]any{"hostname": "browser-extension", "os": "Chrome", "unexpected": true},
	}, "")
	if badEnrollment.Code != http.StatusBadRequest {
		t.Fatalf("non-strict extension enrollment = %d %s", badEnrollment.Code, badEnrollment.Body.String())
	}

	wrongDeviceRefresh := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/refresh", smokeRefreshRequest{
		AppID: first.AppID, DeviceID: second.DeviceID, RefreshToken: first.RefreshToken,
	}, "")
	if wrongDeviceRefresh.Code != http.StatusUnauthorized {
		t.Fatalf("cross-device refresh = %d %s", wrongDeviceRefresh.Code, wrongDeviceRefresh.Body.String())
	}
	refresh := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/refresh", smokeRefreshRequest{
		AppID: first.AppID, DeviceID: first.DeviceID, RefreshToken: first.RefreshToken,
	}, "")
	if refresh.Code != http.StatusOK {
		t.Fatalf("extension refresh = %d %s", refresh.Code, refresh.Body.String())
	}
	var rotated struct {
		AccessToken  string `json:"auth_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(refresh.Body).Decode(&rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.AccessToken == first.AccessToken || rotated.RefreshToken == first.RefreshToken {
		t.Fatal("extension refresh did not rotate both credentials")
	}
	replay := smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/refresh", smokeRefreshRequest{
		AppID: first.AppID, DeviceID: first.DeviceID, RefreshToken: first.RefreshToken,
	}, "")
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("refresh replay = %d %s", replay.Code, replay.Body.String())
	}
	oldAccess := smokeJSONRequest(t, gateway, http.MethodGet,
		"/v1/sensor/bundle?app_id="+first.AppID, nil, first.AccessToken)
	if oldAccess.Code != http.StatusUnauthorized {
		t.Fatalf("rotated access token remained valid = %d %s", oldAccess.Code, oldAccess.Body.String())
	}
	first.AccessToken, first.RefreshToken = rotated.AccessToken, rotated.RefreshToken

	origin := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	preflight := httptest.NewRequest(http.MethodOptions, "/v1/sensor/events", nil)
	preflight.Header.Set("Origin", origin)
	preflight.Header.Set("Access-Control-Request-Method", http.MethodPost)
	preflight.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
	preflight.Header.Set("Access-Control-Request-Private-Network", "true")
	preflightResponse := httptest.NewRecorder()
	gateway.ServeHTTP(preflightResponse, preflight)
	if preflightResponse.Code != http.StatusNoContent ||
		preflightResponse.Header().Get("Access-Control-Allow-Origin") != origin ||
		preflightResponse.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("extension preflight = %d headers=%v", preflightResponse.Code, preflightResponse.Header())
	}
	invalidOrigin := httptest.NewRequest(http.MethodGet, "/api/org/jwks", nil)
	invalidOrigin.Header.Set("Origin", "https://attacker.invalid")
	invalidOriginResponse := httptest.NewRecorder()
	gateway.ServeHTTP(invalidOriginResponse, invalidOrigin)
	if invalidOriginResponse.Code != http.StatusForbidden {
		t.Fatalf("invalid CORS origin = %d %s", invalidOriginResponse.Code, invalidOriginResponse.Body.String())
	}

	report := smokeJSONRequest(t, gateway, http.MethodGet, "/report", nil, "")
	if report.Code != http.StatusOK {
		t.Fatalf("report = %d %s", report.Code, report.Body.String())
	}
	reportBody := report.Body.String()
	for _, secret := range []string{
		first.AccessToken, first.RefreshToken, second.AccessToken, second.RefreshToken,
		"smoke-refresh-token",
	} {
		if strings.Contains(reportBody, secret) {
			t.Fatalf("sanitized report leaked a credential: %q", secret)
		}
	}
	var reportValue struct {
		Devices  []smokeExtensionIdentityReport `json:"extension_devices"`
		Counters smokeExtensionCounters         `json:"extension_counters"`
	}
	if err := json.Unmarshal([]byte(reportBody), &reportValue); err != nil {
		t.Fatal(err)
	}
	if len(reportValue.Devices) != 2 || reportValue.Counters.Enrollments != 2 ||
		reportValue.Counters.Refreshes != 1 || reportValue.Devices[0].DeviceID != "ext-device-a" ||
		reportValue.Devices[0].Generation != 2 {
		t.Fatalf("extension report identity/counters = %+v %+v", reportValue.Devices, reportValue.Counters)
	}
}

func TestSmokeGatewaySignedSensorBundleETagDeviceBindingAndPolicyPhases(t *testing.T) {
	gateway := newSmokeGateway("", "")
	first := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-a")
	second := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-b")
	response, envelope, payload, signedPayload := fetchSmokeSensorBundle(t, gateway, first, "")
	if envelope.AppID != first.AppID || envelope.Version != payload.Version || envelope.KeyID != smokePolicyKeyID ||
		payload.BundleVersion == "" || !strings.HasPrefix(payload.BundleVersion, "sb_") ||
		!strings.HasPrefix(payload.PolicyVersion, "pv_1_") {
		t.Fatalf("sensor bundle identity = envelope=%+v payload=%+v", envelope, payload)
	}
	ruleSet := builtin.MustLoad()
	if got := len(payload.ManagedRules); got != 51 || got != len(ruleSet.Rules)+len(ruleSet.Combos) ||
		len(payload.CompiledRules.Regex)+len(payload.CompiledRules.Combos) != got || len(payload.CustomRules) != 7 {
		t.Fatalf("sensor rule inventory managed=%d compiled=%d custom=%d", len(payload.ManagedRules),
			len(payload.CompiledRules.Regex)+len(payload.CompiledRules.Combos), len(payload.CustomRules))
	}
	for _, control := range payload.ManagedRules {
		if control.Status != "active" || control.Priority <= 0 || control.OverrideLocked {
			t.Fatalf("default managed control is not complete/all-active: %+v", control)
		}
	}
	if payload.AssignedRole != "release-smoke" || len(payload.Roles) != 1 ||
		payload.Roles[0].Name != payload.AssignedRole || len(payload.Normalizer.Confusables) == 0 ||
		!payload.Normalizer.Lowercase || payload.ApplicationPolicy.Mode != applicationpolicy.ModeMonitor ||
		len(payload.Adapters.AIDomains) != 1 || payload.Adapters.AIDomains[0] != "claude.ai" {
		t.Fatalf("sensor role/normalizer/application policy = %+v %+v %+v", payload.Roles, payload.Normalizer, payload.ApplicationPolicy)
	}
	sensorCustom := make(map[string]smokeCustomRule, len(payload.CustomRules))
	for _, rule := range payload.CustomRules {
		sensorCustom[rule.ID] = rule
	}
	override := sensorCustom["release-smoke-priority-override"]
	if override.Version != 2 || override.ConfiguredAction != "monitor" ||
		override.EffectiveAction != "block" || override.Priority != 5 ||
		len(override.Conditions.Keywords) != 1 ||
		override.Conditions.Keywords[0] != "wcf-release-smoke-priority-override" {
		t.Fatalf("sensor priority override = %+v", override)
	}
	payloadHash := sha256.Sum256(signedPayload)
	signature, err := base64.StdEncoding.DecodeString(envelope.Signature)
	if err != nil || !ed25519.Verify(smokePolicySigningKey.Public().(ed25519.PublicKey), payloadHash[:], signature) {
		t.Fatalf("outer sensor signature did not verify: %v", err)
	}
	proofBytes, err := base64.RawURLEncoding.DecodeString(payload.EvidenceProof.Signature)
	if err != nil {
		t.Fatal(err)
	}
	proofPayload, err := encodeSmokeEvidenceProofPayload(first.TenantID, first.DeviceID, "sb", payload.PolicyVersion, payload.BundleVersion)
	if err != nil || !ed25519.Verify(smokePolicySigningKey.Public().(ed25519.PublicKey), proofPayload, proofBytes) {
		t.Fatalf("sensor evidence proof did not verify: %v", err)
	}
	wrongDevicePayload, _ := encodeSmokeEvidenceProofPayload(first.TenantID, second.DeviceID, "sb", payload.PolicyVersion, payload.BundleVersion)
	if ed25519.Verify(smokePolicySigningKey.Public().(ed25519.PublicKey), wrongDevicePayload, proofBytes) {
		t.Fatal("sensor evidence proof verified for another device")
	}
	tamperedPayload := append([]byte(nil), signedPayload...)
	tamperedPayload[len(tamperedPayload)/2] ^= 1
	tamperedHash := sha256.Sum256(tamperedPayload)
	if ed25519.Verify(smokePolicySigningKey.Public().(ed25519.PublicKey), tamperedHash[:], signature) {
		t.Fatal("outer sensor signature verified a tampered signed payload")
	}

	notModified, _, _, _ := fetchSmokeSensorBundle(t, gateway, first, response.Header().Get("ETag"))
	if notModified.Code != http.StatusNotModified || notModified.Header().Get("ETag") != response.Header().Get("ETag") {
		t.Fatalf("sensor conditional GET = %d etag=%q", notModified.Code, notModified.Header().Get("ETag"))
	}
	secondResponse, _, secondPayload, _ := fetchSmokeSensorBundle(t, gateway, second, "")
	if secondPayload.BundleVersion != payload.BundleVersion || secondPayload.EvidenceProof.Signature == payload.EvidenceProof.Signature ||
		secondResponse.Header().Get("ETag") == response.Header().Get("ETag") {
		t.Fatal("device-bound evidence did not produce a distinct signed envelope/ETag")
	}

	nonLoopback := smokeJSONRequest(t, gateway, http.MethodPost, "/test/policy-phase", smokePolicyPhaseRequest{
		AppID: first.AppID, DeviceID: first.DeviceID, Phase: "denylist",
	}, first.AccessToken)
	if nonLoopback.Code != http.StatusForbidden {
		t.Fatalf("non-loopback phase mutation = %d %s", nonLoopback.Code, nonLoopback.Body.String())
	}
	phaseETag := response.Header().Get("ETag")
	var controls smokeSensorBundlePayload
	for _, phase := range []string{"denylist", "allowlist", "rule-controls"} {
		request := httptest.NewRequest(http.MethodPost, "/test/policy-phase", bytes.NewReader(mustSmokeJSON(t, smokePolicyPhaseRequest{
			AppID: first.AppID, DeviceID: first.DeviceID, Phase: phase,
		})))
		request.RemoteAddr = "127.0.0.1:41234"
		request.Header.Set("Authorization", "Bearer "+first.AccessToken)
		phaseResponse := httptest.NewRecorder()
		gateway.ServeHTTP(phaseResponse, request)
		if phaseResponse.Code != http.StatusOK {
			t.Fatalf("set phase %q = %d %s", phase, phaseResponse.Code, phaseResponse.Body.String())
		}
		bundleResponse, _, phasePayload, _ := fetchSmokeSensorBundle(t, gateway, first, phaseETag)
		if bundleResponse.Code != http.StatusOK || bundleResponse.Header().Get("ETag") == phaseETag {
			t.Fatalf("phase %q did not invalidate ETag: %d %q", phase, bundleResponse.Code, bundleResponse.Header().Get("ETag"))
		}
		phaseETag = bundleResponse.Header().Get("ETag")
		switch phase {
		case "denylist":
			if phasePayload.ApplicationPolicy.Mode != applicationpolicy.ModeDenylist ||
				phasePayload.ApplicationPolicy.Services[0].Intent != applicationpolicy.IntentBlock {
				t.Fatalf("denylist phase = %+v", phasePayload.ApplicationPolicy)
			}
		case "allowlist":
			if phasePayload.ApplicationPolicy.Mode != applicationpolicy.ModeAllowlist ||
				phasePayload.ApplicationPolicy.Services[0].Intent != applicationpolicy.IntentAllow {
				t.Fatalf("allowlist phase = %+v", phasePayload.ApplicationPolicy)
			}
		case "rule-controls":
			controls = phasePayload
		}
	}
	assertSmokeRuleControlPhase(t, controls)
}

func assertSmokeRuleControlPhase(t *testing.T, payload smokeSensorBundlePayload) {
	t.Helper()
	managed := make(map[string]smokeManagedRule, len(payload.ManagedRules))
	for _, rule := range payload.ManagedRules {
		managed[rule.ID] = rule
	}
	custom := make(map[string]smokeCustomRule, len(payload.CustomRules))
	for _, rule := range payload.CustomRules {
		custom[rule.ID] = rule
	}
	if managed["R-EN-PI-001"].Status != "disabled" ||
		managed["R-EN-PI-002"].ConfiguredAction != "monitor" || managed["R-EN-PI-002"].EffectiveAction != "block" ||
		managed["R-EN-PI-002"].Priority != 12 || managed["R-EN-PI-003"].EffectiveAction != "monitor" ||
		managed["R-EN-PI-003"].Priority != 10 || custom["release-smoke-monitor"].Priority != 5 ||
		custom["release-smoke-block"].Priority != 10 || custom["release-smoke-application"].Priority != 10 {
		t.Fatalf("rule-control phase controls managed=%+v custom=%+v", managed, custom)
	}
	cross := []smokeUsageRuleOutcome{
		smokeOutcomeFor(t, payload, "release-smoke-monitor"), smokeOutcomeFor(t, payload, "R-EN-PI-002"),
	}
	if !cross[1].OverrideApplied || validateSmokeSensorRuleEvidence(
		[]string{cross[0].RuleID, cross[1].RuleID}, cross, payload,
	) != nil {
		t.Fatalf("cross-source priority/override evidence = %+v", cross)
	}
	if err := validateSmokeSensorRuleEvidence(
		[]string{cross[1].RuleID, cross[0].RuleID}, []smokeUsageRuleOutcome{cross[1], cross[0]}, payload,
	); err == nil {
		t.Fatal("reversed managed/custom priority was accepted")
	}
	blockTie := []smokeUsageRuleOutcome{
		smokeOutcomeFor(t, payload, "release-smoke-block"), smokeOutcomeFor(t, payload, "R-EN-PI-003"),
	}
	if err := validateSmokeSensorRuleEvidence(
		[]string{blockTie[0].RuleID, blockTie[1].RuleID}, blockTie, payload,
	); err != nil {
		t.Fatalf("Block-before-Monitor tie was rejected: %v", err)
	}
	if err := validateSmokeSensorRuleEvidence(
		[]string{blockTie[1].RuleID, blockTie[0].RuleID}, []smokeUsageRuleOutcome{blockTie[1], blockTie[0]}, payload,
	); err == nil {
		t.Fatal("Monitor-before-Block equal priority was accepted")
	}
	idTie := []smokeUsageRuleOutcome{
		smokeOutcomeFor(t, payload, "release-smoke-application"), smokeOutcomeFor(t, payload, "release-smoke-block"),
	}
	if err := validateSmokeSensorRuleEvidence(
		[]string{idTie[0].RuleID, idTie[1].RuleID}, idTie, payload,
	); err != nil {
		t.Fatalf("same-action rule-ID tie was rejected: %v", err)
	}
	if err := validateSmokeSensorRuleEvidence(
		[]string{idTie[1].RuleID, idTie[0].RuleID}, []smokeUsageRuleOutcome{idTie[1], idTie[0]}, payload,
	); err == nil {
		t.Fatal("reverse lexical same-action tie was accepted")
	}
}

func mustSmokeJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func smokePolicyEvent(
	t *testing.T,
	credentials smokeExtensionTestCredentials,
	payload smokeSensorBundlePayload,
	eventType string,
	ruleIDs ...string,
) smokeSensorEvent {
	t.Helper()
	decision, err := applicationpolicy.Evaluate(payload.ApplicationPolicy, "claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	outcomes := make([]smokeUsageRuleOutcome, len(ruleIDs))
	for index, ruleID := range ruleIDs {
		outcomes[index] = smokeOutcomeFor(t, payload, ruleID)
	}
	event := smokeSensorEvent{
		ID: uuid.NewString(), Type: eventType, Domain: "claude.ai",
		Timestamp: "2026-07-19T12:34:56.123Z", Tenant: credentials.TenantID,
		DeviceID: credentials.DeviceID, Verdict: eventType,
		RuleIDs: ruleIDs, RuleOutcomes: outcomes,
		PolicyVersion: payload.PolicyVersion, BundleVersion: payload.BundleVersion,
		ApplicationPolicyVersion: payload.ApplicationPolicy.Version,
		ApplicationID:            decision.ServiceID,
		ApplicationIntent:        decision.Intent,
		ApplicationDisposition:   decision.Disposition,
		ApplicationReason:        decision.ReasonCode,
		EvidenceProof:            payload.EvidenceProof,
	}
	if eventType == "block" {
		event.Host = event.Domain
		event.Path = "/extension-e2e/profile/custom-block"
		event.StatusCode = http.StatusForbidden
		event.Version = "0.2.0"
	}
	return event
}

func postSmokeSensorBatch(
	t *testing.T,
	gateway *smokeGateway,
	token string,
	events ...smokeSensorEvent,
) *httptest.ResponseRecorder {
	t.Helper()
	return smokeJSONRequest(t, gateway, http.MethodPost, "/v1/sensor/events", smokeSensorEventsRequest{
		SchemaVersion: smokeSensorEventSchemaVersion, Events: events,
	}, token)
}

func TestValidateSmokeSensorActivityContextRequiresExactBlockEnvelope(t *testing.T) {
	valid := smokeSensorEvent{
		Type: "block", Domain: "claude.ai", Host: "claude.ai",
		Path: "/extension-e2e/profile/custom-block", StatusCode: http.StatusForbidden, Version: "0.2.0",
	}
	tests := []struct {
		name    string
		event   smokeSensorEvent
		wantErr bool
	}{
		{name: "complete block context", event: valid},
		{name: "context-free discovery", event: smokeSensorEvent{Type: "discovery", Domain: "claude.ai"}},
		{name: "missing block context", event: smokeSensorEvent{Type: "block", Domain: "claude.ai"}, wantErr: true},
		{name: "partial block context", event: func() smokeSensorEvent {
			event := valid
			event.Version = ""
			return event
		}(), wantErr: true},
		{name: "spoofed host", event: func() smokeSensorEvent {
			event := valid
			event.Host = "chatgpt.com"
			return event
		}(), wantErr: true},
		{name: "query-bearing page path", event: func() smokeSensorEvent {
			event := valid
			event.Path = "/extension-e2e/profile/custom-block?secret=redacted"
			return event
		}(), wantErr: true},
		{name: "non-forbidden status", event: func() smokeSensorEvent {
			event := valid
			event.StatusCode = http.StatusOK
			return event
		}(), wantErr: true},
		{name: "non-numeric extension version", event: func() smokeSensorEvent {
			event := valid
			event.Version = "0.2.0-beta"
			return event
		}(), wantErr: true},
		{name: "context on allow", event: func() smokeSensorEvent {
			event := valid
			event.Type = "allow"
			return event
		}(), wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateSmokeSensorActivityContext(test.event)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateSmokeSensorActivityContext() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestSmokeGatewaySensorEventsAreDeviceBoundEvidenceCheckedAndAtomic(t *testing.T) {
	gateway := newSmokeGateway("", "")
	first := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-a")
	second := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-b")
	_, _, payload, _ := fetchSmokeSensorBundle(t, gateway, first, "")
	discovery := smokeSensorEvent{
		ID: uuid.NewString(), Type: "discovery", Domain: "claude.ai",
		Timestamp: "2026-07-19T12:34:56Z", Tenant: first.TenantID,
		DeviceID: first.DeviceID, Verdict: "allow",
	}
	blocked := smokePolicyEvent(t, first, payload, "block", "release-smoke-block")
	accepted := postSmokeSensorBatch(t, gateway, first.AccessToken, discovery, blocked)
	if accepted.Code != http.StatusOK {
		t.Fatalf("valid sensor batch = %d %s", accepted.Code, accepted.Body.String())
	}
	var acknowledgement struct {
		SchemaVersion int `json:"schema_version"`
		Accepted      int `json:"accepted"`
		Rejected      int `json:"rejected"`
	}
	if err := json.NewDecoder(accepted.Body).Decode(&acknowledgement); err != nil {
		t.Fatal(err)
	}
	if acknowledgement.SchemaVersion != 2 || acknowledgement.Accepted != 2 || acknowledgement.Rejected != 0 {
		t.Fatalf("valid sensor acknowledgement = %+v", acknowledgement)
	}
	if retry := postSmokeSensorBatch(t, gateway, first.AccessToken, discovery, blocked); retry.Code != http.StatusOK {
		t.Fatalf("idempotent sensor retry = %d %s", retry.Code, retry.Body.String())
	}

	newDiscovery := discovery
	newDiscovery.ID = uuid.NewString()
	tampered := blocked
	tampered.ID = uuid.NewString()
	tampered.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), blocked.RuleOutcomes...)
	tampered.RuleOutcomes[0].EffectiveAction = "monitor"
	tampered.RuleOutcomes[0].Outcome = "monitor"
	partial := postSmokeSensorBatch(t, gateway, first.AccessToken, newDiscovery, tampered)
	if partial.Code != http.StatusUnprocessableEntity {
		t.Fatalf("partially invalid sensor batch = %d %s", partial.Code, partial.Body.String())
	}
	if err := json.NewDecoder(partial.Body).Decode(&acknowledgement); err != nil {
		t.Fatal(err)
	}
	if acknowledgement.Accepted != 0 || acknowledgement.Rejected != 2 {
		t.Fatalf("atomic rejection acknowledgement = %+v", acknowledgement)
	}

	wrongDevice := discovery
	wrongDevice.ID = uuid.NewString()
	wrongDevice.DeviceID = second.DeviceID
	if response := postSmokeSensorBatch(t, gateway, first.AccessToken, wrongDevice); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("cross-device sensor event = %d %s", response.Code, response.Body.String())
	}
	tamperedProof := blocked
	tamperedProof.ID = uuid.NewString()
	proof := *blocked.EvidenceProof
	proof.Signature = strings.Repeat("A", 86)
	tamperedProof.EvidenceProof = &proof
	if response := postSmokeSensorBatch(t, gateway, first.AccessToken, tamperedProof); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered sensor proof = %d %s", response.Code, response.Body.String())
	}
	missingContext := blocked
	missingContext.ID = uuid.NewString()
	missingContext.Version = ""
	if response := postSmokeSensorBatch(t, gateway, first.AccessToken, missingContext); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("partial block Activity context = %d %s", response.Code, response.Body.String())
	}
	discoveryWithContext := discovery
	discoveryWithContext.ID = uuid.NewString()
	discoveryWithContext.Host = discovery.Domain
	discoveryWithContext.Path = "/extension-e2e/profile/discovery"
	discoveryWithContext.StatusCode = http.StatusForbidden
	discoveryWithContext.Version = "0.2.0"
	if response := postSmokeSensorBatch(t, gateway, first.AccessToken, discoveryWithContext); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("discovery Activity context = %d %s", response.Code, response.Body.String())
	}
	conflictingRetry := discovery
	conflictingRetry.Domain = "chatgpt.com"
	if response := postSmokeSensorBatch(t, gateway, first.AccessToken, conflictingRetry); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("conflicting sensor event replay = %d %s", response.Code, response.Body.String())
	}
	secondDiscovery := discovery
	secondDiscovery.ID = uuid.NewString()
	secondDiscovery.DeviceID = second.DeviceID
	if response := postSmokeSensorBatch(t, gateway, second.AccessToken, secondDiscovery); response.Code != http.StatusOK {
		t.Fatalf("second device sensor event = %d %s", response.Code, response.Body.String())
	}

	report := smokeJSONRequest(t, gateway, http.MethodGet, "/report", nil, "")
	var result struct {
		Events   []smokeSensorEvent     `json:"sensor_events"`
		Counters smokeExtensionCounters `json:"extension_counters"`
	}
	if err := json.NewDecoder(report.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.Events) != 3 || result.Events[0].ID != discovery.ID || result.Events[1].ID != blocked.ID ||
		result.Events[1].EvidenceProof == nil || result.Events[1].EvidenceProof.Signature != payload.EvidenceProof.Signature ||
		result.Events[1].Host != "claude.ai" || result.Events[1].Path != "/extension-e2e/profile/custom-block" ||
		result.Events[1].StatusCode != http.StatusForbidden || result.Events[1].Version != "0.2.0" ||
		len(result.Events[1].RuleOutcomes) != 1 || result.Events[1].RuleOutcomes[0].RuleID != "release-smoke-block" ||
		result.Counters.EventBatchesAccepted != 3 || result.Counters.EventBatchesRejected != 6 {
		t.Fatalf("sensor report/counters = events=%+v counters=%+v", result.Events, result.Counters)
	}
}

func TestSmokeGatewayAcceptsApplicationOnlyBlockWithExactActivityContext(t *testing.T) {
	gateway := newSmokeGateway("", "")
	credentials := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-app-block")
	request := httptest.NewRequest(http.MethodPost, "/test/policy-phase", bytes.NewReader(mustSmokeJSON(t, smokePolicyPhaseRequest{
		AppID: credentials.AppID, DeviceID: credentials.DeviceID, Phase: "denylist",
	})))
	request.RemoteAddr = "127.0.0.1:41234"
	request.Header.Set("Authorization", "Bearer "+credentials.AccessToken)
	phaseResponse := httptest.NewRecorder()
	gateway.ServeHTTP(phaseResponse, request)
	if phaseResponse.Code != http.StatusOK {
		t.Fatalf("set denylist phase = %d %s", phaseResponse.Code, phaseResponse.Body.String())
	}

	_, _, payload, _ := fetchSmokeSensorBundle(t, gateway, credentials, "")
	blocked := smokePolicyEvent(t, credentials, payload, "block")
	blocked.Path = "/extension-e2e/profile/phase-denylist"
	response := postSmokeSensorBatch(t, gateway, credentials.AccessToken, blocked)
	if response.Code != http.StatusOK {
		t.Fatalf("application-only block sensor event = %d %s", response.Code, response.Body.String())
	}

	report := smokeJSONRequest(t, gateway, http.MethodGet, "/report", nil, "")
	var result struct {
		Events []smokeSensorEvent `json:"sensor_events"`
	}
	if err := json.NewDecoder(report.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.Events) != 1 || result.Events[0].ID != blocked.ID || result.Events[0].Type != "block" ||
		result.Events[0].ApplicationDisposition != applicationpolicy.DispositionBlock ||
		len(result.Events[0].RuleIDs) != 0 || len(result.Events[0].RuleOutcomes) != 0 ||
		result.Events[0].Host != "claude.ai" || result.Events[0].Path != blocked.Path ||
		result.Events[0].StatusCode != http.StatusForbidden || result.Events[0].Version != "0.2.0" {
		t.Fatalf("application-only block report = %+v", result.Events)
	}
}

func TestSmokeGatewayExtensionAllowUsageRequiresExactApplicationEvidence(t *testing.T) {
	gateway := newSmokeGateway("", "")
	credentials := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-allow")
	request := httptest.NewRequest(http.MethodPost, "/test/policy-phase", bytes.NewReader(mustSmokeJSON(t, smokePolicyPhaseRequest{
		AppID: credentials.AppID, DeviceID: credentials.DeviceID, Phase: "allowlist",
	})))
	request.RemoteAddr = "127.0.0.1:41234"
	request.Header.Set("Authorization", "Bearer "+credentials.AccessToken)
	response := httptest.NewRecorder()
	gateway.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("allowlist phase = %d %s", response.Code, response.Body.String())
	}
	_, _, payload, _ := fetchSmokeSensorBundle(t, gateway, credentials, "")
	decision, err := applicationpolicy.Evaluate(payload.ApplicationPolicy, "claude.ai")
	if err != nil || decision.Disposition != applicationpolicy.DispositionAllow {
		t.Fatalf("allowlist decision = %+v err=%v", decision, err)
	}
	event := smokeUsageEvent{
		UsageSchemaVersion: smokeUsageSchemaVersion, RequestID: uuid.NewString(),
		DeviceID: credentials.DeviceID, AppID: credentials.AppID, Source: smokeExtensionUsageSource, Version: "0.2.0",
		Host: "claude.ai", Provider: "claude.ai", Model: "claude-smoke", Path: "/v1/chat/completions",
		StatusCode: http.StatusOK, InputTokens: 3, OutputTokens: 2, TotalTokens: 5, Verdict: "allow",
		PolicyVersion: payload.PolicyVersion, BundleVersion: payload.BundleVersion, EvidenceProof: payload.EvidenceProof,
		ApplicationPolicyVersion: payload.ApplicationPolicy.Version,
		ApplicationID:            decision.ServiceID, ApplicationIntent: decision.Intent,
		ApplicationDisposition: decision.Disposition, ApplicationReason: decision.ReasonCode,
	}
	post := func(value smokeUsageEvent) *httptest.ResponseRecorder {
		return smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", value, credentials.AccessToken)
	}
	if response := post(event); response.Code != http.StatusOK {
		t.Fatalf("valid allowlisted extension usage = %d %s", response.Code, response.Body.String())
	}
	for name, mutate := range map[string]func(*smokeUsageEvent){
		"policy version": func(e *smokeUsageEvent) { e.ApplicationPolicyVersion = "forged" },
		"application":    func(e *smokeUsageEvent) { e.ApplicationID = "chatgpt" },
		"intent":         func(e *smokeUsageEvent) { e.ApplicationIntent = applicationpolicy.IntentBlock },
		"disposition":    func(e *smokeUsageEvent) { e.ApplicationDisposition = applicationpolicy.DispositionMonitor },
		"reason":         func(e *smokeUsageEvent) { e.ApplicationReason = "application_monitor_only" },
		"missing evidence": func(e *smokeUsageEvent) {
			e.ApplicationPolicyVersion, e.ApplicationID, e.ApplicationIntent = "", "", ""
			e.ApplicationDisposition, e.ApplicationReason = "", ""
		},
		"false marker": func(e *smokeUsageEvent) { e.MatchedRules = []string{"application-policy"} },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := event
			invalid.RequestID = uuid.NewString()
			mutate(&invalid)
			if response := post(invalid); response.Code != http.StatusUnprocessableEntity {
				t.Fatalf("forged allowlisted usage = %d %s", response.Code, response.Body.String())
			}
		})
	}
	var report struct {
		Usage []smokeUsageEvent `json:"usage_events"`
	}
	if err := json.NewDecoder(smokeJSONRequest(t, gateway, http.MethodGet, "/report", nil, "").Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	if len(report.Usage) != 1 || report.Usage[0].RequestID != event.RequestID || report.Usage[0].TotalTokens != 5 {
		t.Fatalf("allowlisted usage was not retained exactly once: %+v", report.Usage)
	}
}

func TestSmokeGatewayExtensionUsageRequiresSchemaTwoDeviceAndExactSensorEvidence(t *testing.T) {
	gateway := newSmokeGateway("9.9.9-native", "native-build")
	credentials := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-a")
	_, _, payload, _ := fetchSmokeSensorBundle(t, gateway, credentials, "")
	decision, err := applicationpolicy.Evaluate(payload.ApplicationPolicy, "claude.ai")
	if err != nil {
		t.Fatal(err)
	}
	event := smokeUsageEvent{
		UsageSchemaVersion: smokeUsageSchemaVersion, RequestID: uuid.NewString(),
		DeviceID: credentials.DeviceID, Hostname: "browser-extension", Username: "tester@example.invalid",
		AppID: credentials.AppID, Source: "extension", Version: "0.2.0",
		Provider: "claude.ai", Model: "claude-smoke", Host: "claude.ai", Path: "/v1/messages",
		StatusCode: http.StatusForbidden, DurationMS: 12, InputTokens: 10, OutputTokens: 0, TotalTokens: 10,
		UserPrompt: "secret prompt must not enter report", AIResponse: "secret response must not enter report",
		Verdict: "block", Detection: "custom_rule",
		MatchedRules:  []string{"application-policy", "release-smoke-block"},
		PolicyVersion: payload.PolicyVersion, BundleVersion: payload.BundleVersion,
		ApplicationPolicyVersion: payload.ApplicationPolicy.Version,
		ApplicationID:            decision.ServiceID,
		ApplicationIntent:        decision.Intent,
		ApplicationDisposition:   decision.Disposition,
		ApplicationReason:        decision.ReasonCode,
		EvidenceProof:            payload.EvidenceProof,
		RuleOutcomes:             []smokeUsageRuleOutcome{smokeOutcomeFor(t, payload, "release-smoke-block")},
	}
	postUsage := func(value smokeUsageEvent, token string) *httptest.ResponseRecorder {
		t.Helper()
		return smokeJSONRequest(t, gateway, http.MethodPost, "/api/client/usage", value, token)
	}
	if response := postUsage(event, credentials.AccessToken); response.Code != http.StatusOK {
		t.Fatalf("valid extension usage = %d %s", response.Code, response.Body.String())
	}
	tampered := event
	tampered.RequestID = uuid.NewString()
	tampered.BundleVersion = "sb_00000000000000000000000000000000"
	if response := postUsage(tampered, credentials.AccessToken); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered extension usage bundle = %d %s", response.Code, response.Body.String())
	}
	tampered = event
	tampered.RequestID = uuid.NewString()
	tampered.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
	tampered.RuleOutcomes[0].OverrideApplied = true
	if response := postUsage(tampered, credentials.AccessToken); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("tampered extension usage outcome = %d %s", response.Code, response.Body.String())
	}
	tampered = event
	tampered.RequestID = uuid.NewString()
	tampered.UsageSchemaVersion = 0
	if response := postUsage(tampered, credentials.AccessToken); response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("legacy extension usage schema = %d %s", response.Code, response.Body.String())
	}
	other := enrollSmokeExtension(t, gateway, "smoke-new-app", "ext-device-b")
	tampered = event
	tampered.RequestID = uuid.NewString()
	tampered.DeviceID = other.DeviceID
	if response := postUsage(tampered, credentials.AccessToken); response.Code != http.StatusUnauthorized {
		t.Fatalf("cross-device extension usage = %d %s", response.Code, response.Body.String())
	}
	if response := postUsage(event, smokeAccessToken(credentials.TenantID)); response.Code != http.StatusUnauthorized {
		t.Fatalf("desktop bearer accepted extension usage = %d %s", response.Code, response.Body.String())
	}

	report := smokeJSONRequest(t, gateway, http.MethodGet, "/report", nil, "")
	reportBody := report.Body.String()
	if strings.Contains(reportBody, "secret prompt") || strings.Contains(reportBody, "secret response") ||
		strings.Contains(reportBody, credentials.AccessToken) || strings.Contains(reportBody, credentials.RefreshToken) {
		t.Fatalf("usage report was not sanitized: %s", reportBody)
	}
	var result struct {
		UsageEvents []smokeUsageEvent      `json:"usage_events"`
		Counters    smokeExtensionCounters `json:"extension_counters"`
	}
	if err := json.Unmarshal([]byte(reportBody), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.UsageEvents) != 1 || result.UsageEvents[0].Source != "extension" ||
		result.UsageEvents[0].DeviceID != credentials.DeviceID || result.UsageEvents[0].PolicyVersion != payload.PolicyVersion ||
		result.UsageEvents[0].ApplicationDisposition != applicationpolicy.DispositionMonitor ||
		len(result.UsageEvents[0].RuleOutcomes) != 1 || result.Counters.UsageEventsAccepted != 1 {
		t.Fatalf("extension usage report/counters = events=%+v counters=%+v", result.UsageEvents, result.Counters)
	}
}
