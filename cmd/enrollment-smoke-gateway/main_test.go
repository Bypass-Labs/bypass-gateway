package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
