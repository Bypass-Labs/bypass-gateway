package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/policy"
	"github.com/google/uuid"
)

type clientUsageAuditStore struct {
	mu      sync.Mutex
	records []audit.Record
}

func (s *clientUsageAuditStore) InsertBatch(_ context.Context, records []audit.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, records...)
	return nil
}

func (s *clientUsageAuditStore) LastHash(context.Context, string) ([]byte, error) {
	return nil, nil
}

func (s *clientUsageAuditStore) Records() []audit.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]audit.Record(nil), s.records...)
}

func newClientUsageAuthTestServer(t *testing.T) (*demoServer, *OrgRecord) {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	reg := NewOrgRegistry()
	rec := &OrgRecord{
		TenantID:    "tenant-a",
		AppID:       "app-a",
		AdminEmail:  "admin@example.com",
		SSOProvider: "none",
		CreatedAt:   time.Now(),
		Groups:      []OrgGroup{{ID: "admin"}, {ID: "finance-privileged"}},
	}
	if err := reg.Create(rec); err != nil {
		t.Fatal(err)
	}
	return &demoServer{rt: &demoRuntime{
		orgRegistry:  reg,
		orgSigner:    signer,
		refreshStore: NewRefreshStore(),
		fleetStore:   NewFleetStore(),
		roleMgr:      &roleManager{roles: defaultTenantRoles()},
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}, rec
}

func TestClientUsageRequiresBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	body := `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.handleClientUsage(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestClientUsageRejectsWrongTenantBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.SignDevice("user@example.com", "tenant-b", []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.handleClientUsage(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

func TestClientUsageAcceptsTenantBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	var response struct {
		RequestID      string `json:"request_id"`
		AuditPersisted bool   `json:"audit_persisted"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(response.RequestID); err != nil || response.AuditPersisted {
		t.Fatalf("response persistence metadata = %+v, parse error=%v", response, err)
	}
	events := s.rt.fleetStore.RecentActivity(rec.TenantID, 10)
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
}

func TestClientUsageIsIdempotentAndRejectsRequestIDConflict(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	const requestID = "de305d54-75b4-431b-adb2-eb6b9e546014"
	body := `{"request_id":"` + requestID + `","app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200,"input_tokens":7}`
	post := func(payload string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		res := httptest.NewRecorder()
		s.handleClientUsage(res, req)
		return res
	}
	if res := post(body); res.Code != http.StatusOK {
		t.Fatalf("first status = %d: %s", res.Code, res.Body.String())
	}
	if res := post(body); res.Code != http.StatusOK {
		t.Fatalf("retry status = %d: %s", res.Code, res.Body.String())
	}
	if events := s.rt.fleetStore.RecentActivity(rec.TenantID, 10); len(events) != 1 {
		t.Fatalf("events after retry = %d, want 1", len(events))
	}
	devices := s.rt.fleetStore.Devices(rec.TenantID)
	if len(devices) != 1 || devices[0].TotalRequests != 1 || devices[0].TotalTokensIn != 7 {
		t.Fatalf("device counters after retry = %+v", devices)
	}

	conflict := strings.Replace(body, `"input_tokens":7`, `"input_tokens":8`, 1)
	if res := post(conflict); res.Code != http.StatusConflict {
		t.Fatalf("conflict status = %d, want 409: %s", res.Code, res.Body.String())
	}
	devices = s.rt.fleetStore.Devices(rec.TenantID)
	if devices[0].TotalRequests != 1 || devices[0].TotalTokensIn != 7 {
		t.Fatalf("conflicting retry changed counters: %+v", devices[0])
	}
}

func TestClientUsageDurablyCommitsUnverifiedAuditObservation(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	store := &clientUsageAuditStore{}
	writer := audit.NewWriter(store, audit.WriterConfig{FlushSize: 1, FlushInterval: time.Millisecond})
	writer.Start()
	t.Cleanup(func() {
		if err := writer.Stop(); err != nil {
			t.Errorf("stop writer: %v", err)
		}
	})
	s.rt.auditWriter = writer
	s.rt.auditHMACKey = bytes.Repeat([]byte{0x5a}, 32)
	const requestID = "c56a4180-65aa-42ec-a945-5fd21dec0538"
	body := `{"request_id":"` + requestID + `","app_id":"app-a","device_id":"device-123","username":"self-reported@example.com","provider":"OpenAI","model":"gpt-test","host":"api.openai.com","path":"/v1/chat/completions","status_code":403,"duration_ms":17,"verdict":"block","matched_rules":["self-reported-rule"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", res.Code, res.Body.String())
	}
	var response struct {
		AuditPersisted bool `json:"audit_persisted"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil || !response.AuditPersisted {
		t.Fatalf("audit response = %+v, err=%v", response, err)
	}
	records := store.Records()
	if len(records) != 1 {
		t.Fatalf("audit records = %d, want 1", len(records))
	}
	got := records[0]
	if got.SessionID != requestID || got.Verdict != "observe" || got.DetectionVerdict != "unverified" ||
		got.VerdictSource != "client_unverified" || got.Role != "device" || len(got.DetectionRulesMatched) != 0 {
		t.Fatalf("audit trust labels = %+v", got)
	}
	wantIdentity := demoAuditPseudonym(s.rt.auditHMACKey, rec.TenantID, "identity", "device-123")
	if !bytes.Equal(got.IdentityHMAC, wantIdentity) {
		t.Fatal("audit identity did not use the authenticated device id")
	}
}

func TestClientUsageFailsClosedWhenAuditWriterIsUnavailable(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	writer := audit.NewWriter(&clientUsageAuditStore{}, audit.WriterConfig{})
	writer.Start()
	if err := writer.Stop(); err != nil {
		t.Fatal(err)
	}
	s.rt.auditWriter = writer
	s.rt.auditHMACKey = bytes.Repeat([]byte{0x6b}, 32)
	body := `{"request_id":"4f1b975a-90a7-4d6f-a7d1-fd12de8b8954","app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","status_code":200}`
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", res.Code, res.Body.String())
	}
	if events := s.rt.fleetStore.RecentActivity(rec.TenantID, 10); len(events) != 0 {
		t.Fatalf("fleet mutated after audit failure: %+v", events)
	}
}

func TestClientUsageRejectsMalformedAndOversizedPayloads(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		body string
		want int
	}{
		{name: "invalid request id", body: `{"request_id":"not-a-uuid","app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com"}`, want: http.StatusBadRequest},
		{name: "unknown field", body: `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","typo":true}`, want: http.StatusBadRequest},
		{name: "trailing json", body: `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com"}{}`, want: http.StatusBadRequest},
		{name: "invalid host", body: `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"https://api.openai.com"}`, want: http.StatusBadRequest},
		{name: "oversized", body: `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","user_prompt":"` + strings.Repeat("x", maxClientUsageBodyBytes) + `"}`, want: http.StatusRequestEntityTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			s.handleClientUsage(res, req)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", res.Code, tc.want, res.Body.String())
			}
		})
	}
}

func TestClientUsageRejectsCrossDeviceBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"device"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"app_id":"app-a","device_id":"device-456","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
	}
	if events := s.rt.fleetStore.RecentActivity(rec.TenantID, 10); len(events) != 0 {
		t.Fatalf("cross-device telemetry was recorded: %+v", events)
	}
}

func TestClientEnrollRateLimitsAppIDGuessing(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	s.rt.enrollLimiter = newIPRateLimiter(1, time.Now)
	body := `{"app_id":"wrong-app","device_id":"device-123","device":{"hostname":"h","os":"linux","username":"u"}}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.10:12345"
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("first status = %d, want %d", res.Code, http.StatusUnauthorized)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.10:12345"
	res = httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want %d body=%s", res.Code, http.StatusTooManyRequests, res.Body.String())
	}
}

func TestClientEnrollIssuesOnlyOpaqueLeastPrivilegeDeviceIdentity(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	body := `{"app_id":"app-a","device_id":"device-123","device":{"hostname":"laptop","username":"admin","upn":"victim@example.com"}}`
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", res.Code, res.Body.String())
	}
	var response struct {
		AuthToken string `json:"auth_token"`
		Email     string `json:"email"`
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	claims, err := s.rt.orgSigner.VerifyJWT(response.AuthToken)
	if err != nil {
		t.Fatal(err)
	}
	wantSubject := deviceSubject(rec.TenantID, "device-123")
	if claims["sub"] != wantSubject || response.Email != wantSubject {
		t.Fatalf("device subject mismatch: claims=%v response=%q want=%q", claims["sub"], response.Email, wantSubject)
	}
	if claims["sub"] == "victim@example.com" {
		t.Fatal("self-reported UPN became authenticated identity")
	}
	if claims["device_id"] != "device-123" || claims["token_use"] != tokenUseAccess {
		t.Fatalf("device token scope mismatch: device_id=%v token_use=%v", claims["device_id"], claims["token_use"])
	}
	roles := claimRoles(claims["roles"])
	if len(roles) != 1 || roles[0] != "device" {
		t.Fatalf("enrollment roles = %v, want only device", roles)
	}
	devices := s.rt.fleetStore.Devices(rec.TenantID)
	if len(devices) != 1 || devices[0].Email != "" {
		t.Fatalf("unverified email was persisted: %+v", devices)
	}
}

func TestClientEnrollRequiresStableDeviceID(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"app_id":"app-a","device":{"hostname":"laptop"}}`,
	))
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", res.Code, res.Body.String())
	}
}

func TestClientRefreshRejectsCrossDeviceWithoutConsumingToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	enrollReq := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-123","device":{"hostname":"laptop"}}`,
	))
	enrollRes := httptest.NewRecorder()
	s.handleClientEnroll(enrollRes, enrollReq)
	if enrollRes.Code != http.StatusOK {
		t.Fatalf("enroll status = %d: %s", enrollRes.Code, enrollRes.Body.String())
	}
	var enrolled struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(enrollRes.Body).Decode(&enrolled); err != nil {
		t.Fatal(err)
	}

	wrongReq := httptest.NewRequest(http.MethodPost, "/api/client/refresh", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-456","refresh_token":"`+enrolled.RefreshToken+`"}`,
	))
	wrongRes := httptest.NewRecorder()
	s.handleClientRefresh(wrongRes, wrongReq)
	if wrongRes.Code != http.StatusUnauthorized {
		t.Fatalf("cross-device status = %d, want %d: %s", wrongRes.Code, http.StatusUnauthorized, wrongRes.Body.String())
	}

	rightReq := httptest.NewRequest(http.MethodPost, "/api/client/refresh", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-123","refresh_token":"`+enrolled.RefreshToken+`"}`,
	))
	rightRes := httptest.NewRecorder()
	s.handleClientRefresh(rightRes, rightReq)
	if rightRes.Code != http.StatusOK {
		t.Fatalf("right-device status = %d, want %d: %s", rightRes.Code, http.StatusOK, rightRes.Body.String())
	}
	var rotated struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(rightRes.Body).Decode(&rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken == "" || rotated.RefreshToken == enrolled.RefreshToken {
		t.Fatal("refresh did not return a distinct replacement token")
	}

	replayReq := httptest.NewRequest(http.MethodPost, "/api/client/refresh", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-123","refresh_token":"`+enrolled.RefreshToken+`"}`,
	))
	replayRes := httptest.NewRecorder()
	s.handleClientRefresh(replayRes, replayReq)
	if replayRes.Code != http.StatusUnauthorized {
		t.Fatalf("replay status = %d, want %d: %s", replayRes.Code, http.StatusUnauthorized, replayRes.Body.String())
	}

	replacementReq := httptest.NewRequest(http.MethodPost, "/api/client/refresh", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-123","refresh_token":"`+rotated.RefreshToken+`"}`,
	))
	replacementRes := httptest.NewRecorder()
	s.handleClientRefresh(replacementRes, replacementReq)
	if replacementRes.Code != http.StatusUnauthorized {
		t.Fatalf("revoked replacement status = %d, want %d: %s", replacementRes.Code, http.StatusUnauthorized, replacementRes.Body.String())
	}
}

func TestClientPoliciesRequiresBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a&device_id=device-123", nil)
	res := httptest.NewRecorder()
	s.handleClientPolicies(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientPoliciesRejectsWrongTenantBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.SignDevice("user@example.com", "tenant-b", []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a&device_id=device-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientPolicies(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestClientPoliciesAcceptsTenantBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/client/policies?app_id=app-a&device_id=device-123", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientPolicies(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
}

func TestSensorBundleRequiresBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id=app-a", nil)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestSensorBundleRejectsWrongTenantBearerToken(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	token, err := s.rt.orgSigner.Sign("user@example.com", "tenant-b", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id=app-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", res.Code, http.StatusUnauthorized)
	}
}

func TestSensorBundleAcceptsTenantBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	s.rt.roleMgr = &roleManager{
		roles: []policy.Role{{Name: "global-role-must-not-leak"}},
		tenantRoles: map[string][]policy.Role{
			rec.TenantID: {{Name: "tenant-browser-role", Sensitive: true, When: "department == engineering"}},
		},
	}
	token, err := s.rt.orgSigner.Sign("user@example.com", rec.TenantID, []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id=app-a", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	var bundle sensorBundleResp
	if err := json.NewDecoder(res.Body).Decode(&bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.AppID != "app-a" {
		t.Fatalf("bundle App ID = %q, want app-a", bundle.AppID)
	}
	if bundle.KeyID == "" || bundle.KeyID != s.rt.orgSigner.KeyID() {
		t.Fatalf("bundle key ID = %q, want %q", bundle.KeyID, s.rt.orgSigner.KeyID())
	}
	legacyRules, err := base64.StdEncoding.DecodeString(bundle.LegacyRules)
	if err != nil || !strings.Contains(string(legacyRules), "action: block") ||
		!strings.Contains(string(legacyRules), "pattern: '.+'") {
		t.Fatalf("legacy bundle guard is not fail-closed: %q (err=%v)", legacyRules, err)
	}
	payloadBytes, err := base64.StdEncoding.DecodeString(bundle.SignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.StdEncoding.DecodeString(bundle.Signature)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payloadBytes)
	jwks := s.rt.orgSigner.JWKS()
	keys, ok := jwks["keys"].([]map[string]any)
	if !ok || len(keys) != 1 || keys[0]["kid"] != bundle.KeyID || keys[0]["kty"] != "OKP" ||
		keys[0]["crv"] != "Ed25519" || keys[0]["alg"] != "EdDSA" {
		t.Fatalf("published JWKS does not contain the bundle key: %+v", jwks)
	}
	publicKeyX, ok := keys[0]["x"].(string)
	if !ok {
		t.Fatalf("published JWKS key is missing x: %+v", keys[0])
	}
	publicKeyBytes, err := base64.RawURLEncoding.DecodeString(publicKeyX)
	if err != nil {
		t.Fatal(err)
	}
	publishedKey := ed25519.PublicKey(publicKeyBytes)
	if !ed25519.Verify(publishedKey, digest[:], signature) {
		t.Fatal("bundle signature did not verify against the published signing key")
	}
	tampered := append([]byte(nil), payloadBytes...)
	tampered[len(tampered)-1] ^= 1
	tamperedDigest := sha256.Sum256(tampered)
	if ed25519.Verify(publishedKey, tamperedDigest[:], signature) {
		t.Fatal("bundle signature accepted tampered payload bytes")
	}
	var payload sensorBundlePayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.AppID != bundle.AppID || payload.Version != bundle.Version {
		t.Fatalf("outer bundle fields do not match signed payload: outer=%+v payload=%+v", bundle, payload)
	}
	if len(payload.CompiledRules.Regex) == 0 || len(payload.CompiledRules.Combos) == 0 {
		t.Fatalf("compiled rule bundle is incomplete: %+v", payload.CompiledRules)
	}
	if len(payload.Roles) != 1 || payload.Roles[0].Name != "tenant-browser-role" || !payload.Roles[0].Sensitive {
		t.Fatalf("bundle roles are not tenant-scoped: %+v", payload.Roles)
	}
	goConfusables := normalizer.Confusables()
	if !payload.Normalizer.Lowercase || len(payload.Normalizer.Confusables) != len(goConfusables) {
		t.Fatalf("bundle normalizer is incomplete: lowercase=%v mappings=%d want=%d",
			payload.Normalizer.Lowercase, len(payload.Normalizer.Confusables), len(goConfusables))
	}
	for source, replacement := range goConfusables {
		if got := payload.Normalizer.Confusables[string(source)]; got != replacement {
			t.Fatalf("bundle confusable %U = %q, want %q", source, got, replacement)
		}
	}
	actions := make(map[string]string, len(payload.CompiledRules.Regex))
	for _, rule := range payload.CompiledRules.Regex {
		actions[rule.ID] = rule.Action
	}
	if actions["R-EN-PI-001"] != "block" {
		t.Fatalf("fail-closed rule action = %q, want block", actions["R-EN-PI-001"])
	}
	if actions["R-EN-PE-001"] != "flag" {
		t.Fatalf("non-fail-closed rule action = %q, want flag", actions["R-EN-PE-001"])
	}
	if payload.CompiledRules.Combos[0].ID != "R-EN-COMBO-001" {
		t.Fatalf("first compiled combo = %+v", payload.CompiledRules.Combos[0])
	}
}
