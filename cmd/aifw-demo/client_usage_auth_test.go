package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/controlplane"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/policy"
	"github.com/google/uuid"
)

type clientUsageAuditStore struct {
	mu      sync.Mutex
	records []audit.Record
}

type stagedCancelContext struct {
	mu       sync.Mutex
	checks   int
	cancelAt int
	done     chan struct{}
}

func (c *stagedCancelContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *stagedCancelContext) Done() <-chan struct{}       { return c.done }
func (c *stagedCancelContext) Value(any) any               { return nil }
func (c *stagedCancelContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.checks++
	if c.checks < c.cancelAt {
		return nil
	}
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	return context.Canceled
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
		TenantID:        "tenant-a",
		AppID:           "app-a",
		AdminEmail:      "admin@example.com",
		AdminAuthSource: authSourceBuiltin,
		SSOProvider:     "none",
		CreatedAt:       time.Now(),
		Groups:          []OrgGroup{{ID: "admin"}, {ID: "finance-privileged"}},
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
		policyStore:  NewPolicyLifecycleStore(),
		toolsStore:   NewToolsStore(),
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}, rec
}

func performTenantPolicyRequest(
	t *testing.T,
	server *demoServer,
	tenantID, method, path string,
	body any,
	key string,
	roles ...string,
) *httptest.ResponseRecorder {
	t.Helper()
	var encoded []byte
	if body != nil {
		var err error
		encoded, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(encoded))
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if len(roles) == 0 {
		roles = []string{"admin"}
	}
	principal := controlplane.Principal{
		Subject: "admin@example.com",
		Roles:   roles,
		Tenants: []string{tenantID},
	}
	req = req.WithContext(controlplane.WithPrincipal(req.Context(), principal))
	res := httptest.NewRecorder()
	server.handleAdminPolicyManagement(res, req)
	return res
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
	body := `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200,"user_prompt":"show quarterly risk","ai_response":"Here is the risk summary"}`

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
	if events[0].Source != "unknown" {
		t.Fatalf("missing source was attributed as %q, want unknown", events[0].Source)
	}
	if events[0].UserPrompt != "show quarterly risk" || events[0].AIResponse != "Here is the risk summary" {
		t.Fatalf("conversation content was not retained by default: %+v", events[0])
	}
}

func TestClientUsageSupportsExplicitConversationContentOptOut(t *testing.T) {
	t.Setenv("AIFW_DEMO_CAPTURE_CONTENT", "0")
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	body := `{"app_id":"app-a","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","status_code":200,"user_prompt":"private prompt","ai_response":"private response"}`
	req := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleClientUsage(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	events := s.rt.fleetStore.RecentActivity(rec.TenantID, 10)
	if len(events) != 1 || events[0].UserPrompt != "" || events[0].AIResponse != "" {
		t.Fatalf("explicit content opt-out retained conversation content: %+v", events)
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

func TestClientEnrollAcceptsCurrentWCFClientDevicePayload(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	body := `{
		"app_id":"app-a",
		"device_id":"device-123",
		"device":{
			"hostname":"windows-laptop",
			"os":"windows",
			"os_version":"10.0.26100",
			"arch":"amd64",
			"username":"EXAMPLE\\alice",
			"domain":"EXAMPLE",
			"entra_joined":true,
			"upn":"alice@example.com",
			"future_diagnostic":{"supported":true}
		}
	}`

	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)

	if res.Code != http.StatusOK {
		t.Fatalf("current WCF Client payload status = %d, want %d: %s", res.Code, http.StatusOK, res.Body.String())
	}
	if strings.Contains(res.Body.String(), "correlation_id") {
		t.Fatalf("successful enrollment added a field rejected by older strict clients: %s", res.Body.String())
	}
	if parsed, err := uuid.Parse(res.Header().Get("X-Correlation-ID")); err != nil || parsed == uuid.Nil {
		t.Fatalf("successful enrollment correlation header is invalid: %q (%v)", res.Header().Get("X-Correlation-ID"), err)
	}
	if devices := s.rt.fleetStore.Devices("tenant-a"); len(devices) != 1 || devices[0].OS != "windows" {
		t.Fatalf("enrolled devices = %+v, want one Windows device", devices)
	}
}

func TestClientEnrollmentRollsBackFleetRecordWhenRefreshIssuanceIsCanceled(t *testing.T) {
	fleetStore := NewFleetStore()
	refreshStore := NewRefreshStore()
	ctx := &stagedCancelContext{cancelAt: 3, done: make(chan struct{})}
	device := &FleetDevice{
		DeviceID: "device-rollback", Hostname: "partial-enrollment", OS: "windows",
		TenantID: "tenant-a", AppID: "app-a", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
		DeviceCredentialID: uuid.NewString(),
	}

	if _, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, device); !errors.Is(err, context.Canceled) {
		t.Fatalf("enrollment error = %v, want context cancellation", err)
	}
	if devices := fleetStore.Devices("tenant-a"); len(devices) != 0 {
		t.Fatalf("failed enrollment left active fleet devices: %+v", devices)
	}
	if len(refreshStore.entries) != 0 {
		t.Fatalf("failed enrollment stored %d refresh credentials", len(refreshStore.entries))
	}
}

func TestClientEnrollmentCancellationRestoresKnownVersion(t *testing.T) {
	fleetStore := NewFleetStore()
	refreshStore := NewRefreshStore()
	now := time.Now()
	if err := fleetStore.RegisterDevice(&FleetDevice{
		DeviceID: "device-version-rollback", Hostname: "known-good", OS: "linux",
		Version: "1.0.15", EnrollmentVersion: "1.0.15",
		TenantID: "tenant-a", AppID: "app-a", EnrolledAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := &stagedCancelContext{cancelAt: 3, done: make(chan struct{})}
	if _, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, &FleetDevice{
		DeviceID: "device-version-rollback", Hostname: "partial-update", OS: "linux",
		Version: "1.0.16", EnrollmentVersion: "1.0.16",
		TenantID: "tenant-a", AppID: "app-a", DeviceCredentialID: uuid.NewString(),
		EnrolledAt: now, LastSeenAt: now.Add(time.Minute),
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("enrollment error = %v, want context cancellation", err)
	}
	devices := fleetStore.Devices("tenant-a")
	if len(devices) != 1 || devices[0].Hostname != "known-good" || devices[0].Version != "1.0.15" || devices[0].EnrollmentVersion != "1.0.15" {
		t.Fatalf("failed enrollment did not restore prior fleet version provenance: %+v", devices)
	}
	if len(refreshStore.entries) != 0 {
		t.Fatalf("failed enrollment stored %d refresh credentials", len(refreshStore.entries))
	}
}

func TestClientEnrollmentRetryKeepsOneDeviceRefreshFamily(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	const body = `{"app_id":"app-a","device_id":"device-retry","device":{"hostname":"windows-laptop","os":"windows","arch":"amd64"}}`

	enroll := func() string {
		t.Helper()
		res := httptest.NewRecorder()
		s.handleClientEnroll(res, httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body)))
		if res.Code != http.StatusOK {
			t.Fatalf("enrollment status = %d: %s", res.Code, res.Body.String())
		}
		var response struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.NewDecoder(res.Body).Decode(&response); err != nil || response.RefreshToken == "" {
			t.Fatalf("decode enrollment response: token=%q err=%v", response.RefreshToken, err)
		}
		return response.RefreshToken
	}

	first := enroll()
	human, err := s.rt.refreshStore.Store(rec.AppID, "admin@example.com", rec.TenantID, "device-retry", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	firstEnrolledAt := s.rt.fleetStore.Devices(rec.TenantID)[0].EnrolledAt
	second := enroll()
	if first == second {
		t.Fatal("retry returned the same refresh credential")
	}
	devices := s.rt.fleetStore.Devices(rec.TenantID)
	if len(devices) != 1 || !devices[0].EnrolledAt.Equal(firstEnrolledAt) {
		t.Fatalf("retry duplicated or recreated fleet state: %+v", devices)
	}

	subject := deviceSubject(rec.TenantID, "device-retry")
	activeEnrollmentFamilies := 0
	for _, entry := range s.rt.refreshStore.entries {
		if refreshEntryBelongsToEnrollment(entry, rec.TenantID, "device-retry", subject) && entry.RevokedAt == nil && entry.ConsumedAt == nil {
			activeEnrollmentFamilies++
		}
	}
	if activeEnrollmentFamilies != 1 {
		t.Fatalf("active enrollment refresh families = %d, want 1", activeEnrollmentFamilies)
	}
	if _, _, err := s.rt.refreshStore.Rotate(context.Background(), first, rec.AppID, "device-retry"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("superseded enrollment token error = %v, want invalid token", err)
	}
	if _, _, err := s.rt.refreshStore.Rotate(context.Background(), human, rec.AppID, "device-retry"); err != nil {
		t.Fatalf("re-enrollment revoked the human device session: %v", err)
	}
	if _, _, err := s.rt.refreshStore.Rotate(context.Background(), second, rec.AppID, "device-retry"); err != nil {
		t.Fatalf("latest enrollment token was not active: %v", err)
	}
}

func TestRecoveryReenrollmentRotatesDeviceCredentialGeneration(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	const deviceID = "device-recovery-generation"
	firstCredentialID := uuid.NewString()
	firstDevice := &FleetDevice{
		DeviceID: deviceID, Hostname: "recovery-test", OS: "windows",
		TenantID: rec.TenantID, AppID: rec.AppID, DeviceCredentialID: firstCredentialID,
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}
	firstRefresh, err := registerClientEnrollmentContext(t.Context(), s.rt.fleetStore, s.rt.refreshStore, firstDevice)
	if err != nil {
		t.Fatal(err)
	}
	firstAccess, err := s.rt.orgSigner.SignDeviceWithCredential(
		deviceSubject(rec.TenantID, deviceID), rec.TenantID, []string{"device"}, deviceID, firstCredentialID,
	)
	if err != nil {
		t.Fatal(err)
	}
	authenticate := func(token string) error {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/client/policy", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		return s.authClientDevice(req, rec, deviceID)
	}
	if err := authenticate(firstAccess); err != nil {
		t.Fatalf("first enrollment access token was rejected: %v", err)
	}

	// Auth-source recovery marks only the affected active row as eligible for
	// one controlled re-enrollment. It is inactive until a fresh generation is
	// committed, so the pre-recovery token cannot cross the recovery boundary.
	s.rt.fleetStore.mu.Lock()
	stored := s.rt.fleetStore.devices[fleetDeviceKey(rec.TenantID, deviceID)]
	revokedAt := time.Now()
	stored.RevokedAt = &revokedAt
	stored.DeviceCredentialID = recoveryDeviceCredentialID
	s.rt.fleetStore.mu.Unlock()
	if err := authenticate(firstAccess); err == nil {
		t.Fatal("pre-recovery access token remained valid while the device was recovery-revoked")
	}

	secondCredentialID := uuid.NewString()
	secondDevice := cloneFleetDevice(firstDevice)
	secondDevice.AppID = "app-rotated"
	secondDevice.DeviceCredentialID = secondCredentialID
	secondDevice.LastSeenAt = time.Now()
	secondRefresh, err := registerClientEnrollmentContext(t.Context(), s.rt.fleetStore, s.rt.refreshStore, secondDevice)
	if err != nil {
		t.Fatalf("same stable device ID could not re-enroll after recovery: %v", err)
	}
	secondAccess, err := s.rt.orgSigner.SignDeviceWithCredential(
		deviceSubject(rec.TenantID, deviceID), rec.TenantID, []string{"device"}, deviceID, secondCredentialID,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticate(firstAccess); err == nil {
		t.Fatal("pre-recovery access token became valid after re-enrollment")
	}
	if err := authenticate(secondAccess); err != nil {
		t.Fatalf("new enrollment access token was rejected: %v", err)
	}
	if _, _, err := s.rt.refreshStore.Rotate(t.Context(), firstRefresh, rec.AppID, deviceID); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("pre-recovery refresh error = %v, want invalid token", err)
	}
	if _, _, err := s.rt.refreshStore.Rotate(t.Context(), secondRefresh, secondDevice.AppID, deviceID); err != nil {
		t.Fatalf("new enrollment refresh token was rejected: %v", err)
	}
}

func TestClientEnrollKeepsSecuritySensitiveTopLevelStrict(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-123","unexpected_credential":"value","device":{"hostname":"laptop"}}`,
	))
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)

	if res.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d: %s", res.Code, http.StatusBadRequest, res.Body.String())
	}
	if !strings.Contains(res.Body.String(), `"code":"invalid_request"`) {
		t.Fatalf("response did not return a structured invalid_request: %s", res.Body.String())
	}
}

func TestClientEnrollRejectsUnsupportedSchemaVersion(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"schema_version":2,"app_id":"app-a","device_id":"device-123","device":{"hostname":"laptop"}}`,
	))
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)

	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), `"code":"unsupported_client_version"`) ||
		!strings.Contains(res.Body.String(), `"schema_version":1`) ||
		!strings.Contains(res.Body.String(), `"supported_schema_versions":[1]`) {
		t.Fatalf("unsupported schema response = %d %s", res.Code, res.Body.String())
	}
}

func TestClientEnrollErrorsAreStructuredAndBackwardCompatible(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	const correlationID = "de305d54-75b4-431b-adb2-eb6b9e546014"
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"app_id":"missing-app","device_id":"device-123","device":{"hostname":"windows-laptop","os":"windows","arch":"amd64","username":"alice"}}`,
	))
	req.Header.Set("X-Correlation-ID", correlationID)
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)

	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d: %s", res.Code, http.StatusUnauthorized, res.Body.String())
	}
	body := append([]byte(nil), res.Body.Bytes()...)
	if strings.Contains(string(body), `"schema_version"`) || strings.Contains(string(body), `"gateway_version"`) {
		t.Fatalf("schema-zero response added fields that strict deployed clients reject: %s", body)
	}
	var response struct {
		OK            bool   `json:"ok"`
		Code          string `json:"code"`
		Message       string `json:"message"`
		Error         string `json:"error"`
		CorrelationID string `json:"correlation_id"`
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.OK || response.Code != "unknown_app_id" || response.Message != "invalid app_id" ||
		response.Error != "invalid app_id" || response.CorrelationID != correlationID ||
		res.Header().Get("X-Correlation-ID") != correlationID {
		t.Fatalf("unexpected enrollment error response: %+v", response)
	}
}

func TestClientEnrollSchemaHandshakeAndTenantBinding(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	request := func(expectedTenant string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]any{
			"schema_version": 1, "client_version": "1.2.3", "client_build": "0123456789abcdef",
			"expected_tenant_id": expectedTenant, "app_id": "app-a", "device_id": "device-123",
			"device": map[string]string{"hostname": "windows-laptop", "os": "windows"},
		})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(body))
		req.Header.Set("X-WCF-Enrollment-Schema", "1")
		res := httptest.NewRecorder()
		s.handleClientEnroll(res, req)
		return res
	}

	accepted := request("")
	if accepted.Code != http.StatusOK {
		t.Fatalf("schema-one enrollment = %d %s", accepted.Code, accepted.Body.String())
	}
	var success struct {
		SchemaVersion           int    `json:"schema_version"`
		GatewayVersion          string `json:"gateway_version"`
		CorrelationID           string `json:"correlation_id"`
		SupportedSchemaVersions []int  `json:"supported_schema_versions"`
	}
	if err := json.NewDecoder(accepted.Body).Decode(&success); err != nil {
		t.Fatal(err)
	}
	if success.SchemaVersion != clientEnrollmentSchemaVersion || success.GatewayVersion == "" ||
		len(success.SupportedSchemaVersions) != 1 || success.SupportedSchemaVersions[0] != clientEnrollmentSchemaVersion {
		t.Fatalf("invalid enrollment handshake: %+v", success)
	}
	if _, err := uuid.Parse(success.CorrelationID); err != nil {
		t.Fatalf("invalid success correlation ID %q: %v", success.CorrelationID, err)
	}
	devices := s.rt.fleetStore.Devices("tenant-a")
	if len(devices) != 1 || devices[0].Version != "1.2.3" || devices[0].EnrollmentVersion != "1.2.3" {
		t.Fatalf("schema-one enrollment did not persist client version: %+v", devices)
	}

	// Schema-zero never negotiated or validated client_version. Ignore even an
	// exact compatibility-looking value and preserve the known schema-one value.
	legacy := httptest.NewRecorder()
	s.handleClientEnroll(legacy, httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"client_version":"1.0.16","app_id":"app-a","device_id":"device-123","device":{"hostname":"legacy-retry","os":"windows"}}`,
	)))
	if legacy.Code != http.StatusOK {
		t.Fatalf("schema-zero re-enrollment = %d %s", legacy.Code, legacy.Body.String())
	}
	devices = s.rt.fleetStore.Devices("tenant-a")
	if len(devices) != 1 || devices[0].Version != "1.2.3" || devices[0].EnrollmentVersion != "1.2.3" {
		t.Fatalf("schema-zero re-enrollment erased or forged known version: %+v", devices)
	}

	mismatch := request("tenant-other")
	if mismatch.Code != http.StatusConflict || !strings.Contains(mismatch.Body.String(), `"code":"tenant_mismatch"`) {
		t.Fatalf("tenant mismatch response = %d %s", mismatch.Code, mismatch.Body.String())
	}
}

func TestClientEnrollRejectsNonCanonicalExpectedTenant(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	for _, expectedTenant := range []string{" tenant-a", "tenant a", "tenant\u00a0a", "tenant/a", "tenant?query", "tenant#fragment"} {
		t.Run(base64.RawURLEncoding.EncodeToString([]byte(expectedTenant)), func(t *testing.T) {
			body, err := json.Marshal(map[string]any{
				"schema_version": 1, "client_version": "1.2.3", "client_build": "0123456789abcdef",
				"expected_tenant_id": expectedTenant, "app_id": "app-a", "device_id": "device-123",
				"device": map[string]string{"hostname": "windows-laptop"},
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(body))
			req.Header.Set("X-WCF-Enrollment-Schema", "1")
			res := httptest.NewRecorder()
			s.handleClientEnroll(res, req)
			if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), `"code":"invalid_request"`) {
				t.Fatalf("expected tenant %q response = %d %s", expectedTenant, res.Code, res.Body.String())
			}
		})
	}
}

func TestClientEnrollmentLogsDoNotExposeDeviceIdentityMetadata(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	var logs bytes.Buffer
	s.rt.logger = slog.New(slog.NewTextHandler(&logs, nil))
	const body = `{
		"schema_version":1,"client_version":"1.2.3","client_build":"0123456789abcdef",
		"app_id":"app-a","device_id":"device-log-secret",
		"device":{"hostname":"host-log-secret","os":"windows","arch":"amd64","domain":"domain-log-secret"}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(body))
	req.Header.Set("X-WCF-Enrollment-Schema", "1")
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("enrollment status = %d: %s", res.Code, res.Body.String())
	}
	for _, secret := range []string{"device-log-secret", "host-log-secret", "domain-log-secret"} {
		if strings.Contains(logs.String(), secret) {
			t.Fatalf("enrollment log exposed %q: %s", secret, logs.String())
		}
	}
	for _, marker := range []string{"device_identity_present=true", "hostname_present=true", "domain_present=true"} {
		if !strings.Contains(logs.String(), marker) {
			t.Fatalf("privacy-preserving enrollment log is missing %q: %s", marker, logs.String())
		}
	}
}

func TestClientEnrollRecognizesExpiredPriorCredential(t *testing.T) {
	s, _ := newClientUsageAuthTestServer(t)
	if err := s.rt.fleetStore.RegisterDevice(&FleetDevice{
		DeviceID: "retired-device", TenantID: "tenant-retired", AppID: "retired-app",
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"schema_version":1,"client_version":"1.2.3","client_build":"0123456789abcdef","app_id":"retired-app","device_id":"device-123","device":{"hostname":"laptop"}}`,
	))
	req.Header.Set("X-WCF-Enrollment-Schema", "1")
	res := httptest.NewRecorder()
	s.handleClientEnroll(res, req)
	if res.Code != http.StatusGone || !strings.Contains(res.Body.String(), `"code":"expired_invitation"`) {
		t.Fatalf("expired credential response = %d %s", res.Code, res.Body.String())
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
	if failOpen, ok := claims[policyFailOpenClaim].(bool); !ok || !failOpen {
		t.Fatalf("default fail-safe posture claim = %#v, want authenticated fail open", claims[policyFailOpenClaim])
	}

	roles := claimRoles(claims["roles"])
	if len(roles) != 1 || roles[0] != "device" {
		t.Fatalf("enrollment roles = %v, want only device", roles)
	}
	devices := s.rt.fleetStore.Devices(rec.TenantID)
	if len(devices) != 1 || devices[0].Email != "" {
		t.Fatalf("unverified email was persisted: %+v", devices)
	}

	s.rt.setDeviceFailOpen(rec.TenantID, false)
	closedReq := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"app_id":"app-a","device_id":"device-fail-closed","device":{"hostname":"closed-laptop"}}`,
	))
	closedRes := httptest.NewRecorder()
	s.handleClientEnroll(closedRes, closedReq)
	if closedRes.Code != http.StatusOK {
		t.Fatalf("fail-closed enrollment status = %d: %s", closedRes.Code, closedRes.Body.String())
	}
	var closedResponse struct {
		AuthToken string `json:"auth_token"`
	}
	if err := json.NewDecoder(closedRes.Body).Decode(&closedResponse); err != nil {
		t.Fatal(err)
	}
	closedClaims, err := s.rt.orgSigner.VerifyJWT(closedResponse.AuthToken)
	if err != nil {
		t.Fatal(err)
	}
	if failOpen, ok := closedClaims[policyFailOpenClaim].(bool); !ok || failOpen {
		t.Fatalf("fail-closed posture claim = %#v, want authenticated false", closedClaims[policyFailOpenClaim])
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

	s.rt.setDeviceFailOpen("tenant-a", false)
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
		AuthToken    string `json:"auth_token"`
	}
	if err := json.NewDecoder(rightRes.Body).Decode(&rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken == "" || rotated.RefreshToken == enrolled.RefreshToken {
		t.Fatal("refresh did not return a distinct replacement token")
	}
	rotatedClaims, err := s.rt.orgSigner.VerifyJWT(rotated.AuthToken)
	if err != nil {
		t.Fatal(err)
	}
	if failOpen, ok := rotatedClaims[policyFailOpenClaim].(bool); !ok || failOpen {
		t.Fatalf("refreshed fail-safe posture claim = %#v, want authenticated false", rotatedClaims[policyFailOpenClaim])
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
	var payload struct {
		Policies     []adminRoleDTO `json:"policies"`
		AssignedRole string         `json:"assigned_role"`
	}
	if err := json.NewDecoder(res.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.AssignedRole != "" || len(payload.Policies) != 0 {
		t.Fatalf("unassigned device inherited role policies: %+v", payload)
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

func TestSensorBundleRejectsUnboundGatewayBrowserTokens(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	legacy, err := s.rt.orgSigner.sign("admin@example.com", rec.TenantID, []string{"admin"}, tokenUseAccess, "", "", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mismatched, err := s.rt.orgSigner.SignForAuthSource("admin@example.com", rec.TenantID, []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}

	for name, token := range map[string]string{
		"legacy token without source": legacy,
		"mismatched provider":         mismatched,
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id="+rec.AppID, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			s.handleSensorBundle(res, req)
			if res.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusUnauthorized, res.Body.String())
			}
		})
	}
}

func TestSensorBundleKeepsDeviceTokensProviderNeutral(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	nativeRec := cloneOrgRecord(rec)
	nativeRec.AdminAuthSource = authSourceNative
	nativeRegistry := NewOrgRegistry()
	if err := nativeRegistry.Create(nativeRec); err != nil {
		t.Fatal(err)
	}
	s.rt.orgRegistry = nativeRegistry
	registerTokenTestDevice(t, s, nativeRec, "device-123")
	s.rt.roleMgr = &roleManager{tenantRoles: map[string][]policy.Role{
		nativeRec.TenantID: {{Name: "finance"}},
	}}
	if !s.rt.fleetStore.SetDeviceRole(nativeRec.TenantID, "device-123", "finance") {
		t.Fatal("failed to assign test device role")
	}

	token, err := s.rt.orgSigner.SignDevice("user@example.com", nativeRec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id="+nativeRec.AppID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res := httptest.NewRecorder()
	s.handleSensorBundle(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", res.Code, http.StatusOK, res.Body.String())
	}
	var envelope sensorBundleResp
	if err := json.NewDecoder(res.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(envelope.SignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	var payload sensorBundlePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.AssignedRole != "finance" || len(payload.Roles) != 1 || payload.Roles[0].Name != "finance" {
		t.Fatalf("device role binding = assigned %q roles=%+v", payload.AssignedRole, payload.Roles)
	}
}

func TestSensorBundleAcceptsDeviceBearerToken(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	s.rt.roleMgr = &roleManager{
		roles: []policy.Role{{Name: "global-role-must-not-leak"}},
		tenantRoles: map[string][]policy.Role{
			rec.TenantID: {{Name: "tenant-browser-role", Sensitive: true, When: "department == engineering"}},
		},
	}
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	initial, err := s.rt.policyStore.Snapshot(t.Context(), rec.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.rt.policyStore.Mutate(
		t.Context(),
		rec.TenantID,
		testPolicyMutation(initial.Revision, "sensor-dependency-0001", "policy.application_mode"),
		func(document *tenantPolicyDocument) error {
			document.ApplicationMode = applicationpolicy.ModeAllowlist
			document.ApplicationIntents["chatgpt"] = applicationpolicy.IntentAllow
			return nil
		},
	)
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
	if payload.PolicyVersion == "" || payload.BundleVersion == "" ||
		!strings.HasPrefix(payload.BundleVersion, "sb_") ||
		!strings.HasPrefix(payload.ApplicationPolicy.Version, payload.PolicyVersion+".apps_") ||
		payload.ApplicationPolicy.Mode != applicationpolicy.ModeAllowlist {
		t.Fatalf("runtime policy version/mode binding is invalid: %+v", payload)
	}
	if err := verifyEvidenceProof(s.rt.orgSigner, payload.EvidenceProof, rec.TenantID, "device-123", evidenceSurfaceSB, payload.PolicyVersion, payload.BundleVersion); err != nil {
		t.Fatalf("sensor evidence proof: %v", err)
	}
	if len(payload.ApplicationPolicy.Services) != len(builtinTools) ||
		len(payload.Adapters.AIDomains) < len(payload.ApplicationPolicy.Services) {
		t.Fatalf("runtime application inventory is incomplete: services=%d domains=%d",
			len(payload.ApplicationPolicy.Services), len(payload.Adapters.AIDomains))
	}
	dependency, err := applicationpolicy.Evaluate(payload.ApplicationPolicy, "assets.oaistatic.com")
	if err != nil || dependency.Disposition != applicationpolicy.DispositionAllow ||
		dependency.ServiceID != "chatgpt" || !dependency.Dependency {
		t.Fatalf("signed browser dependency decision = %+v, err=%v", dependency, err)
	}
	unapproved, err := applicationpolicy.Evaluate(payload.ApplicationPolicy, "api.anthropic.com")
	if err != nil || unapproved.Disposition != applicationpolicy.DispositionBlock ||
		unapproved.ServiceID != "claude" {
		t.Fatalf("signed browser unapproved service decision = %+v, err=%v", unapproved, err)
	}
	for _, adapterDomain := range payload.Adapters.AIDomains {
		if adapterDomain == "oaistatic.com" || adapterDomain == "auth.openai.com" {
			t.Fatalf("dependency %q must not become a content-inspection application origin", adapterDomain)
		}
	}
	if len(payload.ManagedRules) != len(payload.CompiledRules.Regex)+len(payload.CompiledRules.Combos) ||
		payload.ManagedRulePackVersion == "" || payload.CustomRules == nil {
		t.Fatalf("runtime rule controls are incomplete: managed=%d compiled=%d pack=%q custom=%v",
			len(payload.ManagedRules), len(payload.CompiledRules.Regex)+len(payload.CompiledRules.Combos),
			payload.ManagedRulePackVersion, payload.CustomRules)
	}
	if len(payload.CompiledRules.Regex) == 0 || len(payload.CompiledRules.Combos) == 0 {
		t.Fatalf("compiled rule bundle is incomplete: %+v", payload.CompiledRules)
	}
	if payload.AssignedRole != "" || len(payload.Roles) != 0 {
		t.Fatalf("unassigned browser inherited tenant roles: assigned=%q roles=%+v", payload.AssignedRole, payload.Roles)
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
	if actions["R-EN-PI-001"] != "flag" {
		t.Fatalf("former fail-closed compiled action = %q, want flag; signed runtime control carries Block default", actions["R-EN-PI-001"])
	}
	if actions["R-EN-PE-001"] != "flag" {
		t.Fatalf("non-fail-closed rule action = %q, want flag", actions["R-EN-PE-001"])
	}
	if payload.CompiledRules.Combos[0].ID != "R-EN-COMBO-001" {
		t.Fatalf("first compiled combo = %+v", payload.CompiledRules.Combos[0])
	}
}

func TestSensorBundlePreviewPublishBoundaryRequiresPublishedRevisionAndRefetch(t *testing.T) {
	s, rec := newClientUsageAuthTestServer(t)
	registerTokenTestDevice(t, s, rec, "device-123")
	token, err := s.rt.orgSigner.SignDevice("user@example.com", rec.TenantID, []string{"user"}, "device-123")
	if err != nil {
		t.Fatal(err)
	}
	fetchBundle := func(etag string) (*httptest.ResponseRecorder, sensorBundlePayload) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/sensor/bundle?app_id="+rec.AppID, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		res := httptest.NewRecorder()
		s.handleSensorBundle(res, req)
		if res.Code == http.StatusNotModified {
			return res, sensorBundlePayload{}
		}
		if res.Code != http.StatusOK {
			t.Fatalf("sensor bundle status=%d body=%s", res.Code, res.Body.String())
		}
		var envelope sensorBundleResp
		if err := json.NewDecoder(res.Body).Decode(&envelope); err != nil {
			t.Fatal(err)
		}
		raw, err := base64.StdEncoding.DecodeString(envelope.SignedPayload)
		if err != nil {
			t.Fatal(err)
		}
		var payload sensorBundlePayload
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		return res, payload
	}

	initialResponse, initialPayload := fetchBundle("")
	initialETag := initialResponse.Header().Get("ETag")
	if initialETag == "" {
		t.Fatal("initial sensor bundle omitted its ETag")
	}
	before, err := applicationpolicy.Evaluate(initialPayload.ApplicationPolicy, "platform.claude.com")
	if err != nil {
		t.Fatal(err)
	}
	if before.Intent != applicationpolicy.IntentInherit ||
		before.Disposition != applicationpolicy.DispositionMonitor ||
		before.ReasonCode != "application_monitor_only" {
		t.Fatalf("published pre-mutation decision = %+v", before)
	}

	current := performTenantPolicyRequest(t, s, rec.TenantID, http.MethodGet,
		"/api/admin/policy?tenant_id="+rec.TenantID, nil, "")
	if current.Code != http.StatusOK {
		t.Fatalf("current policy status=%d body=%s", current.Code, current.Body.String())
	}
	initialAdmin := decodePolicyResponse[tenantPolicyAdminDTO](t, current)
	request := applicationPolicyMutationRequest{
		ExpectedRevision: int(initialAdmin.Revision),
		Mode:             applicationpolicy.ModeDenylist,
		Changes: []applicationPolicyChange{
			{ApplicationID: "claude", Intent: applicationpolicy.IntentBlock},
		},
	}
	previewResponse := performTenantPolicyRequest(t, s, rec.TenantID, http.MethodPost,
		"/api/admin/policy/preview?tenant_id="+rec.TenantID, request, "")
	if previewResponse.Code != http.StatusOK {
		t.Fatalf("preview status=%d body=%s", previewResponse.Code, previewResponse.Body.String())
	}
	preview := decodePolicyResponse[policyPreviewDTO](t, previewResponse)
	if preview.After.Blocked != 1 || preview.PreviewHash == "" {
		t.Fatalf("preview=%+v", preview)
	}

	notModified, _ := fetchBundle(initialETag)
	if notModified.Code != http.StatusNotModified {
		t.Fatalf("preview changed the conditional sensor bundle response: status=%d body=%s",
			notModified.Code, notModified.Body.String())
	}
	previewBundleResponse, previewPayload := fetchBundle("")
	if previewBundleResponse.Header().Get("ETag") != initialETag ||
		previewPayload.PolicyVersion != initialPayload.PolicyVersion ||
		previewPayload.BundleVersion != initialPayload.BundleVersion {
		t.Fatalf("preview changed the published sensor bundle: before=%+v preview=%+v etag=%q want=%q",
			initialPayload, previewPayload, previewBundleResponse.Header().Get("ETag"), initialETag)
	}

	request.PreviewHash = preview.PreviewHash
	publishedResponse := performTenantPolicyRequest(t, s, rec.TenantID, http.MethodPut,
		"/api/admin/policy/applications?tenant_id="+rec.TenantID, request, "sensor-app-block-0001")
	if publishedResponse.Code != http.StatusOK {
		t.Fatalf("publish status=%d body=%s", publishedResponse.Code, publishedResponse.Body.String())
	}
	published := decodePolicyResponse[tenantPolicyAdminDTO](t, publishedResponse)
	if published.ApplicationMode != applicationpolicy.ModeDenylist || published.ApplicationCounts.Blocked != 1 {
		t.Fatalf("published policy=%+v", published)
	}

	afterResponse, afterPayload := fetchBundle(initialETag)
	if afterResponse.Code != http.StatusOK {
		t.Fatalf("post-publish sensor bundle status=%d body=%s", afterResponse.Code, afterResponse.Body.String())
	}
	if afterResponse.Header().Get("ETag") == initialETag {
		t.Fatalf("published sensor bundle retained stale ETag %q", initialETag)
	}
	if afterPayload.PolicyVersion != published.Version ||
		afterPayload.BundleVersion == initialPayload.BundleVersion {
		t.Fatalf("published bundle identity did not advance: before=%+v after=%+v published=%+v",
			initialPayload, afterPayload, published)
	}
	after, err := applicationpolicy.Evaluate(afterPayload.ApplicationPolicy, "platform.claude.com")
	if err != nil {
		t.Fatal(err)
	}
	if after.ServiceID != "claude" ||
		after.Intent != applicationpolicy.IntentBlock ||
		after.Disposition != applicationpolicy.DispositionBlock ||
		after.ReasonCode != "application_denylisted" {
		t.Fatalf("published post-sync decision = %+v", after)
	}
}
