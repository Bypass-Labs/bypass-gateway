package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
)

// mockStore implements DashboardStore for testing.
type mockStore struct {
	stats     *audit.AuditStats
	records   []audit.Record
	total     int
	roleStats []audit.RoleStats
	lastQuery audit.RecordQuery
}

type snapshotMockStore struct {
	*mockStore
	called bool
	query  audit.RecordQuery
}

func (m *snapshotMockStore) ScanChain(
	_ context.Context,
	q audit.RecordQuery,
	_ int,
	_ func(audit.Record),
) (audit.ChainScanResult, error) {
	m.called = true
	m.query = q
	return audit.ChainScanResult{Total: 1, Scanned: 1, OK: true, Message: "snapshot verified"}, nil
}

func (m *mockStore) AggregateStats(_ context.Context, _ string, _, _ time.Time) (*audit.AuditStats, error) {
	return m.stats, nil
}

func (m *mockStore) QueryRecords(_ context.Context, q audit.RecordQuery) ([]audit.Record, int, error) {
	m.lastQuery = q
	total := m.total
	if total == 0 && len(m.records) > 0 {
		total = len(m.records)
	}
	if q.Offset >= len(m.records) {
		return nil, total, nil
	}
	end := q.Offset + q.Limit
	if end > len(m.records) {
		end = len(m.records)
	}
	return m.records[q.Offset:end], total, nil
}

func (m *mockStore) AggregateByRole(_ context.Context, _ string, _, _ time.Time) ([]audit.RoleStats, error) {
	return m.roleStats, nil
}

func newTestHandler(store DashboardStore) *Handler {
	mappings := map[string]*compliance.FrameworkMapping{
		"soc2": {
			Framework: "SOC 2 Type II",
			Version:   "2024",
			Controls: []compliance.Control{
				{
					ID:     "CC6.1",
					Title:  "Logical Access",
					Status: "satisfied",
				},
			},
		},
		"pcidss": {
			Framework: "pcidss",
			Version:   "4.0",
			Controls: []compliance.Control{
				{
					ID:     "7.1",
					Title:  "Access control",
					Status: "satisfied",
					SatisfiedBy: []compliance.Evidence{
						{Capability: "rbac", EvidenceQuery: "verdict_source = 'policy'", EvidenceLabel: "Policy evidence"},
					},
				},
			},
		},
	}
	reporter := compliance.NewReporter(store, mappings)
	feed := NewFeed()
	logger := slog.Default()
	return NewHandler(store, reporter, feed, logger)
}

func TestHandler_Stats(t *testing.T) {
	store := &mockStore{
		stats: &audit.AuditStats{
			TotalRequests:    100,
			AllowCount:       80,
			BlockCount:       15,
			MonitorCount:     3,
			RestrictedCount:  5,
			ErrorCount:       2,
			UniqueIdentities: 10,
			AttackAttempts:   2,
		},
	}
	h := newTestHandler(store)

	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/stats?tenant=acme&from=2026-01-01T00:00:00Z&to=2026-12-31T23:59:59Z", nil)
	rec := httptest.NewRecorder()

	h.handleStats(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var got audit.AuditStats
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.TotalRequests != 100 {
		t.Errorf("total_requests = %d, want 100", got.TotalRequests)
	}
	if got.BlockCount != 15 {
		t.Errorf("block_count = %d, want 15", got.BlockCount)
	}
	if got.MonitorCount != 3 || got.ErrorCount != 2 {
		t.Errorf("monitor/error counts = %d/%d, want 3/2", got.MonitorCount, got.ErrorCount)
	}
}

func TestHandler_Stats_MissingTenant(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})

	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
	rec := httptest.NewRecorder()
	h.handleStats(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}
}

func TestHandler_Decisions(t *testing.T) {
	records := []audit.Record{
		{ID: "r1", Tenant: "acme", Verdict: "allow"},
		{ID: "r2", Tenant: "acme", Verdict: "block"},
	}
	store := &mockStore{records: records, total: 42}
	h := newTestHandler(store)

	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/decisions?tenant=acme&page=1&size=20&search=prompt_injection", nil)
	rec := httptest.NewRecorder()

	h.handleDecisions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var got struct {
		Records []audit.Record `json:"records"`
		Total   int            `json:"total"`
		Page    int            `json:"page"`
		Size    int            `json:"size"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Total != 42 {
		t.Errorf("total = %d, want 42", got.Total)
	}
	if len(got.Records) != 2 {
		t.Errorf("records len = %d, want 2", len(got.Records))
	}
	if got.Page != 1 {
		t.Errorf("page = %d, want 1", got.Page)
	}
	if store.lastQuery.Search != "prompt_injection" {
		t.Errorf("search = %q, want prompt_injection", store.lastQuery.Search)
	}
}

func TestHandler_DecisionsRejectsOversizedSearch(t *testing.T) {
	h := newTestHandler(&mockStore{})
	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/decisions?tenant=acme&search="+strings.Repeat("a", 129), nil)
	rec := httptest.NewRecorder()
	h.handleDecisions(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestHandler_ReportGenerateAndDownload(t *testing.T) {
	store := &mockStore{
		stats:   &audit.AuditStats{TotalRequests: 5},
		records: []audit.Record{},
		total:   0,
	}
	h := newTestHandler(store)

	// Generate a JSON report.
	body := `{"tenant":"acme","frameworks":["soc2"],"from":"2026-01-01T00:00:00Z","to":"2026-12-31T23:59:59Z","format":"json"}`
	req := httptest.NewRequest(http.MethodPost, "/api/dashboard/report/generate", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.handleReportGenerate(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("generate: expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var genResp struct {
		ReportID string `json:"report_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &genResp); err != nil {
		t.Fatalf("unmarshal generate response: %v", err)
	}
	if genResp.ReportID == "" {
		t.Fatal("report_id is empty")
	}

	// Download it.
	req2 := httptest.NewRequest(http.MethodGet, "/api/dashboard/report/download/"+genResp.ReportID, nil)
	rec2 := httptest.NewRecorder()

	h.handleReportDownload(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("download: expected 200, got %d: %s", rec2.Code, rec2.Body.String())
	}
	if ct := rec2.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content-type = %q, want application/json", ct)
	}

	// Verify it's valid JSON.
	var report compliance.Report
	if err := json.Unmarshal(rec2.Body.Bytes(), &report); err != nil {
		t.Fatalf("downloaded report is not valid JSON: %v", err)
	}
	if report.Tenant != "acme" {
		t.Errorf("tenant = %q, want acme", report.Tenant)
	}
}

func TestHandler_CompliancePCIAliasReturnsCanonicalFramework(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/compliance/pci?tenant=acme", nil)
	rec := httptest.NewRecorder()

	h.handleCompliance(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got compliance.FrameworkReport
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Framework != "pcidss" {
		t.Errorf("framework = %q, want pcidss", got.Framework)
	}
	if got.Status != compliance.AssessmentUnknown {
		t.Errorf("status = %q, want %q for an empty audit window", got.Status, compliance.AssessmentUnknown)
	}
}

func TestHandler_UnknownComplianceFrameworkIsBadRequest(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/compliance/not-real?tenant=acme", nil)
	rec := httptest.NewRecorder()

	h.handleCompliance(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHandler_ReportGenerateUnknownFrameworkIsBadRequest(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})
	body := `{"tenant":"acme","frameworks":["not-real"],"from":"2026-01-01T00:00:00Z","to":"2026-12-31T23:59:59Z","format":"json"}`
	req := httptest.NewRequest(http.MethodPost, "/api/dashboard/report/generate", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.handleReportGenerate(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestHandler_ReportDownload_NotFound(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})

	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/report/download/nonexistent", nil)
	rec := httptest.NewRecorder()
	h.handleReportDownload(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec.Code)
	}
}

func TestHandler_ChainStatus(t *testing.T) {
	store := &mockStore{records: []audit.Record{}, total: 0}
	h := newTestHandler(store)

	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/chain/status?tenant=acme&from=2026-01-01T00:00:00Z&to=2026-12-31T23:59:59Z", nil)
	rec := httptest.NewRecorder()

	h.handleChainStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var got struct {
		Verified bool   `json:"verified"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Verified {
		t.Error("empty chain must not be reported as verified")
	}
}

func TestHandler_ChainStatus_PaginatesEntireChain(t *testing.T) {
	records := dashboardTestChain(5001)
	store := &mockStore{records: records, total: len(records)}
	h := newTestHandler(store)

	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/chain/status?tenant=acme&from=2026-01-01T00:00:00Z&to=2026-12-31T23:59:59Z", nil)
	rec := httptest.NewRecorder()

	h.handleChainStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var got struct {
		Verified bool   `json:"verified"`
		Message  string `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !got.Verified {
		t.Errorf("complete paginated chain should verify: %q", got.Message)
	}
	if !strings.Contains(got.Message, "5001") {
		t.Errorf("message should mention all 5001 records, got: %q", got.Message)
	}
}

func TestHandler_ChainStatusReturnsSanitizedFailureMetadata(t *testing.T) {
	records := dashboardTestChain(3)
	records[1].Role = "tampered"
	store := &mockStore{records: records, total: len(records)}
	h := newTestHandler(store)

	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/chain/status?tenant=acme&from=2026-01-01T00:00:00Z&to=2026-12-31T23:59:59Z", nil)
	rec := httptest.NewRecorder()
	h.handleChainStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got struct {
		Verified       bool                   `json:"verified"`
		FailureKind    audit.ChainFailureKind `json:"failure_kind"`
		BrokenRecordID string                 `json:"broken_record_id"`
		HashVersion    int                    `json:"hash_version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Verified || got.FailureKind != audit.ChainFailureContentHashMismatch ||
		got.BrokenRecordID != records[1].ID || got.HashVersion != audit.CurrentHashVersion {
		t.Fatalf("unexpected failure metadata: %+v", got)
	}
	for _, forbidden := range []string{"identity_hmac", "source_ip_hmac", "this_hash", "prev_hash"} {
		if strings.Contains(rec.Body.String(), forbidden) {
			t.Fatalf("chain status leaked %q: %s", forbidden, rec.Body.String())
		}
	}
}

func TestHandler_ChainStatusPrefersStableSnapshotScanner(t *testing.T) {
	store := &snapshotMockStore{mockStore: &mockStore{}}
	h := newTestHandler(store)
	req := httptest.NewRequest(http.MethodGet,
		"/api/dashboard/chain/status?tenant=acme&from=2026-01-01T00:00:00Z&to=2026-12-31T23:59:59Z", nil)
	rec := httptest.NewRecorder()

	h.handleChainStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !store.called || store.query.Tenant != "acme" {
		t.Fatalf("snapshot scanner was not used with tenant query: called=%v query=%+v", store.called, store.query)
	}
	if store.mockStore.lastQuery.Tenant != "" {
		t.Fatalf("fallback QueryRecords was used: %+v", store.mockStore.lastQuery)
	}
}

func dashboardTestChain(count int) []audit.Record {
	records := make([]audit.Record, count)
	for i := range records {
		records[i] = audit.Record{
			ID:            fmt.Sprintf("chain-%05d", i),
			Ts:            time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Second),
			Tenant:        "acme",
			IdentityHMAC:  make([]byte, 32),
			AuthMethod:    "jwt",
			Role:          "admin",
			Verdict:       "allow",
			VerdictSource: "policy",
		}
		if i > 0 {
			records[i].PrevHash = records[i-1].ThisHash
		}
		records[i].ThisHash, _ = records[i].ComputeHash()
	}
	return records
}

func TestHandler_InteractionEvidenceHasNoReadinessOrDeploymentState(t *testing.T) {
	store := &mockStore{roleStats: []audit.RoleStats{{
		Role:         "security_analyst",
		Interactions: 900,
		UniqueUsers:  12,
		Blocked:      15,
		Attacks:      4,
		FirstSeen:    time.Date(2026, 7, 1, 8, 0, 0, 0, time.UTC),
		LastSeen:     time.Date(2026, 7, 9, 8, 0, 0, 0, time.UTC),
	}}}
	h := newTestHandler(store)
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/personas?tenant=acme", nil)
	rec := httptest.NewRecorder()

	h.handlePersonas(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var got []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected one role aggregate, got %d", len(got))
	}
	for _, unsupported := range []string{"status", "quality", "sensitivity", "spend", "metrics"} {
		if _, exists := got[0][unsupported]; exists {
			t.Errorf("role evidence must not expose inferred %q state: %#v", unsupported, got[0])
		}
	}
	if got[0]["interactions"] != float64(900) || got[0]["blocked"] != float64(15) {
		t.Errorf("observed audit counts were not preserved: %#v", got[0])
	}
}

func TestHandler_AuditMetadataExportIsAccuratelyLabeled(t *testing.T) {
	store := &mockStore{records: []audit.Record{{
		ID:                "audit-1",
		Ts:                time.Date(2026, 7, 9, 8, 0, 0, 0, time.UTC),
		Role:              "security_analyst",
		Model:             "example-model",
		Verdict:           "block",
		DetectionVerdict:  "attack",
		VerdictReasonCode: "PI-001",
		ToolsRequested:    []string{"search"},
		ToolsStripped:     []string{"shell"},
		LatencyMs:         17,
	}}}
	h := newTestHandler(store)
	body := `{"tenant":"acme","role":"security_analyst"}`
	req := httptest.NewRequest(http.MethodPost, "/api/dashboard/export", strings.NewReader(body))
	rec := httptest.NewRecorder()

	h.handleExport(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	disposition := rec.Header().Get("Content-Disposition")
	if !strings.Contains(disposition, "wcf-audit-metadata-security_analyst.jsonl") {
		t.Errorf("unexpected content disposition: %q", disposition)
	}
	if strings.Contains(strings.ToLower(disposition), "training") {
		t.Errorf("audit export filename must not claim training data: %q", disposition)
	}
	var line map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &line); err != nil {
		t.Fatalf("unmarshal JSONL record: %v", err)
	}
	if line["record_type"] != "audit_metadata" || line["audit_record_id"] != "audit-1" {
		t.Errorf("export did not identify its audit metadata scope: %#v", line)
	}
	for _, unsupported := range []string{"prompt", "response", "completion", "training_target"} {
		if _, exists := line[unsupported]; exists {
			t.Errorf("audit metadata export unexpectedly contains %q: %#v", unsupported, line)
		}
	}
}

func TestHandler_DistillationCannotBeStarted(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})
	postReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/distill", strings.NewReader(`{"tenant":"acme","role":"analyst"}`))
	postRec := httptest.NewRecorder()

	h.handleDistill(postRec, postReq)

	if postRec.Code != http.StatusNotImplemented {
		t.Fatalf("POST distill: expected 501, got %d: %s", postRec.Code, postRec.Body.String())
	}
	getReq := httptest.NewRequest(http.MethodGet, "/api/dashboard/distill?tenant=acme", nil)
	getRec := httptest.NewRecorder()
	h.handleDistill(getRec, getReq)
	if getRec.Code != http.StatusOK || strings.TrimSpace(getRec.Body.String()) != "[]" {
		t.Fatalf("GET distill must remain empty after rejected POST, got %d: %s", getRec.Code, getRec.Body.String())
	}
}

func TestRequestCanceledClassification(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if requestCanceled(req, context.Canceled) != true {
		t.Fatal("wrapped store cancellation should be classified as canceled")
	}
	if requestCanceled(req, context.DeadlineExceeded) != true {
		t.Fatal("store deadline should be classified as canceled")
	}
	if requestCanceled(req, context.Cause(context.Background())) {
		t.Fatal("nil error should not be classified as canceled")
	}
	if requestCanceled(req, assertHandlerError{}) {
		t.Fatal("unrelated error should not be classified as canceled")
	}
}

type assertHandlerError struct{}

func (assertHandlerError) Error() string { return "database failure" }
