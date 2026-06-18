package dashboard

import (
	"context"
	"encoding/json"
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
}

func (m *mockStore) AggregateStats(_ context.Context, _ string, _, _ time.Time) (*audit.AuditStats, error) {
	return m.stats, nil
}

func (m *mockStore) QueryRecords(_ context.Context, _ audit.RecordQuery) ([]audit.Record, int, error) {
	return m.records, m.total, nil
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
			RestrictedCount:  5,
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
		"/api/dashboard/decisions?tenant=acme&page=1&size=20", nil)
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
	if !got.Verified {
		t.Error("expected verified=true for empty chain")
	}
}

func TestHandler_ChainStatus_Truncated(t *testing.T) {
	// total > limit: message must mention truncation, not claim all records verified.
	store := &mockStore{records: []audit.Record{}, total: 200000}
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
	if strings.Contains(got.Message, "All") {
		t.Errorf("truncated chain must not say 'All records verified', got: %q", got.Message)
	}
	if !strings.Contains(got.Message, "200000") {
		t.Errorf("truncated message should mention total count 200000, got: %q", got.Message)
	}
}

// TestDistillRace exercises POST distill + concurrent GET distill under -race
// to confirm there is no data race on DistillRun fields.
func TestDistillRace(t *testing.T) {
	h := newTestHandler(&mockStore{stats: &audit.AuditStats{}})

	// POST: start a distill run.
	postBody := `{"role":"analyst","samples":100,"base_model":"llama-3.1-8b"}`
	postReq := httptest.NewRequest(http.MethodPost, "/api/dashboard/distill", strings.NewReader(postBody))
	postRec := httptest.NewRecorder()
	h.handleDistill(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST distill: expected 200, got %d: %s", postRec.Code, postRec.Body.String())
	}

	// Concurrently issue many GET requests while simulateDistill runs in the background.
	// The race detector will catch any unsynchronised access.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			getReq := httptest.NewRequest(http.MethodGet, "/api/dashboard/distill", nil)
			getRec := httptest.NewRecorder()
			h.handleDistill(getRec, getReq)
			if getRec.Code != http.StatusOK {
				t.Errorf("GET distill: expected 200, got %d", getRec.Code)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	<-done
}
