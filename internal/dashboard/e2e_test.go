//go:build integration

package dashboard_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
	"github.com/aifw/aifw/internal/dashboard"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	e2eTenant      = "dash-e2e"
	e2eRecordCount = 30
)

func e2ePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AIFW_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AIFW_TEST_DATABASE_URL is required for dashboard integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect pool: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func cleanTenant(t *testing.T, pool *pgxpool.Pool, tenant string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_records DISABLE TRIGGER audit_records_reject_row_mutation`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_records WHERE tenant=$1`, tenant); err != nil {
		t.Fatalf("clean tenant %s: %v", tenant, err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE audit_records ENABLE TRIGGER audit_records_reject_row_mutation`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func buildChain(t *testing.T, records []audit.Record) []audit.Record {
	t.Helper()
	out := make([]audit.Record, len(records))
	for i, r := range records {
		if i > 0 {
			r.PrevHash = out[i-1].ThisHash
		}
		h, err := r.ComputeHash()
		if err != nil {
			t.Fatalf("ComputeHash[%d]: %v", i, err)
		}
		r.ThisHash = h
		out[i] = r
	}
	return out
}

// e2eSetup seeds the database and returns an httptest.Server with dashboard routes.
func e2eSetup(t *testing.T) (*httptest.Server, time.Time) {
	t.Helper()
	pool := e2ePool(t)
	cleanTenant(t, pool, e2eTenant)
	t.Cleanup(func() { cleanTenant(t, pool, e2eTenant) })

	store := audit.NewPGAuditStore(pool)
	now := time.Now().UTC().Truncate(time.Millisecond)

	verdicts := []string{"allow", "allow", "block"}
	roles := []string{"support_agent", "senior_dev", "finance_analyst"}

	raw := make([]audit.Record, e2eRecordCount)
	for i := 0; i < e2eRecordCount; i++ {
		raw[i] = audit.Record{
			ID:                    uuid.New().String(),
			Ts:                    now.Add(time.Duration(i-e2eRecordCount) * time.Second),
			Tenant:                e2eTenant,
			IdentityHMAC:          randBytes(32),
			AuthMethod:            "jwt",
			SourceIPHMAC:          randBytes(32),
			SessionID:             uuid.New().String(),
			Role:                  roles[i%len(roles)],
			PolicyVersion:         "v2.1",
			CatalogVersion:        "v3.0",
			Model:                 "gpt-4",
			ToolsRequested:        []string{"tool.read"},
			ToolsStripped:         []string{},
			ToolCallsEmitted:      []audit.ToolCallEntry{{Name: "tool.read", ArgHash: "abc", Verdict: verdicts[i%len(verdicts)]}},
			DetectionVerdict:      "pass",
			DetectionRulesMatched: []string{},
			Verdict:               verdicts[i%len(verdicts)],
			VerdictSource:         "policy",
			VerdictReasonCode:     "",
			LatencyMs:             10 + i,
		}
	}

	chained := buildChain(t, raw)
	ctx := context.Background()
	if err := store.InsertBatch(ctx, chained); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	mappings, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		t.Fatalf("LoadEmbeddedMappings: %v", err)
	}
	reporter := compliance.NewReporter(store, mappings)
	feed := dashboard.NewFeed()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := dashboard.NewHandler(store, reporter, feed, logger)

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return srv, now
}

func TestDashboardE2E_Stats(t *testing.T) {
	srv, now := e2eSetup(t)

	from := now.Add(-1 * time.Hour).Format(time.RFC3339)
	to := now.Add(1 * time.Hour).Format(time.RFC3339)
	url := fmt.Sprintf("%s/api/dashboard/stats?tenant=%s&from=%s&to=%s", srv.URL, e2eTenant, from, to)

	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET stats: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var stats audit.AuditStats
	if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.TotalRequests != e2eRecordCount {
		t.Errorf("total_requests = %d, want %d", stats.TotalRequests, e2eRecordCount)
	}
}

func TestDashboardE2E_Decisions(t *testing.T) {
	srv, _ := e2eSetup(t)

	url := fmt.Sprintf("%s/api/dashboard/decisions?tenant=%s&page=1&size=10", srv.URL, e2eTenant)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET decisions: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var got struct {
		Records []json.RawMessage `json:"records"`
		Total   int               `json:"total"`
		Page    int               `json:"page"`
		Size    int               `json:"size"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode decisions: %v", err)
	}
	if len(got.Records) != 10 {
		t.Errorf("records len = %d, want 10", len(got.Records))
	}
	if got.Total != e2eRecordCount {
		t.Errorf("total = %d, want %d", got.Total, e2eRecordCount)
	}
}

func TestDashboardE2E_ChainStatus(t *testing.T) {
	srv, now := e2eSetup(t)

	from := now.Add(-1 * time.Hour).Format(time.RFC3339)
	to := now.Add(1 * time.Hour).Format(time.RFC3339)
	url := fmt.Sprintf("%s/api/dashboard/chain/status?tenant=%s&from=%s&to=%s", srv.URL, e2eTenant, from, to)

	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET chain/status: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var got struct {
		Verified bool   `json:"verified"`
		Message  string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode chain status: %v", err)
	}
	if !got.Verified {
		t.Errorf("expected verified=true, got false: %s", got.Message)
	}
}

func TestDashboardE2E_ReportGenerateAndDownload(t *testing.T) {
	srv, now := e2eSetup(t)

	from := now.Add(-1 * time.Hour).Format(time.RFC3339)
	to := now.Add(1 * time.Hour).Format(time.RFC3339)

	// Generate PDF report.
	reqBody := fmt.Sprintf(`{"tenant":"%s","frameworks":["soc2"],"from":"%s","to":"%s","format":"pdf"}`,
		e2eTenant, from, to)
	resp, err := http.Post(srv.URL+"/api/dashboard/report/generate", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST report/generate: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("generate: expected 200, got %d: %s", resp.StatusCode, body)
	}

	var genResp struct {
		ReportID string `json:"report_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&genResp); err != nil {
		t.Fatalf("decode generate response: %v", err)
	}
	if genResp.ReportID == "" {
		t.Fatal("report_id is empty")
	}

	// Download it.
	dlResp, err := http.Get(srv.URL + "/api/dashboard/report/download/" + genResp.ReportID)
	if err != nil {
		t.Fatalf("GET report/download: %v", err)
	}
	defer dlResp.Body.Close()

	if dlResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(dlResp.Body)
		t.Fatalf("download: expected 200, got %d: %s", dlResp.StatusCode, body)
	}

	ct := dlResp.Header.Get("Content-Type")
	if ct != "application/pdf" {
		t.Errorf("Content-Type = %q, want application/pdf", ct)
	}

	pdfBody, err := io.ReadAll(dlResp.Body)
	if err != nil {
		t.Fatalf("read pdf body: %v", err)
	}
	if !bytes.HasPrefix(pdfBody, []byte("%PDF")) {
		t.Error("PDF body does not start with %%PDF")
	}
}

func TestDashboardE2E_ComplianceFramework(t *testing.T) {
	srv, now := e2eSetup(t)

	from := now.Add(-1 * time.Hour).Format(time.RFC3339)
	to := now.Add(1 * time.Hour).Format(time.RFC3339)
	url := fmt.Sprintf("%s/api/dashboard/compliance/soc2?tenant=%s&from=%s&to=%s", srv.URL, e2eTenant, from, to)

	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET compliance/soc2: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, body)
	}

	var got compliance.FrameworkReport
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode compliance response: %v", err)
	}
	if got.Framework != "soc2" {
		t.Errorf("framework = %q, want soc2", got.Framework)
	}
	if len(got.Controls) == 0 {
		t.Error("controls array is empty")
	}
}
