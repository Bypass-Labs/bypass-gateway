// Package dashboard provides HTTP handlers for the compliance dashboard API.
package dashboard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
)

// DashboardStore is the read interface the dashboard needs from the audit store.
type DashboardStore interface {
	QueryRecords(ctx context.Context, q audit.RecordQuery) ([]audit.Record, int, error)
	AggregateStats(ctx context.Context, tenant string, from, to time.Time) (*audit.AuditStats, error)
}

// Handler serves the dashboard REST API.
type Handler struct {
	store    DashboardStore
	reporter *compliance.Reporter
	feed     *Feed
	reports  map[string]generatedReport
	mu       sync.RWMutex
	logger   *slog.Logger
}

type generatedReport struct {
	Data     []byte
	Format   string
	Filename string
}

// NewHandler returns a Handler wired to the given store, reporter, feed, and logger.
func NewHandler(store DashboardStore, reporter *compliance.Reporter, feed *Feed, logger *slog.Logger) *Handler {
	return &Handler{
		store:    store,
		reporter: reporter,
		feed:     feed,
		reports:  make(map[string]generatedReport),
		logger:   logger,
	}
}

// RegisterRoutes registers all dashboard endpoints on mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/dashboard/stats", h.handleStats)
	mux.HandleFunc("/api/dashboard/decisions", h.handleDecisions)
	mux.HandleFunc("/api/dashboard/compliance/", h.handleCompliance)
	mux.HandleFunc("/api/dashboard/report/generate", h.handleReportGenerate)
	mux.HandleFunc("/api/dashboard/report/download/", h.handleReportDownload)
	mux.HandleFunc("/api/dashboard/chain/status", h.handleChainStatus)
	mux.Handle("/api/dashboard/feed", h.feed)
}

func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	stats, err := h.store.AggregateStats(r.Context(), tenant, from, to)
	if err != nil {
		h.logger.Error("stats query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, stats)
}

func (h *Handler) handleDecisions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	page := intParam(r, "page", 1)
	size := intParam(r, "size", 20)
	if size > 100 {
		size = 100
	}

	q := audit.RecordQuery{
		Tenant:  tenant,
		From:    from,
		To:      to,
		Verdict: r.URL.Query().Get("verdict"),
		Role:    r.URL.Query().Get("role"),
		Limit:   size,
		Offset:  (page - 1) * size,
	}

	records, total, err := h.store.QueryRecords(r.Context(), q)
	if err != nil {
		h.logger.Error("decisions query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"records": records,
		"total":   total,
		"page":    page,
		"size":    size,
	})
}

func (h *Handler) handleCompliance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	framework := strings.TrimPrefix(r.URL.Path, "/api/dashboard/compliance/")
	if framework == "" {
		http.Error(w, "framework required", http.StatusBadRequest)
		return
	}

	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	report, err := h.reporter.Generate(r.Context(), compliance.ReportRequest{
		Tenant:     tenant,
		Frameworks: []string{framework},
		From:       from,
		To:         to,
	})
	if err != nil {
		h.logger.Error("compliance report failed", "error", err)
		http.Error(w, "report generation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if len(report.Frameworks) == 0 {
		http.Error(w, "no framework report generated", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, report.Frameworks[0])
}

type reportGenerateRequest struct {
	Tenant     string   `json:"tenant"`
	Frameworks []string `json:"frameworks"`
	From       string   `json:"from"`
	To         string   `json:"to"`
	Format     string   `json:"format"`
}

func (h *Handler) handleReportGenerate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req reportGenerateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	if req.Tenant == "" || len(req.Frameworks) == 0 {
		http.Error(w, "tenant and frameworks required", http.StatusBadRequest)
		return
	}

	from, err := time.Parse(time.RFC3339, req.From)
	if err != nil {
		http.Error(w, "invalid from time", http.StatusBadRequest)
		return
	}
	to, err := time.Parse(time.RFC3339, req.To)
	if err != nil {
		http.Error(w, "invalid to time", http.StatusBadRequest)
		return
	}

	report, err := h.reporter.Generate(r.Context(), compliance.ReportRequest{
		Tenant:     req.Tenant,
		Frameworks: req.Frameworks,
		From:       from,
		To:         to,
	})
	if err != nil {
		h.logger.Error("report generate failed", "error", err)
		http.Error(w, "report generation failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	format := req.Format
	if format == "" {
		format = "json"
	}

	var data []byte
	var filename string
	switch format {
	case "json":
		data, err = compliance.RenderJSON(report)
		filename = "report.json"
	case "pdf":
		data, err = compliance.RenderPDF(report)
		filename = "report.pdf"
	case "oscal":
		data, err = compliance.RenderOSCAL(report)
		filename = "report-oscal.json"
	default:
		http.Error(w, "unsupported format: "+format, http.StatusBadRequest)
		return
	}
	if err != nil {
		h.logger.Error("report render failed", "error", err)
		http.Error(w, "render failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	id := randomID()
	h.mu.Lock()
	h.reports[id] = generatedReport{Data: data, Format: format, Filename: filename}
	h.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]string{"report_id": id})
}

func (h *Handler) handleReportDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/dashboard/report/download/")
	if id == "" {
		http.Error(w, "report id required", http.StatusBadRequest)
		return
	}

	h.mu.RLock()
	rpt, ok := h.reports[id]
	h.mu.RUnlock()

	if !ok {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}

	var ct string
	switch rpt.Format {
	case "pdf":
		ct = "application/pdf"
	case "oscal":
		ct = "application/xml"
	default:
		ct = "application/json"
	}

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rpt.Filename))
	w.WriteHeader(http.StatusOK)
	w.Write(rpt.Data)
}

func (h *Handler) handleChainStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	records, _, err := h.store.QueryRecords(r.Context(), audit.RecordQuery{
		Tenant: tenant,
		From:   from,
		To:     to,
		Limit:  100000,
	})
	if err != nil {
		h.logger.Error("chain status query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Records come back DESC from the store; reverse to ASC for chain verification.
	for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
		records[i], records[j] = records[j], records[i]
	}

	v := audit.Verifier{}
	vr := v.Verify(records)

	msg := fmt.Sprintf("All %d records verified", len(records))
	if !vr.OK {
		msg = fmt.Sprintf("Chain broken at record %s", vr.BrokenAtID)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"verified": vr.OK,
		"message":  msg,
	})
}

// --- helpers ---

func parseTimeRange(r *http.Request) (from, to time.Time, err error) {
	if s := r.URL.Query().Get("from"); s != "" {
		from, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return from, to, fmt.Errorf("invalid from: %w", err)
		}
	}
	if s := r.URL.Query().Get("to"); s != "" {
		to, err = time.Parse(time.RFC3339, s)
		if err != nil {
			return from, to, fmt.Errorf("invalid to: %w", err)
		}
	}
	return from, to, nil
}

func intParam(r *http.Request, name string, def int) int {
	s := r.URL.Query().Get(name)
	if s == "" {
		return def
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 1 {
		return def
	}
	return v
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
