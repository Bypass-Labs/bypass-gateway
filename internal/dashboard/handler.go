// Package dashboard provides HTTP handlers for the compliance dashboard API.
package dashboard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
	"github.com/aifw/aifw/internal/controlplane"
)

// DashboardStore is the read interface the dashboard needs from the audit store.
type DashboardStore interface {
	QueryRecords(ctx context.Context, q audit.RecordQuery) ([]audit.Record, int, error)
	AggregateStats(ctx context.Context, tenant string, from, to time.Time) (*audit.AuditStats, error)
	AggregateByRole(ctx context.Context, tenant string, from, to time.Time) ([]audit.RoleStats, error)
}

type snapshotChainScanner interface {
	ScanChain(
		context.Context,
		audit.RecordQuery,
		int,
		func(audit.Record),
	) (audit.ChainScanResult, error)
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
	Tenant   string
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
	mux.HandleFunc("/api/dashboard/personas", h.handlePersonas)
	mux.HandleFunc("/api/dashboard/export", h.handleExport)
	mux.HandleFunc("/api/dashboard/distill", h.handleDistill)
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
	if !authorizeDashboardTenant(w, r, tenant) {
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	stats, err := h.store.AggregateStats(r.Context(), tenant, from, to)
	if err != nil {
		if requestCanceled(r, err) {
			return
		}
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
	if !authorizeDashboardTenant(w, r, tenant) {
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
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	if len(search) > 128 {
		http.Error(w, "search must be at most 128 characters", http.StatusBadRequest)
		return
	}

	q := audit.RecordQuery{
		Tenant:  tenant,
		From:    from,
		To:      to,
		Verdict: r.URL.Query().Get("verdict"),
		Role:    r.URL.Query().Get("role"),
		Search:  search,
		Limit:   size,
		Offset:  (page - 1) * size,
	}

	records, total, err := h.store.QueryRecords(r.Context(), q)
	if err != nil {
		if requestCanceled(r, err) {
			return
		}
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
	if !authorizeDashboardTenant(w, r, tenant) {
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
		if requestCanceled(r, err) {
			return
		}
		if errors.Is(err, compliance.ErrUnknownFramework) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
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
	if !authorizeDashboardTenant(w, r, req.Tenant) {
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
		if requestCanceled(r, err) {
			return
		}
		if errors.Is(err, compliance.ErrUnknownFramework) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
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
	h.reports[id] = generatedReport{Data: data, Format: format, Filename: filename, Tenant: req.Tenant}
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

	h.mu.Lock()
	rpt, ok := h.reports[id]
	if ok && !controlplane.AuthorizeTenant(r.Context(), rpt.Tenant) {
		h.mu.Unlock()
		http.Error(w, "tenant forbidden", http.StatusForbidden)
		return
	}
	if ok {
		delete(h.reports, id) // evict after download to bound map growth
	}
	h.mu.Unlock()

	if !ok {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}

	var ct string
	switch rpt.Format {
	case "pdf":
		ct = "application/pdf"
	case "oscal":
		ct = "application/json" // OSCAL output is JSON, not XML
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
	if !authorizeDashboardTenant(w, r, tenant) {
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	query := audit.RecordQuery{
		Tenant: tenant,
		From:   from,
		To:     to,
	}
	var scan audit.ChainScanResult
	if scanner, ok := h.store.(snapshotChainScanner); ok {
		scan, err = scanner.ScanChain(r.Context(), query, audit.DefaultChainScanPageSize, nil)
	} else {
		scan, err = audit.ScanChain(r.Context(), h.store, query, audit.DefaultChainScanPageSize, nil)
	}
	if err != nil {
		if requestCanceled(r, err) {
			return
		}
		h.logger.Error("chain status query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"verified":         scan.Total > 0 && scan.OK,
		"message":          scan.Message,
		"failure_kind":     scan.FailureKind,
		"broken_record_id": scan.BrokenAtID,
		"hash_version":     scan.HashVersion,
	})
}

// --- role evidence / export / unsupported distill ---

// roleEvidenceDTO is the JSON shape returned by GET /api/dashboard/personas.
type roleEvidenceDTO struct {
	Role         string `json:"role"`
	Name         string `json:"name"`
	Users        int    `json:"users"`
	Interactions int    `json:"interactions"`
	Blocked      int    `json:"blocked"`
	Attacks      int    `json:"attacks"`
	FirstSeen    string `json:"first_seen"`
	LastSeen     string `json:"last_seen"`
}

func rolePrettyName(role string) string {
	r := strings.ReplaceAll(role, "_", " ")
	if len(r) == 0 {
		return "Unknown"
	}
	return strings.ToUpper(r[:1]) + r[1:]
}

func (h *Handler) handlePersonas(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}
	if !authorizeDashboardTenant(w, r, tenant) {
		return
	}

	from, to, err := parseTimeRange(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	stats, err := h.store.AggregateByRole(r.Context(), tenant, from, to)
	if err != nil {
		if requestCanceled(r, err) {
			return
		}
		h.logger.Error("personas query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	evidence := make([]roleEvidenceDTO, 0, len(stats))
	for _, s := range stats {
		evidence = append(evidence, roleEvidenceDTO{
			Role:         s.Role,
			Name:         rolePrettyName(s.Role),
			Users:        s.UniqueUsers,
			Interactions: s.Interactions,
			Blocked:      s.Blocked,
			Attacks:      s.Attacks,
			FirstSeen:    s.FirstSeen.Format(time.RFC3339),
			LastSeen:     s.LastSeen.Format(time.RFC3339),
		})
	}

	writeJSON(w, http.StatusOK, evidence)
}

func (h *Handler) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		Tenant string `json:"tenant"`
		Role   string `json:"role"`
		From   string `json:"from"`
		To     string `json:"to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.Tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}
	if !authorizeDashboardTenant(w, r, req.Tenant) {
		return
	}

	var from, to time.Time
	var err error
	if req.From != "" {
		from, err = time.Parse(time.RFC3339, req.From)
		if err != nil {
			http.Error(w, "invalid from", http.StatusBadRequest)
			return
		}
	}
	if req.To != "" {
		to, err = time.Parse(time.RFC3339, req.To)
		if err != nil {
			http.Error(w, "invalid to", http.StatusBadRequest)
			return
		}
	}

	q := audit.RecordQuery{
		Tenant: req.Tenant,
		From:   from,
		To:     to,
		Role:   req.Role,
		Limit:  50000,
	}
	records, _, err := h.store.QueryRecords(r.Context(), q)
	if err != nil {
		if requestCanceled(r, err) {
			return
		}
		h.logger.Error("export query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	filename := "wcf-audit-metadata"
	if role := safeFilenameComponent(req.Role); role != "" {
		filename += "-" + role
	}
	filename += ".jsonl"

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	for _, rec := range records {
		line := map[string]any{
			"record_type":       "audit_metadata",
			"audit_record_id":   rec.ID,
			"ts":                rec.Ts.Format(time.RFC3339),
			"role":              rec.Role,
			"model":             rec.Model,
			"verdict":           rec.Verdict,
			"detection_verdict": rec.DetectionVerdict,
			"reason_code":       rec.VerdictReasonCode,
			"tools_requested":   rec.ToolsRequested,
			"tools_stripped":    rec.ToolsStripped,
			"latency_ms":        rec.LatencyMs,
		}
		if err := enc.Encode(line); err != nil {
			h.logger.Warn("audit metadata export interrupted", "error", err)
			return
		}
	}
}

func requestCanceled(r *http.Request, err error) bool {
	if r == nil || err == nil {
		return false
	}
	return r.Context().Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func safeFilenameComponent(value string) string {
	value = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			return r
		default:
			return '-'
		}
	}, value)
	value = strings.Trim(value, "-")
	if len(value) > 64 {
		value = strings.TrimRight(value[:64], "-")
	}
	return value
}

func (h *Handler) handleDistill(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tenant := r.URL.Query().Get("tenant")
		if tenant == "" {
			http.Error(w, "tenant required", http.StatusBadRequest)
			return
		}
		if !authorizeDashboardTenant(w, r, tenant) {
			return
		}
		writeJSON(w, http.StatusOK, []any{})

	case http.MethodPost:
		http.Error(w, "model distillation is not available", http.StatusNotImplemented)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// --- helpers ---

func authorizeDashboardTenant(w http.ResponseWriter, r *http.Request, tenant string) bool {
	if controlplane.AuthorizeTenant(r.Context(), tenant) {
		return true
	}
	http.Error(w, "tenant forbidden", http.StatusForbidden)
	return false
}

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
	// This ID is the sole bearer capability guarding report downloads, so a
	// degenerate (all-zero, predictable) ID must never be issued. A crypto/rand
	// failure is catastrophic and unrecoverable — fail closed by panicking (the
	// recovery middleware turns it into a 500) rather than returning a guessable ID.
	if _, err := rand.Read(b); err != nil {
		panic("dashboard: crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
