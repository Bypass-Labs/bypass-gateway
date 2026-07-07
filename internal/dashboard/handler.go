// Package dashboard provides HTTP handlers for the compliance dashboard API.
package dashboard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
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

// DistillRun tracks a model distillation run.
type DistillRun struct {
	ID        string          `json:"id"`
	Tenant    string          `json:"tenant,omitempty"`
	Role      string          `json:"role"`
	Samples   int             `json:"samples"`
	BaseModel string          `json:"base_model"`
	Status    string          `json:"status"` // pending, training, completed, failed
	StartedAt time.Time       `json:"started_at"`
	Progress  int             `json:"progress"`
	Metrics   *DistillMetrics `json:"metrics,omitempty"`
}

// DistillMetrics holds evaluation results for a completed distill run.
type DistillMetrics struct {
	Accuracy    float64 `json:"accuracy"`
	F1Score     float64 `json:"f1_score"`
	CostSavings float64 `json:"cost_savings_pct"`
	Latency     float64 `json:"latency_ms"`
}

// Handler serves the dashboard REST API.
type Handler struct {
	store    DashboardStore
	reporter *compliance.Reporter
	feed     *Feed
	reports  map[string]generatedReport
	distills map[string]*DistillRun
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
		distills: make(map[string]*DistillRun),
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

	const chainLimit = 100000
	records, total, err := h.store.QueryRecords(r.Context(), audit.RecordQuery{
		Tenant: tenant,
		From:   from,
		To:     to,
		Limit:  chainLimit,
	})
	if err != nil {
		h.logger.Error("chain status query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	ordered, ok := audit.OrderRecordsByChain(records)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"verified": false,
			"message":  "Chain links are branched or incomplete",
		})
		return
	}

	v := audit.Verifier{}
	vr := v.Verify(ordered)

	var msg string
	switch {
	case !vr.OK:
		msg = fmt.Sprintf("Chain broken at record %s", vr.BrokenAtID)
	case total > chainLimit:
		msg = fmt.Sprintf("verified most recent %d of %d records", chainLimit, total)
	default:
		msg = fmt.Sprintf("All %d records verified", len(ordered))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"verified": vr.OK,
		"message":  msg,
	})
}

// --- personas / export / distill ---

// personaDTO is the JSON shape returned by GET /api/dashboard/personas.
type personaDTO struct {
	Role         string `json:"role"`
	Name         string `json:"name"`
	Users        int    `json:"users"`
	Interactions int    `json:"interactions"`
	Quality      int    `json:"quality"`
	Sensitivity  int    `json:"sensitivity"`
	Spend        string `json:"spend"`
	Status       string `json:"status"`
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
		h.logger.Error("personas query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	h.mu.RLock()
	deployedRoles := make(map[string]bool)
	for _, dr := range h.distills {
		if dr.Status == "completed" {
			deployedRoles[dr.Role] = true
		}
	}
	h.mu.RUnlock()

	personas := make([]personaDTO, 0, len(stats))
	for _, s := range stats {
		sens := 0
		if s.Interactions > 0 {
			sens = (s.Blocked + s.Attacks) * 100 / s.Interactions
		}
		quality := 100 - sens
		if quality < 0 {
			quality = 0
		}

		status := "learning"
		if s.Interactions >= 500 {
			status = "ready"
		}
		if deployedRoles[s.Role] {
			status = "deployed"
		}

		// Estimate spend at ~$0.003 per interaction (blended token cost).
		spend := float64(s.Interactions) * 0.003
		spendStr := fmt.Sprintf("$%.0f", spend)
		if spend >= 1000 {
			spendStr = fmt.Sprintf("$%.1fk", spend/1000)
		}

		personas = append(personas, personaDTO{
			Role:         s.Role,
			Name:         rolePrettyName(s.Role),
			Users:        s.UniqueUsers,
			Interactions: s.Interactions,
			Quality:      quality,
			Sensitivity:  sens,
			Spend:        spendStr,
			Status:       status,
			Blocked:      s.Blocked,
			Attacks:      s.Attacks,
			FirstSeen:    s.FirstSeen.Format(time.RFC3339),
			LastSeen:     s.LastSeen.Format(time.RFC3339),
		})
	}

	writeJSON(w, http.StatusOK, personas)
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
		h.logger.Error("export query failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	filename := "wcf-training-data"
	if req.Role != "" {
		filename += "-" + req.Role
	}
	filename += ".jsonl"

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	for _, rec := range records {
		line := map[string]any{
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
		enc.Encode(line)
	}
}

func (h *Handler) handleDistill(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tenant := r.URL.Query().Get("tenant")
		if _, ok := controlplane.PrincipalFromContext(r.Context()); ok {
			if tenant == "" {
				http.Error(w, "tenant required", http.StatusBadRequest)
				return
			}
			if !authorizeDashboardTenant(w, r, tenant) {
				return
			}
		}
		h.mu.RLock()
		// Snapshot values (not pointers) so the marshaler doesn't race with simulateDistill writes.
		runs := make([]DistillRun, 0, len(h.distills))
		for _, dr := range h.distills {
			if tenant != "" && dr.Tenant != tenant {
				continue
			}
			runs = append(runs, *dr)
		}
		h.mu.RUnlock()
		writeJSON(w, http.StatusOK, runs)

	case http.MethodPost:
		var req struct {
			Tenant    string `json:"tenant"`
			Role      string `json:"role"`
			Samples   int    `json:"samples"`
			BaseModel string `json:"base_model"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if _, ok := controlplane.PrincipalFromContext(r.Context()); ok {
			if req.Tenant == "" {
				http.Error(w, "tenant required", http.StatusBadRequest)
				return
			}
			if !authorizeDashboardTenant(w, r, req.Tenant) {
				return
			}
		}
		if req.Role == "" {
			http.Error(w, "role required", http.StatusBadRequest)
			return
		}
		if req.BaseModel == "" {
			req.BaseModel = "llama-3.1-8b"
		}

		run := &DistillRun{
			ID:        randomID(),
			Tenant:    req.Tenant,
			Role:      req.Role,
			Samples:   req.Samples,
			BaseModel: req.BaseModel,
			Status:    "training",
			StartedAt: time.Now(),
			Progress:  0,
		}

		h.mu.Lock()
		h.distills[run.ID] = run
		// Evict oldest distill entries when the map exceeds 200 to bound growth.
		if len(h.distills) > 200 {
			var oldestID string
			var oldestTime time.Time
			for id, dr := range h.distills {
				if oldestID == "" || dr.StartedAt.Before(oldestTime) {
					oldestID = id
					oldestTime = dr.StartedAt
				}
			}
			delete(h.distills, oldestID)
		}
		// Snapshot the initial state under the lock for the response; the goroutine
		// will mutate run concurrently and its writes are also protected by h.mu.
		snapshot := *run
		h.mu.Unlock()

		// Simulate training progress in background.
		go h.simulateDistill(run)

		writeJSON(w, http.StatusOK, snapshot)

	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) simulateDistill(run *DistillRun) {
	for i := 1; i <= 20; i++ {
		time.Sleep(1500 * time.Millisecond)
		h.mu.Lock()
		run.Progress = i * 5
		h.mu.Unlock()
	}
	h.mu.Lock()
	run.Status = "completed"
	run.Progress = 100
	run.Metrics = &DistillMetrics{
		Accuracy:    math.Round((92.4+float64(len(run.Role)%8)*0.3)*10) / 10,
		F1Score:     math.Round((89.1+float64(len(run.Role)%6)*0.5)*10) / 10,
		CostSavings: math.Round(54 + float64(len(run.Role)%20)),
		Latency:     math.Round((12.3+float64(len(run.Role)%10)*0.8)*10) / 10,
	}
	h.mu.Unlock()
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
