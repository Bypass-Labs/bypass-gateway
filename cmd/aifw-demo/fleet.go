// fleet.go — device registry + usage store for admin fleet visibility.
// Devices are persisted in PostgreSQL when available; usage events stay
// in an in-memory ring buffer (ephemeral telemetry).
package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/google/uuid"
)

// FleetDevice represents an enrolled client device.
type FleetDevice struct {
	DeviceID   string    `json:"device_id"`
	Hostname   string    `json:"hostname"`
	OS         string    `json:"os"`
	OSVersion  string    `json:"os_version"`
	Username   string    `json:"username"`
	Email      string    `json:"email"`
	TenantID   string    `json:"tenant_id"`
	AppID      string    `json:"app_id"`
	EnrolledAt time.Time `json:"enrolled_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	// Aggregated counters.
	TotalRequests  int    `json:"total_requests"`
	TotalTokensIn  int    `json:"total_tokens_in"`
	TotalTokensOut int    `json:"total_tokens_out"`
	Version        string `json:"version,omitempty"`
	Role           string `json:"role,omitempty"` // assigned enforcement role name
}

// UsageEvent is a single AI usage report from a client.
type UsageEvent struct {
	DeviceID     string    `json:"device_id"`
	Hostname     string    `json:"hostname"`
	Username     string    `json:"username"`
	TenantID     string    `json:"tenant_id"`
	Timestamp    time.Time `json:"timestamp"`
	Provider     string    `json:"provider"`
	Model        string    `json:"model,omitempty"`
	Host         string    `json:"host"`
	Path         string    `json:"path"`
	StatusCode   int       `json:"status_code"`
	DurationMs   int64     `json:"duration_ms"`
	InputTokens  int       `json:"input_tokens,omitempty"`
	OutputTokens int       `json:"output_tokens,omitempty"`
	TotalTokens  int       `json:"total_tokens,omitempty"`
	UserPrompt   string    `json:"user_prompt,omitempty"`
	AIResponse   string    `json:"ai_response,omitempty"`
	Streaming    bool      `json:"streaming,omitempty"`
	Verdict      string    `json:"verdict,omitempty"`
	Detection    string    `json:"detection,omitempty"`
	MatchedRules []string  `json:"matched_rules,omitempty"`
}

// FleetStore stores fleet devices (PG or in-memory) and usage events (always in-memory).
type FleetStore struct {
	db *sql.DB // nil = in-memory mode

	mu      sync.RWMutex
	devices map[string]*FleetDevice // in-memory fallback
	events  []UsageEvent            // ring buffer, newest last
}

const maxFleetEvents = 1000

func NewFleetStore() *FleetStore {
	return &FleetStore{
		devices: make(map[string]*FleetDevice),
	}
}

// NewPGFleetStore creates a PostgreSQL-backed fleet store. Devices are persisted;
// usage events remain in the in-memory ring buffer.
func NewPGFleetStore(db *sql.DB) *FleetStore {
	return &FleetStore{db: db}
}

// RegisterDevice upserts a device record. Used during enrollment.
func (fs *FleetStore) RegisterDevice(dev *FleetDevice) {
	if fs.db != nil {
		fs.registerDevicePG(dev)
		return
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if existing, ok := fs.devices[dev.DeviceID]; ok {
		existing.Hostname = dev.Hostname
		existing.OS = dev.OS
		existing.OSVersion = dev.OSVersion
		existing.Username = dev.Username
		existing.Email = dev.Email
		existing.TenantID = dev.TenantID
		existing.AppID = dev.AppID
		existing.LastSeenAt = dev.LastSeenAt
	} else {
		fs.devices[dev.DeviceID] = dev
	}
}

func (fs *FleetStore) registerDevicePG(dev *FleetDevice) {
	_, _ = fs.db.Exec(`
		INSERT INTO demo.fleet_devices (device_id, hostname, os, os_version, username, email, tenant_id, app_id, enrolled_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (device_id) DO UPDATE SET
			hostname = EXCLUDED.hostname,
			os = EXCLUDED.os,
			os_version = EXCLUDED.os_version,
			username = EXCLUDED.username,
			email = EXCLUDED.email,
			tenant_id = EXCLUDED.tenant_id,
			app_id = EXCLUDED.app_id,
			last_seen_at = EXCLUDED.last_seen_at`,
		dev.DeviceID, dev.Hostname, dev.OS, dev.OSVersion, dev.Username, dev.Email,
		dev.TenantID, dev.AppID, dev.EnrolledAt, dev.LastSeenAt)
}

// RecordUsage ingests a usage event and updates device metadata.
func (fs *FleetStore) RecordUsage(ev UsageEvent) {
	if fs.db != nil {
		fs.recordUsagePG(ev)
	} else {
		fs.recordUsageMem(ev)
	}

	// Events always go to the in-memory ring buffer.
	fs.mu.Lock()
	if len(fs.events) >= maxFleetEvents {
		fs.events = fs.events[1:]
	}
	fs.events = append(fs.events, ev)
	fs.mu.Unlock()
}

func (fs *FleetStore) recordUsagePG(ev UsageEvent) {
	_, _ = fs.db.Exec(`
		INSERT INTO demo.fleet_devices (device_id, hostname, os, os_version, username, email, tenant_id, app_id, enrolled_at, last_seen_at, total_requests, total_tokens_in, total_tokens_out)
		VALUES ($1, $2, '', '', $3, '', $4, '', $5, $5, 1, $6, $7)
		ON CONFLICT (device_id) DO UPDATE SET
			last_seen_at = $5,
			total_requests = demo.fleet_devices.total_requests + 1,
			total_tokens_in = demo.fleet_devices.total_tokens_in + $6,
			total_tokens_out = demo.fleet_devices.total_tokens_out + $7,
			hostname = CASE WHEN $2 != '' THEN $2 ELSE demo.fleet_devices.hostname END,
			username = CASE WHEN $3 != '' THEN $3 ELSE demo.fleet_devices.username END`,
		ev.DeviceID, ev.Hostname, ev.Username, ev.TenantID, ev.Timestamp, ev.InputTokens, ev.OutputTokens)
}

func (fs *FleetStore) recordUsageMem(ev UsageEvent) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	dev, ok := fs.devices[ev.DeviceID]
	if !ok {
		dev = &FleetDevice{
			DeviceID:   ev.DeviceID,
			Hostname:   ev.Hostname,
			Username:   ev.Username,
			TenantID:   ev.TenantID,
			EnrolledAt: ev.Timestamp,
		}
		fs.devices[ev.DeviceID] = dev
	}
	dev.LastSeenAt = ev.Timestamp
	dev.TotalRequests++
	dev.TotalTokensIn += ev.InputTokens
	dev.TotalTokensOut += ev.OutputTokens
	if ev.Hostname != "" {
		dev.Hostname = ev.Hostname
	}
	if ev.Username != "" {
		dev.Username = ev.Username
		// Email is set only during enrollment (RegisterDevice); don't overwrite
		// it with the raw username from usage events.
	}
}

// Devices returns all devices for a tenant, sorted by last_seen descending.
// Returns empty if tenantID is empty (never leak cross-tenant data).
func (fs *FleetStore) Devices(tenantID string) []FleetDevice {
	if tenantID == "" {
		return nil
	}
	if fs.db != nil {
		return fs.devicesPG(tenantID)
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	var out []FleetDevice
	for _, d := range fs.devices {
		if d.TenantID == tenantID {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt.After(out[j].LastSeenAt)
	})
	return out
}

func (fs *FleetStore) devicesPG(tenantID string) []FleetDevice {
	rows, err := fs.db.Query(`SELECT device_id, hostname, os, os_version, username, email,
		tenant_id, app_id, enrolled_at, last_seen_at, total_requests, total_tokens_in,
		total_tokens_out, COALESCE(version, ''), COALESCE(role, '')
		FROM demo.fleet_devices WHERE tenant_id = $1 ORDER BY last_seen_at DESC`, tenantID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []FleetDevice
	for rows.Next() {
		var d FleetDevice
		if err := rows.Scan(&d.DeviceID, &d.Hostname, &d.OS, &d.OSVersion, &d.Username, &d.Email,
			&d.TenantID, &d.AppID, &d.EnrolledAt, &d.LastSeenAt, &d.TotalRequests, &d.TotalTokensIn,
			&d.TotalTokensOut, &d.Version, &d.Role); err != nil {
			continue
		}
		out = append(out, d)
	}
	return out
}

// SetDeviceVersion updates the version field on a device.
func (fs *FleetStore) SetDeviceVersion(deviceID, version string) {
	if fs.db != nil {
		_, _ = fs.db.Exec(`UPDATE demo.fleet_devices SET version = $1 WHERE device_id = $2`, version, deviceID)
		return
	}
	fs.mu.Lock()
	if dev, ok := fs.devices[deviceID]; ok {
		dev.Version = version
	}
	fs.mu.Unlock()
}

// SetDeviceRole updates the role field on a device.
func (fs *FleetStore) SetDeviceRole(deviceID, role string) bool {
	if fs.db != nil {
		res, err := fs.db.Exec(`UPDATE demo.fleet_devices SET role = $1 WHERE device_id = $2`, role, deviceID)
		if err != nil {
			return false
		}
		n, _ := res.RowsAffected()
		return n > 0
	}
	fs.mu.Lock()
	dev, ok := fs.devices[deviceID]
	if ok {
		dev.Role = role
	}
	fs.mu.Unlock()
	return ok
}

// GetDeviceRole returns the assigned enforcement role for a device, or "".
func (fs *FleetStore) GetDeviceRole(deviceID string) string {
	if fs.db != nil {
		var role sql.NullString
		_ = fs.db.QueryRow(`SELECT role FROM demo.fleet_devices WHERE device_id = $1`, deviceID).Scan(&role)
		return role.String
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if dev, ok := fs.devices[deviceID]; ok {
		return dev.Role
	}
	return ""
}

// RecentActivity returns the most recent n events for a tenant.
// Returns empty if tenantID is empty (never leak cross-tenant data).
func (fs *FleetStore) RecentActivity(tenantID string, n int) []UsageEvent {
	if tenantID == "" {
		return nil
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	var out []UsageEvent
	for i := len(fs.events) - 1; i >= 0 && len(out) < n; i-- {
		ev := fs.events[i]
		if ev.TenantID == tenantID {
			out = append(out, ev)
		}
	}
	return out
}

// RecentActivityFiltered returns filtered and paginated events.
// Also returns the total count of matching events (before offset/limit).
func (fs *FleetStore) RecentActivityFiltered(tenantID string, limit, offset int, provider, model, user, status, verdict, search string) ([]UsageEvent, int) {
	if tenantID == "" {
		return nil, 0
	}
	searchLower := strings.ToLower(search)
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	var matched []UsageEvent
	for i := len(fs.events) - 1; i >= 0; i-- {
		ev := fs.events[i]
		if ev.TenantID != tenantID {
			continue
		}
		if provider != "" && !strings.EqualFold(ev.Provider, provider) {
			continue
		}
		if model != "" && !strings.EqualFold(ev.Model, model) {
			continue
		}
		if user != "" && !strings.EqualFold(ev.Username, user) {
			continue
		}
		if status == "ok" && ev.StatusCode >= 400 {
			continue
		}
		if status == "error" && (ev.StatusCode == 0 || ev.StatusCode < 400) {
			continue
		}
		if verdict != "" && !strings.EqualFold(ev.Verdict, verdict) {
			continue
		}
		if searchLower != "" {
			hay := strings.ToLower(ev.Provider + " " + ev.Model + " " + ev.Username + " " + ev.Host + " " + ev.Path + " " + ev.UserPrompt + " " + ev.AIResponse + " " + ev.Verdict)
			if !strings.Contains(hay, searchLower) {
				continue
			}
		}
		matched = append(matched, ev)
	}
	total := len(matched)
	if offset >= total {
		return nil, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total
}

// --- HTTP handlers ---

// handleClientUsage ingests usage reports from WCF clients.
// POST /api/client/usage
func (s *demoServer) handleClientUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}

	var req struct {
		DeviceID     string   `json:"device_id"`
		Hostname     string   `json:"hostname"`
		Username     string   `json:"username"`
		AppID        string   `json:"app_id"`
		Version      string   `json:"version,omitempty"`
		Provider     string   `json:"provider"`
		Model        string   `json:"model,omitempty"`
		Host         string   `json:"host"`
		Path         string   `json:"path"`
		StatusCode   int      `json:"status_code"`
		DurationMs   int64    `json:"duration_ms"`
		InputTokens  int      `json:"input_tokens,omitempty"`
		OutputTokens int      `json:"output_tokens,omitempty"`
		TotalTokens  int      `json:"total_tokens,omitempty"`
		UserPrompt   string   `json:"user_prompt,omitempty"`
		AIResponse   string   `json:"ai_response,omitempty"`
		Streaming    bool     `json:"streaming,omitempty"`
		Verdict      string   `json:"verdict,omitempty"`
		Detection    string   `json:"detection,omitempty"`
		MatchedRules []string `json:"matched_rules,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if req.AppID == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id is required"})
		return
	}

	// Resolve tenant from app_id.
	rec, ok := s.rt.orgRegistry.GetByAppID(req.AppID)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	// Require a bearer token scoped to this tenant.
	if err := s.authClientTenant(r, rec); err != nil {
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}

	// Update device version if provided.
	if req.Version != "" {
		s.rt.fleetStore.SetDeviceVersion(req.DeviceID, req.Version)
	}

	ev := UsageEvent{
		DeviceID:     req.DeviceID,
		Hostname:     req.Hostname,
		Username:     req.Username,
		TenantID:     rec.TenantID,
		Timestamp:    time.Now(),
		Provider:     req.Provider,
		Model:        req.Model,
		Host:         req.Host,
		Path:         req.Path,
		StatusCode:   req.StatusCode,
		DurationMs:   req.DurationMs,
		InputTokens:  req.InputTokens,
		OutputTokens: req.OutputTokens,
		TotalTokens:  req.TotalTokens,
		UserPrompt:   req.UserPrompt,
		AIResponse:   req.AIResponse,
		Streaming:    req.Streaming,
		Verdict:      req.Verdict,
		Detection:    req.Detection,
		MatchedRules: req.MatchedRules,
	}

	s.rt.fleetStore.RecordUsage(ev)

	// Bridge: write audit record so the dashboard works for provisioned tenants.
	if s.rt.auditWriter != nil {
		s.writeUsageAuditRecord(ev, rec)
	}

	writeJSON(w, 200, map[string]any{"ok": true})
}

// writeUsageAuditRecord bridges client usage events into the audit store so
// the dashboard works for provisioned tenants (stats, decisions, etc.).
func (s *demoServer) writeUsageAuditRecord(ev UsageEvent, rec *OrgRecord) {
	verdict := ev.Verdict
	if verdict == "" {
		verdict = "allow"
	}
	reasonCode := "client_reported"
	if ev.Detection != "" {
		reasonCode = ev.Detection
	}

	// HMAC the identity for privacy (same approach as real audit records).
	identHMAC := sha256.Sum256([]byte(ev.Username + "@" + rec.TenantID))

	model := ev.Model
	if model == "" {
		model = ev.Provider
	}

	ar := &audit.Record{
		ID:                    uuid.New().String(),
		Ts:                    ev.Timestamp,
		Tenant:                rec.TenantID,
		IdentityHMAC:          identHMAC[:],
		AuthMethod:            "app_id",
		Role:                  "default",
		PolicyVersion:         "client",
		CatalogVersion:        "client",
		Model:                 model,
		ToolsRequested:        []string{},
		ToolsStripped:         []string{},
		ToolCallsEmitted:      []audit.ToolCallEntry{},
		DetectionVerdict:      verdict,
		DetectionRulesMatched: ev.MatchedRules,
		Verdict:               verdict,
		VerdictSource:         "client",
		VerdictReasonCode:     reasonCode,
		LatencyMs:             int(ev.DurationMs),
	}
	s.rt.auditWriter.Write(ar)

	// Also push to the SSE feed if available.
	if s.rt.auditFeed != nil {
		s.rt.auditFeed.Notify(*ar)
	}
}

// handleAdminDevices returns the list of enrolled devices.
// GET /api/admin/devices?tenant_id=...
func (s *demoServer) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	tenantID := r.URL.Query().Get("tenant_id")
	devices := s.rt.fleetStore.Devices(tenantID)
	if devices == nil {
		devices = []FleetDevice{}
	}
	writeJSON(w, 200, map[string]any{
		"devices": devices,
		"total":   len(devices),
	})
}

// handleAdminActivity returns recent AI usage events with optional filtering.
// GET /api/admin/activity?tenant_id=...&limit=50&provider=...&model=...&user=...&status=...
func (s *demoServer) handleAdminActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	tenantID := r.URL.Query().Get("tenant_id")
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, ok := parsePositiveInt(l); ok && n <= 500 {
			limit = n
		}
	}
	offset := 0
	if o := r.URL.Query().Get("offset"); o != "" {
		if n, ok := parsePositiveInt(o); ok {
			offset = n
		}
	}

	filterProvider := r.URL.Query().Get("provider")
	filterModel := r.URL.Query().Get("model")
	filterUser := r.URL.Query().Get("user")
	filterStatus := r.URL.Query().Get("status")   // "ok" or "error"
	filterVerdict := r.URL.Query().Get("verdict") // "allow", "block", etc.
	filterSearch := r.URL.Query().Get("search")

	events, matchedTotal := s.rt.fleetStore.RecentActivityFiltered(tenantID, limit, offset, filterProvider, filterModel, filterUser, filterStatus, filterVerdict, filterSearch)
	if events == nil {
		events = []UsageEvent{}
	}

	// Collect unique values for filter dropdowns.
	allEvents := s.rt.fleetStore.RecentActivity(tenantID, 500)
	providers := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Provider })
	models := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Model })
	users := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Username })
	verdicts := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Verdict })
	totalUnfiltered := len(allEvents)

	writeJSON(w, 200, map[string]any{
		"events":        events,
		"total":         len(events),
		"matched_total": matchedTotal,
		"all_total":     totalUnfiltered,
		"filters": map[string]any{
			"providers": providers,
			"models":    models,
			"users":     users,
			"verdicts":  verdicts,
		},
	})
}

func uniqueStrings(events []UsageEvent, extract func(UsageEvent) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, ev := range events {
		v := extract(ev)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// PUT /api/admin/device-role — assign an enforcement role to a device.
func (s *demoServer) handleAdminDeviceRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		DeviceID string `json:"device_id"`
		Role     string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.DeviceID == "" {
		writeJSON(w, 400, map[string]string{"error": "device_id required"})
		return
	}
	if !s.rt.fleetStore.SetDeviceRole(req.DeviceID, req.Role) {
		writeJSON(w, 404, map[string]string{"error": "device not found"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "device_id": req.DeviceID, "role": req.Role})
}

func parsePositiveInt(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n > 0
}

// MonitoredTool represents a custom AI tool/domain added by an admin.
type MonitoredTool struct {
	ID        string    `json:"id"`
	Domain    string    `json:"domain"`
	Name      string    `json:"name"`
	Category  string    `json:"category"` // "sanctioned", "unsanctioned", "blocked"
	AddedBy   string    `json:"added_by,omitempty"`
	AddedAt   time.Time `json:"added_at"`
	TenantID  string    `json:"tenant_id"`
	IsBuiltin bool      `json:"is_builtin"`
}

// builtinTools are the default AI services we monitor out of the box.
var builtinTools = []MonitoredTool{
	{ID: "chatgpt", Domain: "chatgpt.com", Name: "ChatGPT", Category: "sanctioned", IsBuiltin: true},
	{ID: "claude", Domain: "claude.ai", Name: "Claude", Category: "sanctioned", IsBuiltin: true},
	{ID: "gemini", Domain: "gemini.google.com", Name: "Gemini", Category: "sanctioned", IsBuiltin: true},
	{ID: "copilot", Domain: "copilot.microsoft.com", Name: "Microsoft Copilot", Category: "sanctioned", IsBuiltin: true},
	{ID: "perplexity", Domain: "perplexity.ai", Name: "Perplexity", Category: "sanctioned", IsBuiltin: true},
	{ID: "deepseek", Domain: "chat.deepseek.com", Name: "DeepSeek", Category: "unsanctioned", IsBuiltin: true},
	{ID: "grok", Domain: "grok.com", Name: "Grok", Category: "sanctioned", IsBuiltin: true},
	{ID: "groq", Domain: "groq.com", Name: "Groq", Category: "sanctioned", IsBuiltin: true},
	{ID: "mistral", Domain: "chat.mistral.ai", Name: "Mistral", Category: "sanctioned", IsBuiltin: true},
	{ID: "poe", Domain: "poe.com", Name: "Poe", Category: "unsanctioned", IsBuiltin: true},
	{ID: "you", Domain: "you.com", Name: "You.com", Category: "unsanctioned", IsBuiltin: true},
	{ID: "aistudio", Domain: "aistudio.google.com", Name: "AI Studio", Category: "sanctioned", IsBuiltin: true},
}

// ToolsStore manages monitored AI tools per tenant (in-memory).
type ToolsStore struct {
	mu    sync.RWMutex
	tools map[string][]MonitoredTool // tenantID → custom tools
}

func NewToolsStore() *ToolsStore {
	return &ToolsStore{tools: make(map[string][]MonitoredTool)}
}

func (ts *ToolsStore) List(tenantID string) []MonitoredTool {
	ts.mu.RLock()
	custom := ts.tools[tenantID]
	ts.mu.RUnlock()
	out := make([]MonitoredTool, 0, len(builtinTools)+len(custom))
	for _, b := range builtinTools {
		t := b
		t.TenantID = tenantID
		out = append(out, t)
	}
	out = append(out, custom...)
	return out
}

func (ts *ToolsStore) Add(tenantID string, tool MonitoredTool) MonitoredTool {
	tool.ID = uuid.New().String()[:8]
	tool.TenantID = tenantID
	tool.AddedAt = time.Now()
	tool.IsBuiltin = false
	ts.mu.Lock()
	ts.tools[tenantID] = append(ts.tools[tenantID], tool)
	ts.mu.Unlock()
	return tool
}

func (ts *ToolsStore) Remove(tenantID, toolID string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	list := ts.tools[tenantID]
	for i, t := range list {
		if t.ID == toolID {
			ts.tools[tenantID] = append(list[:i], list[i+1:]...)
			return true
		}
	}
	return false
}

func (ts *ToolsStore) UpdateCategory(tenantID, toolID, category string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	// Check custom tools first.
	for i, t := range ts.tools[tenantID] {
		if t.ID == toolID {
			ts.tools[tenantID][i].Category = category
			return true
		}
	}
	return false
}

// handleAdminTools manages the list of monitored AI tools.
// GET    /api/admin/tools?tenant_id=...
// POST   /api/admin/tools  {"domain":"...", "name":"...", "category":"..."}
// DELETE /api/admin/tools?tenant_id=...&id=...
func (s *demoServer) handleAdminTools(w http.ResponseWriter, r *http.Request) {
	tenantID := r.URL.Query().Get("tenant_id")
	if tenantID == "" {
		writeJSON(w, 400, map[string]string{"error": "tenant_id required"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		tools := s.rt.toolsStore.List(tenantID)
		writeJSON(w, 200, map[string]any{"tools": tools, "total": len(tools)})

	case http.MethodPost:
		var req struct {
			Domain   string `json:"domain"`
			Name     string `json:"name"`
			Category string `json:"category"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		if req.Domain == "" {
			writeJSON(w, 400, map[string]string{"error": "domain is required"})
			return
		}
		if req.Name == "" {
			req.Name = req.Domain
		}
		if req.Category == "" {
			req.Category = "unsanctioned"
		}
		tool := s.rt.toolsStore.Add(tenantID, MonitoredTool{
			Domain:   req.Domain,
			Name:     req.Name,
			Category: req.Category,
		})
		writeJSON(w, 201, tool)

	case http.MethodDelete:
		toolID := r.URL.Query().Get("id")
		if toolID == "" {
			writeJSON(w, 400, map[string]string{"error": "id required"})
			return
		}
		if !s.rt.toolsStore.Remove(tenantID, toolID) {
			writeJSON(w, 404, map[string]string{"error": "tool not found or is built-in"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	default:
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
	}
}

// handleAdminFleetSummary returns aggregated fleet stats.
// GET /api/admin/fleet?tenant_id=...
func (s *demoServer) handleAdminFleetSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	tenantID := r.URL.Query().Get("tenant_id")
	devices := s.rt.fleetStore.Devices(tenantID)

	var totalReqs, totalIn, totalOut, online int
	providerCounts := map[string]int{}
	cutoff := time.Now().Add(-5 * time.Minute)
	for _, d := range devices {
		totalReqs += d.TotalRequests
		totalIn += d.TotalTokensIn
		totalOut += d.TotalTokensOut
		if d.LastSeenAt.After(cutoff) {
			online++
		}
	}

	// Count by provider from recent events.
	events := s.rt.fleetStore.RecentActivity(tenantID, 500)
	for _, ev := range events {
		if ev.Provider != "" {
			providerCounts[ev.Provider]++
		}
	}

	// Build sorted provider list.
	type provEntry struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	var providers []provEntry
	for k, v := range providerCounts {
		providers = append(providers, provEntry{k, v})
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Count > providers[j].Count })

	writeJSON(w, 200, map[string]any{
		"total_devices":    len(devices),
		"online_devices":   online,
		"total_requests":   totalReqs,
		"total_tokens_in":  totalIn,
		"total_tokens_out": totalOut,
		"providers":        providers,
	})
}
