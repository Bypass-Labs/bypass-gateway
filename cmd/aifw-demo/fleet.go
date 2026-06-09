// fleet.go — in-memory device registry + usage store for admin fleet visibility.
package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"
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

// FleetStore is a thread-safe in-memory store for fleet devices and usage.
type FleetStore struct {
	mu      sync.RWMutex
	devices map[string]*FleetDevice // deviceID → device
	events  []UsageEvent            // ring buffer, newest last
}

const maxFleetEvents = 1000

func NewFleetStore() *FleetStore {
	return &FleetStore{
		devices: make(map[string]*FleetDevice),
	}
}

// RecordUsage ingests a usage event and updates device metadata.
func (fs *FleetStore) RecordUsage(ev UsageEvent) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	// Upsert device.
	dev, ok := fs.devices[ev.DeviceID]
	if !ok {
		dev = &FleetDevice{
			DeviceID:   ev.DeviceID,
			Hostname:   ev.Hostname,
			Username:   ev.Username,
			Email:      ev.Username,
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
		dev.Email = ev.Username
	}

	// Append event to ring buffer.
	if len(fs.events) >= maxFleetEvents {
		fs.events = fs.events[1:]
	}
	fs.events = append(fs.events, ev)
}

// Devices returns all devices for a tenant, sorted by last_seen descending.
func (fs *FleetStore) Devices(tenantID string) []FleetDevice {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	var out []FleetDevice
	for _, d := range fs.devices {
		if tenantID == "" || d.TenantID == tenantID {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt.After(out[j].LastSeenAt)
	})
	return out
}

// RecentActivity returns the most recent n events for a tenant.
func (fs *FleetStore) RecentActivity(tenantID string, n int) []UsageEvent {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	var out []UsageEvent
	// Walk backwards for newest first.
	for i := len(fs.events) - 1; i >= 0 && len(out) < n; i-- {
		ev := fs.events[i]
		if tenantID == "" || ev.TenantID == tenantID {
			out = append(out, ev)
		}
	}
	return out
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

	// Update device version if provided.
	if req.Version != "" {
		s.rt.fleetStore.mu.Lock()
		if dev, ok := s.rt.fleetStore.devices[req.DeviceID]; ok {
			dev.Version = req.Version
		}
		s.rt.fleetStore.mu.Unlock()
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
	writeJSON(w, 200, map[string]any{"ok": true})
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

// handleAdminActivity returns recent AI usage events.
// GET /api/admin/activity?tenant_id=...&limit=50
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
	events := s.rt.fleetStore.RecentActivity(tenantID, limit)
	if events == nil {
		events = []UsageEvent{}
	}
	writeJSON(w, 200, map[string]any{
		"events": events,
		"total":  len(events),
	})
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
	s.rt.fleetStore.mu.Lock()
	dev, ok := s.rt.fleetStore.devices[req.DeviceID]
	if ok {
		dev.Role = req.Role
	}
	s.rt.fleetStore.mu.Unlock()
	if !ok {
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
