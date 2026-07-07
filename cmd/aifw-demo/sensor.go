// sensor.go — browser-sensor bundle + event-ingestion endpoints.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

// ---------- types ----------

// sensorBundleResp is returned by GET /v1/sensor/bundle.
type sensorBundleResp struct {
	Version    string           `json:"version"`
	Rules      string           `json:"rules"` // base64-encoded starter.yaml
	Roles      []sensorRoleDTO  `json:"roles"`
	Adapters   sensorAdapters   `json:"adapters"`
	Normalizer sensorNormalizer `json:"normalizer"`
	Signature  string           `json:"signature"` // base64(ed25519(sha256(payload)))
}

type sensorRoleDTO struct {
	Name      string `json:"name"`
	Sensitive bool   `json:"sensitive"`
	When      string `json:"when,omitempty"`
}

type sensorAdapters struct {
	AIDomains []string `json:"ai_domains"`
}

type sensorNormalizer struct {
	Lowercase bool `json:"lowercase"`
}

// sensorEventsReq is the body of POST /v1/sensor/events.
type sensorEventsReq struct {
	Events []sensorEvent `json:"events"`
}

type sensorEvent struct {
	Type      string   `json:"type"` // "discovery" | "block" | "allow"
	Domain    string   `json:"domain"`
	Timestamp string   `json:"timestamp"` // RFC3339
	Tenant    string   `json:"tenant"`
	DeviceID  string   `json:"device_id,omitempty"`
	UserEmail string   `json:"user_email,omitempty"`
	Role      string   `json:"role,omitempty"`
	RuleIDs   []string `json:"rule_ids,omitempty"`
	Verdict   string   `json:"verdict,omitempty"` // "allow" | "block"
	Model     string   `json:"model,omitempty"`
}

// ---------- hardcoded AI domain list ----------

var aiDomains = []string{
	"chatgpt.com",
	"claude.ai",
	"gemini.google.com",
	"copilot.microsoft.com",
	"perplexity.ai",
	"chat.deepseek.com",
	"poe.com",
}

// ---------- GET /v1/sensor/bundle ----------

func (s *demoServer) handleSensorBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	appID := r.URL.Query().Get("app_id")
	if appID == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id query param required"})
		return
	}
	rec, ok := s.rt.orgRegistry.GetByAppID(appID)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	// Require a bearer token scoped to this tenant (before touching roleMgr).
	if err := s.authClientTenant(r, rec); err != nil {
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}

	// Build role DTOs (roleMgr may be nil when no admin UI is wired).
	var roles []sensorRoleDTO
	if rm := s.rt.roleMgr; rm != nil {
		rm.mu.RLock()
		roles = make([]sensorRoleDTO, len(rm.roles))
		for i, r := range rm.roles {
			roles[i] = sensorRoleDTO{Name: r.Name, Sensitive: r.Sensitive, When: r.When}
		}
		rm.mu.RUnlock()
	}

	bundle := sensorBundleResp{
		Rules:      base64.StdEncoding.EncodeToString(builtin.RawYAML()),
		Roles:      roles,
		Adapters:   sensorAdapters{AIDomains: aiDomains},
		Normalizer: sensorNormalizer{Lowercase: true},
	}

	// Hash the CONTENT (Version still empty) so the ETag/version is stable across
	// requests when nothing changed — a wall-clock Version made the ETag change
	// every second, so If-None-Match caching never hit. Version is derived from
	// the same content hash so it too is stable and changes only with content.
	payload, _ := json.Marshal(bundle)
	h := sha256.Sum256(payload)
	etag := `"` + hex.EncodeToString(h[:]) + `"`
	bundle.Version = hex.EncodeToString(h[:])[:16]

	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(304)
		return
	}

	// Sign: base64(ed25519.Sign(sha256(payload))).
	bundle.Signature = base64.StdEncoding.EncodeToString(s.rt.orgSigner.SignPayload(h[:]))

	w.Header().Set("ETag", etag)
	writeJSON(w, 200, bundle)
}

// ---------- POST /v1/sensor/events ----------

func (s *demoServer) handleSensorEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}

	// Auth: Bearer JWT.
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		writeJSON(w, 401, map[string]string{"error": "missing bearer token"})
		return
	}
	token := strings.TrimPrefix(auth, "Bearer ")
	claims, err := s.rt.orgSigner.VerifyJWT(token)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": fmt.Sprintf("invalid token: %v", err)})
		return
	}

	// Extract tenant from claims.
	tenantFromClaims := ""
	if aud, ok := claims["aud"].(string); ok {
		tenantFromClaims = strings.TrimPrefix(aud, "aifw://")
	}

	var req sensorEventsReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid json"})
		return
	}

	// Extract email from JWT claims for fleet attribution.
	emailFromClaims := ""
	if sub, ok := claims["sub"].(string); ok {
		emailFromClaims = sub
	}

	accepted, rejected := 0, 0
	for _, ev := range req.Events {
		// JWT tenant is authoritative. Reject events that claim a different tenant.
		if tenantFromClaims == "" {
			rejected++
			continue
		}
		if ev.Tenant != "" && ev.Tenant != tenantFromClaims {
			rejected++
			continue
		}
		tenant := tenantFromClaims

		verdict := ev.Verdict
		if verdict == "" {
			verdict = "allow"
		}

		rec := audit.Record{
			ID:                    uuid.New().String(),
			Ts:                    time.Now().UTC(),
			Tenant:                tenant,
			AuthMethod:            "sensor-jwt",
			Role:                  ev.Role,
			Model:                 ev.Model,
			DetectionVerdict:      verdict,
			DetectionRulesMatched: ev.RuleIDs,
			Verdict:               verdict,
			VerdictSource:         "sensor:" + ev.Type,
			VerdictReasonCode:     ev.Type,
		}

		if s.rt.auditWriter != nil {
			s.rt.auditWriter.Write(&rec)
		}
		if s.rt.auditFeed != nil {
			s.rt.auditFeed.Notify(rec)
		}

		// Update fleet device counters for block/allow events only.
		// Discovery events ("visited an AI domain") should not create
		// fleet usage records — those come from REPORT_USAGE via
		// /api/client/usage with full data (model, tokens, prompt, etc.).
		if ev.Type != "discovery" && ev.DeviceID != "" && s.rt.fleetStore != nil {
			s.rt.fleetStore.RecordUsage(UsageEvent{
				DeviceID:  ev.DeviceID,
				Username:  emailFromClaims,
				TenantID:  tenant,
				Timestamp: time.Now(),
				Provider:  ev.Domain,
				Model:     ev.Model,
				Verdict:   verdict,
			})
		}

		accepted++
	}

	writeJSON(w, 200, map[string]any{"accepted": accepted, "rejected": rejected})
}
