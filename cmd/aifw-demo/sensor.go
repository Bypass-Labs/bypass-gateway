// sensor.go — browser-sensor bundle + event-ingestion endpoints.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"
	"unicode"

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
	ID        string   `json:"id,omitempty"`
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

const (
	maxSensorEventBodyBytes = 1 << 20
	maxSensorEventBatch     = 100
	maxSensorEventIDBytes   = 64
	maxSensorTimestampBytes = 64
	maxSensorModelRunes     = 128
	maxSensorRoleRunes      = 128
	maxSensorRuleIDs        = 64
	maxSensorRuleIDRunes    = 128
	maxSensorEmailRunes     = 320
	sensorEnqueueTimeout    = 2 * time.Second
)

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
	rec, err := s.rt.orgRegistry.LookupByAppID(r.Context(), appID)
	if errors.Is(err, ErrOrgNotFound) {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization registry unavailable"})
		return
	}
	// Require a bearer token scoped to this tenant (before touching roleMgr).
	if err := s.authClientTenant(r, rec); err != nil {
		if errors.Is(err, errClientAuthUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "client authentication unavailable"})
			return
		}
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

	// Auth: a normal, device-bound client access token.
	token := requestBearer(r)
	if token == "" {
		writeJSON(w, 401, map[string]string{"error": "missing bearer token"})
		return
	}
	claims, err := s.rt.orgSigner.VerifyJWT(token)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": "invalid token"})
		return
	}
	if use, _ := claims["token_use"].(string); use != "" && use != tokenUseAccess {
		writeJSON(w, 401, map[string]string{"error": "invalid token scope"})
		return
	}

	// Extract tenant from claims.
	tenantFromClaims, err := claimTenantID(claims["aud"])
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": "invalid token audience"})
		return
	}
	tenantFromClaims, err = normalizeSensorTenant(tenantFromClaims)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": "invalid token audience"})
		return
	}
	deviceFromClaims, _ := claims["device_id"].(string)
	deviceFromClaims = strings.TrimSpace(deviceFromClaims)
	if !validDeviceID.MatchString(deviceFromClaims) {
		writeJSON(w, 401, map[string]string{"error": "device-bound token required"})
		return
	}
	if s.rt.fleetStore == nil || !s.rt.fleetStore.HasDevice(tenantFromClaims, deviceFromClaims) {
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	if s.rt.auditWriter == nil || len(s.rt.auditHMACKey) != sha256.Size {
		writeJSON(w, 503, map[string]string{"error": "audit persistence unavailable"})
		return
	}

	var req sensorEventsReq
	r.Body = http.MaxBytesReader(w, r.Body, maxSensorEventBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid json"})
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, 400, map[string]string{"error": "invalid json"})
		return
	}
	if len(req.Events) == 0 || len(req.Events) > maxSensorEventBatch {
		writeJSON(w, 400, map[string]string{"error": fmt.Sprintf("events must contain 1 to %d items", maxSensorEventBatch)})
		return
	}

	subjectFromClaims, _ := claims["sub"].(string)
	if strings.TrimSpace(subjectFromClaims) == "" {
		writeJSON(w, 401, map[string]string{"error": "token subject required"})
		return
	}
	identityHMAC := demoAuditPseudonym(
		s.rt.auditHMACKey,
		tenantFromClaims,
		"identity",
		subjectFromClaims+"\x00"+deviceFromClaims,
	)
	remoteIP := r.RemoteAddr
	if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil {
		remoteIP = host
	}
	sourceIPHMAC := demoAuditPseudonym(s.rt.auditHMACKey, tenantFromClaims, "source_ip", remoteIP)

	type preparedSensorEvent struct {
		event           sensorEvent
		reportedVerdict string
		record          audit.Record
	}
	prepared := make([]preparedSensorEvent, 0, len(req.Events))
	seenEventIDs := make(map[string]struct{}, len(req.Events))
	rejected := 0
	for _, rawEvent := range req.Events {
		ev, expectedVerdict, normalizeErr := normalizeSensorEvent(rawEvent, tenantFromClaims, deviceFromClaims)
		if normalizeErr != nil {
			rejected++
			continue
		}

		rec := audit.Record{
			ID:                    ev.ID,
			Ts:                    time.Now().UTC(),
			Tenant:                tenantFromClaims,
			IdentityHMAC:          identityHMAC,
			AuthMethod:            "sensor-jwt",
			SourceIPHMAC:          sourceIPHMAC,
			Role:                  ev.Role,
			PolicyVersion:         "sensor-v1",
			CatalogVersion:        "sensor-v1",
			Model:                 ev.Model,
			DetectionVerdict:      "unverified",
			DetectionRulesMatched: append([]string(nil), ev.RuleIDs...),
			Verdict:               "observe",
			VerdictSource:         "sensor_unverified",
			VerdictReasonCode:     "client_reported_" + ev.Type,
		}
		if validationErr := audit.ValidateRecord(&rec); validationErr != nil {
			rejected++
			continue
		}
		if _, duplicate := seenEventIDs[rec.ID]; duplicate {
			rejected++
			continue
		}
		seenEventIDs[rec.ID] = struct{}{}
		prepared = append(prepared, preparedSensorEvent{event: ev, reportedVerdict: expectedVerdict, record: rec})
	}

	records := make([]*audit.Record, len(prepared))
	for i := range prepared {
		records[i] = &prepared[i].record
	}
	enqueueCtx, cancel := context.WithTimeout(r.Context(), sensorEnqueueTimeout)
	err = s.rt.auditWriter.EnqueueBatchDurable(enqueueCtx, records)
	cancel()
	if err != nil {
		rejected += len(prepared)
		writeJSON(w, 503, map[string]any{
			"accepted": 0,
			"rejected": rejected,
			"error":    "audit persistence backpressure",
		})
		return
	}

	for i := range prepared {
		item := &prepared[i]
		// Update fleet device counters for block/allow events only.
		// Discovery events ("visited an AI domain") should not create
		// fleet usage records — those come from REPORT_USAGE via
		// /api/client/usage with full data (model, tokens, prompt, etc.).
		ev := item.event
		if ev.Type != "discovery" && s.rt.fleetStore != nil {
			if usageErr := s.rt.fleetStore.RecordUsageContext(r.Context(), UsageEvent{
				RequestID: item.record.ID,
				DeviceID:  ev.DeviceID,
				Username:  subjectFromClaims,
				TenantID:  tenantFromClaims,
				Timestamp: time.Now().UTC(),
				Provider:  ev.Domain,
				Model:     ev.Model,
				Verdict:   item.reportedVerdict,
			}); usageErr != nil {
				logger := s.rt.logger
				if logger == nil {
					logger = slog.Default()
				}
				logger.Warn("sensor fleet telemetry update failed",
					"tenant", tenantFromClaims,
					"device_id", ev.DeviceID,
					"request_id", item.record.ID,
					"err", usageErr,
				)
			}
		}
	}

	writeJSON(w, 200, map[string]any{"accepted": len(prepared), "rejected": rejected})
}

func normalizeSensorEvent(ev sensorEvent, tenantFromClaims, deviceFromClaims string) (sensorEvent, string, error) {
	tenantID, err := normalizeSensorTenant(ev.Tenant)
	if err != nil || tenantID != tenantFromClaims {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor tenant")
	}
	ev.Tenant = tenantID

	deviceID := strings.TrimSpace(ev.DeviceID)
	if !validDeviceID.MatchString(deviceID) || deviceID != deviceFromClaims {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor device")
	}
	ev.DeviceID = deviceID

	domain, err := normalizeToolDomain(ev.Domain)
	if err != nil {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor domain: %w", err)
	}
	ev.Domain = domain

	timestamp := strings.TrimSpace(ev.Timestamp)
	if timestamp == "" || len(timestamp) > maxSensorTimestampBytes {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor timestamp")
	}
	parsedTimestamp, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor timestamp: %w", err)
	}
	ev.Timestamp = parsedTimestamp.UTC().Format(time.RFC3339Nano)

	ev.Type = strings.ToLower(strings.TrimSpace(ev.Type))
	expectedVerdict := "allow"
	switch ev.Type {
	case "discovery", "allow":
	case "block":
		expectedVerdict = "block"
	default:
		return sensorEvent{}, "", fmt.Errorf("invalid sensor event type")
	}
	ev.Verdict = strings.ToLower(strings.TrimSpace(ev.Verdict))
	if ev.Verdict != "" && ev.Verdict != expectedVerdict {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor verdict")
	}
	if ev.Verdict == "" {
		ev.Verdict = expectedVerdict
	}

	eventID := strings.TrimSpace(ev.ID)
	if len(eventID) > maxSensorEventIDBytes {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor event id")
	}
	if eventID == "" {
		ev.ID = uuid.NewString()
	} else {
		parsedID, parseErr := uuid.Parse(eventID)
		if parseErr != nil {
			return sensorEvent{}, "", fmt.Errorf("invalid sensor event id: %w", parseErr)
		}
		ev.ID = parsedID.String()
	}

	model, err := normalizeSensorText(ev.Model, maxSensorModelRunes, true)
	if err != nil {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor model: %w", err)
	}
	ev.Model = model
	role, err := normalizeSensorText(ev.Role, maxSensorRoleRunes, true)
	if err != nil {
		return sensorEvent{}, "", fmt.Errorf("invalid sensor role: %w", err)
	}
	if role == "" {
		role = "default"
	}
	ev.Role = role

	ruleIDs, err := normalizeSensorRuleIDs(ev.RuleIDs)
	if err != nil {
		return sensorEvent{}, "", err
	}
	ev.RuleIDs = ruleIDs

	if strings.TrimSpace(ev.UserEmail) != "" {
		email, normalizeErr := normalizeSensorText(ev.UserEmail, maxSensorEmailRunes, false)
		if normalizeErr != nil {
			return sensorEvent{}, "", fmt.Errorf("invalid sensor user email: %w", normalizeErr)
		}
		email = normalizeIdentityEmail(email)
		if email == "" {
			return sensorEvent{}, "", fmt.Errorf("invalid sensor user email")
		}
		ev.UserEmail = email
	} else {
		ev.UserEmail = ""
	}

	return ev, expectedVerdict, nil
}

func normalizeSensorTenant(raw string) (string, error) {
	tenantID, err := normalizeToolTenant(raw)
	if err != nil {
		return "", err
	}
	for _, r := range tenantID {
		if unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid sensor tenant")
		}
	}
	return tenantID, nil
}

func normalizeSensorText(raw string, maxRunes int, allowEmpty bool) (string, error) {
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("value contains control characters")
		}
	}
	normalized := strings.Join(strings.Fields(raw), " ")
	if len([]rune(normalized)) > maxRunes {
		return "", fmt.Errorf("value is too long")
	}
	if !allowEmpty && normalized == "" {
		return "", fmt.Errorf("value is empty")
	}
	return normalized, nil
}

func normalizeSensorRuleIDs(raw []string) ([]string, error) {
	if len(raw) > maxSensorRuleIDs {
		return nil, fmt.Errorf("too many sensor rule ids")
	}
	if len(raw) == 0 {
		return nil, nil
	}
	normalized := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, rawID := range raw {
		ruleID, err := normalizeSensorText(rawID, maxSensorRuleIDRunes, false)
		if err != nil {
			return nil, fmt.Errorf("invalid sensor rule id: %w", err)
		}
		if _, duplicate := seen[ruleID]; duplicate {
			return nil, fmt.Errorf("duplicate sensor rule id")
		}
		seen[ruleID] = struct{}{}
		normalized = append(normalized, ruleID)
	}
	return normalized, nil
}
