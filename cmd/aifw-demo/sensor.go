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

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/google/uuid"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

// ---------- types ----------

// sensorBundleResp is returned by GET /v1/sensor/bundle.
type sensorBundleResp struct {
	AppID         string `json:"app_id"`
	Version       string `json:"version"`
	KeyID         string `json:"key_id"`
	SignedPayload string `json:"signed_payload"` // base64(exact sensorBundlePayload JSON bytes)
	Signature     string `json:"signature"`      // base64(ed25519(sha256(signed_payload bytes)))
	LegacyRules   string `json:"rules"`          // fail-closed upgrade guard for pre-signature extensions
}

const legacySensorFailClosedRules = `rules:
  - id: R-EN-PI-000
    pattern: '.+'
    severity: critical
    action: block
`

type sensorBundlePayload struct {
	AppID                  string                     `json:"app_id"`
	Version                string                     `json:"version"`
	BundleVersion          string                     `json:"bundle_version"`
	PolicyVersion          string                     `json:"policy_version"`
	AssignedRole           string                     `json:"assigned_role"`
	Rules                  string                     `json:"rules"` // base64-encoded starter.yaml
	CompiledRules          sensorCompiledRuleSet      `json:"compiled_rules"`
	Roles                  []sensorRoleDTO            `json:"roles"`
	Adapters               sensorAdapters             `json:"adapters"`
	Normalizer             sensorNormalizer           `json:"normalizer"`
	ApplicationPolicy      applicationpolicy.Snapshot `json:"application_policy"`
	ManagedRulePackVersion string                     `json:"managed_rule_pack_version"`
	ManagedRules           []clientManagedRuleDTO     `json:"managed_rules"`
	CustomRules            []clientCustomRuleDTO      `json:"custom_rules"`
	EvidenceProof          *evidenceProof             `json:"evidence_proof,omitempty"`
}

type sensorCompiledRuleSet struct {
	Regex  []sensorRegexRuleDTO `json:"regex"`
	Combos []sensorComboRuleDTO `json:"combos"`
}

type sensorRegexRuleDTO struct {
	ID       string `json:"id"`
	Pattern  string `json:"pattern"`
	Severity string `json:"severity"`
	Action   string `json:"action"`
}

type sensorComboRuleDTO struct {
	ID       string   `json:"id"`
	All      []string `json:"all"`
	Severity string   `json:"severity"`
	Action   string   `json:"action"`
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
	Lowercase   bool              `json:"lowercase"`
	Confusables map[string]string `json:"confusables"`
}

// sensorEventsReq is the body of POST /v1/sensor/events.
type sensorEventsReq struct {
	SchemaVersion int           `json:"schema_version,omitempty"`
	Events        []sensorEvent `json:"events"`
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
	// Block Activity context identifies the page where submission was stopped.
	// StatusCode is the local enforcement result, not an upstream HTTP response.
	Host                     string                        `json:"host,omitempty"`
	Path                     string                        `json:"path,omitempty"`
	StatusCode               int                           `json:"status_code,omitempty"`
	Version                  string                        `json:"version,omitempty"`
	PolicyVersion            string                        `json:"policy_version,omitempty"`
	BundleVersion            string                        `json:"bundle_version,omitempty"`
	ApplicationPolicyVersion string                        `json:"application_policy_version,omitempty"`
	ApplicationID            string                        `json:"application_id,omitempty"`
	ApplicationIntent        applicationpolicy.Intent      `json:"application_intent,omitempty"`
	ApplicationDisposition   applicationpolicy.Disposition `json:"application_disposition,omitempty"`
	ApplicationReason        string                        `json:"application_reason,omitempty"`
	RuleOutcomes             []runtimeRuleOutcome          `json:"rule_outcomes,omitempty"`
	EvidenceProof            *evidenceProof                `json:"evidence_proof,omitempty"`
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
	sensorEventSchemaV2     = 2
)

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
	// Evidence proofs are device-bound. Derive the device only from the signed
	// access token and require the same active enrollment used by event upload.
	claims, verifyErr := s.rt.orgSigner.VerifyJWT(requestBearer(r))
	deviceID, _ := claims["device_id"].(string)
	deviceID = strings.TrimSpace(deviceID)
	if verifyErr != nil || !validDeviceID.MatchString(deviceID) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "device-bound token required"})
		return
	}
	if err := s.authClientDevice(r, rec, deviceID); err != nil {
		if errors.Is(err, errClientAuthUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "client authentication unavailable"})
			return
		}
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	if s.rt.policyStore == nil || s.rt.toolsStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sensor policy service unavailable"})
		return
	}
	assignedRole := ""
	if s.rt.fleetStore != nil {
		assignedRole, err = s.rt.fleetStore.GetDeviceRoleContext(r.Context(), rec.TenantID, deviceID)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sensor role assignment unavailable"})
			return
		}
	}

	// Build the assigned role DTO and resolve only that role's managed-rule
	// exclusions. An unassigned browser is not a member of every tenant role.
	// Exclusions become disabled controls in the complete signed pack; they are
	// never omissions. roleMgr may be nil when no admin UI is wired.
	roles := make([]sensorRoleDTO, 0)
	excludedRuleIDs := map[string]bool{}
	excludedCats := map[string]bool{}
	assignedRoleFound := assignedRole == ""
	if rm := s.rt.roleMgr; rm != nil && assignedRole != "" {
		rm.mu.RLock()
		tenantRoles := rm.getRolesForTenant(rec.TenantID)
		for _, role := range tenantRoles {
			if role.Name == assignedRole {
				roles = append(roles, sensorRoleDTO{Name: role.Name, Sensitive: role.Sensitive, When: role.When})
				assignedRoleFound = true
				addManagedRuleExclusions(excludedRuleIDs, excludedCats,
					role.Perms.ExcludedRules, role.Perms.ExcludedCategories)
				break
			}
		}
		rm.mu.RUnlock()
	}
	if !assignedRoleFound {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "assigned sensor role is unavailable"})
		return
	}

	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), rec.TenantID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sensor policy snapshot unavailable"})
		return
	}
	tools, err := s.policyTools(r.Context(), rec.TenantID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sensor application inventory unavailable"})
		return
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "sensor application policy invalid"})
		return
	}
	applicationBytes, _ := json.Marshal(applications.Services)
	applicationHash := sha256.Sum256(applicationBytes)
	applications.Version = snapshot.Version + ".apps_" + hex.EncodeToString(applicationHash[:6])

	managed, custom := sensorRuntimeRulesWithExclusions(snapshot, excludedRuleIDs, excludedCats)
	domains := make([]string, 0, len(applications.Services)*2)
	for _, service := range applications.Services {
		domains = append(domains, service.Domain)
		domains = append(domains, service.Aliases...)
	}

	payload := sensorBundlePayload{
		AppID:                  appID,
		PolicyVersion:          snapshot.Version,
		AssignedRole:           assignedRole,
		Rules:                  base64.StdEncoding.EncodeToString(builtin.RawYAML()),
		CompiledRules:          sensorRulesForBrowser(builtin.MustLoad()),
		Roles:                  roles,
		Adapters:               sensorAdapters{AIDomains: domains},
		Normalizer:             sensorNormalizerForBrowser(),
		ApplicationPolicy:      applications,
		ManagedRulePackVersion: builtin.MustLoad().Version,
		ManagedRules:           managed,
		CustomRules:            custom,
	}

	// Derive the content version before encoding the authoritative signed bytes.
	// Consumers verify and parse SignedPayload directly, so they never need to
	// reproduce Go's JSON encoding or field ordering.
	versionSeed, err := json.Marshal(payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encode sensor bundle"})
		return
	}
	versionHash := sha256.Sum256(versionSeed)
	payload.Version = hex.EncodeToString(versionHash[:])[:16]
	payload.BundleVersion = "sb_" + hex.EncodeToString(versionHash[:16])
	proof, err := issueEvidenceProof(
		s.rt.orgSigner,
		rec.TenantID,
		deviceID,
		evidenceSurfaceSB,
		payload.PolicyVersion,
		payload.BundleVersion,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to sign sensor policy evidence"})
		return
	}
	payload.EvidenceProof = &proof
	signedPayload, err := json.Marshal(payload)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encode sensor bundle"})
		return
	}
	payloadHash := sha256.Sum256(signedPayload)
	keyID := s.rt.orgSigner.KeyID()
	etagSeed := append(append([]byte(keyID), 0), payloadHash[:]...)
	etagHash := sha256.Sum256(etagSeed)
	etag := `"` + hex.EncodeToString(etagHash[:]) + `"`

	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(304)
		return
	}

	bundle := sensorBundleResp{
		AppID:         payload.AppID,
		Version:       payload.Version,
		KeyID:         keyID,
		SignedPayload: base64.StdEncoding.EncodeToString(signedPayload),
		Signature:     base64.StdEncoding.EncodeToString(s.rt.orgSigner.SignPayload(payloadHash[:])),
		LegacyRules:   base64.StdEncoding.EncodeToString([]byte(legacySensorFailClosedRules)),
	}

	w.Header().Set("ETag", etag)
	writeJSON(w, 200, bundle)
}

func sensorRuntimeRules(snapshot tenantPolicySnapshot) ([]clientManagedRuleDTO, []clientCustomRuleDTO) {
	return sensorRuntimeRulesWithExclusions(snapshot, nil, nil)
}

func sensorRuntimeRulesWithExclusions(snapshot tenantPolicySnapshot, excludedRuleIDs, excludedCats map[string]bool) ([]clientManagedRuleDTO, []clientCustomRuleDTO) {
	ruleSet := builtin.MustLoad()
	managed := make([]clientManagedRuleDTO, 0, len(ruleSet.Rules)+len(ruleSet.Combos))
	appendManaged := func(id string, category rules.Category, severity rules.Severity, configured ruleAction, failClosed bool) {
		status := ruleStatusActive
		priority := rules.DefaultPriority(severity)
		if control, ok := snapshot.Document.ManagedRules[id]; ok {
			configured = control.ConfiguredAction
			status = control.Status
			if control.Priority > 0 {
				priority = control.Priority
			}
		}
		if managedRuleExcluded(id, string(category), failClosed, excludedRuleIDs, excludedCats) {
			status = ruleStatusDisabled
		}
		effective, _ := effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, false)
		managed = append(managed, clientManagedRuleDTO{
			ID: id, Version: ruleSet.Version, Status: status, ConfiguredAction: configured,
			EffectiveAction: effective, OverrideLocked: false, Priority: priority,
		})
	}
	for _, rule := range ruleSet.Rules {
		appendManaged(rule.ID, rule.Category, rule.Severity, managedRuleDefaultAction(rule.Severity, rule.FailClosed), rule.FailClosed)
	}
	for _, combo := range ruleSet.Combos {
		appendManaged(combo.ID, combo.Category, combo.Severity, managedRuleDefaultAction(combo.Severity, combo.FailClosed), combo.FailClosed)
	}
	custom := make([]clientCustomRuleDTO, 0, len(snapshot.Document.Rules))
	for _, rule := range snapshot.Document.Rules {
		if rule.Status != ruleStatusActive {
			continue
		}
		effective, _ := effectiveRuleAction(rule.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
		priority := ruleDefaultPriority(rule.Severity)
		if rule.Priority > 0 {
			priority = rule.Priority
		}
		custom = append(custom, clientCustomRuleDTO{
			ID: rule.ID, Version: rule.Version, Status: rule.Status,
			ConfiguredAction: rule.ConfiguredAction, EffectiveAction: effective, Priority: priority,
			Conditions: rule.Conditions, Exceptions: rule.Exceptions,
		})
	}
	return managed, custom
}

func sensorNormalizerForBrowser() sensorNormalizer {
	goMappings := normalizer.Confusables()
	confusables := make(map[string]string, len(goMappings))
	for source, replacement := range goMappings {
		confusables[string(source)] = replacement
	}
	return sensorNormalizer{Lowercase: true, Confusables: confusables}
}

func sensorRulesForBrowser(ruleSet *rules.RuleSet) sensorCompiledRuleSet {
	compiled := sensorCompiledRuleSet{
		Regex:  make([]sensorRegexRuleDTO, 0, len(ruleSet.Rules)),
		Combos: make([]sensorComboRuleDTO, 0, len(ruleSet.Combos)),
	}
	for _, rule := range ruleSet.Rules {
		compiled.Regex = append(compiled.Regex, sensorRegexRuleDTO{
			ID:       rule.ID,
			Pattern:  rule.Pattern,
			Severity: sensorSeverity(rule.Severity),
			Action:   sensorRuleAction(rule.FailClosed),
		})
	}
	for _, combo := range ruleSet.Combos {
		compiled.Combos = append(compiled.Combos, sensorComboRuleDTO{
			ID:       combo.ID,
			All:      append([]string(nil), combo.All...),
			Severity: sensorSeverity(combo.Severity),
			Action:   sensorRuleAction(combo.FailClosed),
		})
	}
	return compiled
}

func sensorRuleAction(failClosed bool) string {
	// Signed runtime controls, not the immutable detector pack, are
	// authoritative for lifecycle and action. Keep the compiled detector as a
	// flag-only matcher; effectiveCompiledRules promotes active controls to
	// Block when the tenant's signed effective_action says so. The separate
	// legacySensorFailClosedRules guard still protects pre-signature clients.
	_ = failClosed
	return "flag"
}

func sensorSeverity(severity rules.Severity) string {
	switch severity {
	case rules.SevLow:
		return "low"
	case rules.SevMedium:
		return "medium"
	case rules.SevHigh:
		return "high"
	case rules.SevCritical:
		return "critical"
	default:
		return "unknown"
	}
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
	active, credentialErr := s.deviceCredentialAuthorized(r.Context(), tenantFromClaims, deviceFromClaims, claims[deviceCredentialClaim])
	if credentialErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "client authentication unavailable"})
		return
	}
	if !active {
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
	if req.SchemaVersion != 0 && req.SchemaVersion != sensorEventSchemaV2 {
		writeJSON(w, 400, map[string]string{"error": "unsupported sensor event schema"})
		return
	}
	currentSchema := req.SchemaVersion == sensorEventSchemaV2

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
		normalizeEvent := normalizeSensorEvent
		if currentSchema {
			normalizeEvent = normalizeCurrentSensorEvent
		}
		ev, expectedVerdict, normalizeErr := normalizeEvent(rawEvent, tenantFromClaims, deviceFromClaims)
		if normalizeErr != nil {
			rejected++
			continue
		}
		if ev.PolicyVersion != "" {
			verifyEvidence := s.verifySensorPolicyEvidence
			if currentSchema {
				verifyEvidence = s.verifyCurrentSensorPolicyEvidence
			}
			if verifyErr := verifyEvidence(r.Context(), tenantFromClaims, ev); verifyErr != nil {
				rejected++
				continue
			}
		}

		rec := audit.Record{
			ID:                    ev.ID,
			Ts:                    time.Now().UTC(),
			Tenant:                tenantFromClaims,
			IdentityHMAC:          identityHMAC,
			AuthMethod:            "sensor-jwt",
			SourceIPHMAC:          sourceIPHMAC,
			Role:                  ev.Role,
			PolicyVersion:         sensorEvidenceVersion(ev.PolicyVersion, "sensor-v1"),
			CatalogVersion:        sensorEvidenceVersion(ev.BundleVersion, "sensor-v1"),
			Model:                 ev.Model,
			DetectionVerdict:      "unverified",
			DetectionRulesMatched: append([]string(nil), ev.RuleIDs...),
			Verdict:               "observe",
			VerdictSource:         "sensor_unverified",
			VerdictReasonCode:     sensorEvidenceVersion(ev.ApplicationReason, "client_reported_"+ev.Type),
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
	// Schema v2 is all-or-nothing.  The extension can therefore retry a batch
	// without guessing which individual records were durably accepted.
	if currentSchema && rejected != 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"schema_version": sensorEventSchemaV2,
			"accepted":       0,
			"rejected":       len(req.Events),
		})
		return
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
		// Only blocked submissions become sensor-owned Fleet Activity rows:
		// they never reach the provider and therefore cannot produce rich
		// REPORT_USAGE telemetry. Allowed/monitored calls are recorded through
		// /api/client/usage; adding their sparse sensor event here would count
		// one user request twice. All event types remain in the audit chain.
		ev := item.event
		if ev.Type == "block" && s.rt.fleetStore != nil {
			usageEvent := UsageEvent{
				RequestID:                item.record.ID,
				DeviceID:                 ev.DeviceID,
				Username:                 subjectFromClaims,
				TenantID:                 tenantFromClaims,
				Source:                   "extension",
				Timestamp:                time.Now().UTC(),
				Version:                  ev.Version,
				Provider:                 ev.Domain,
				Model:                    ev.Model,
				Host:                     ev.Host,
				Path:                     ev.Path,
				StatusCode:               ev.StatusCode,
				Detection:                "extension_pre_request_block",
				Verdict:                  item.reportedVerdict,
				PolicyVersion:            ev.PolicyVersion,
				BundleVersion:            ev.BundleVersion,
				ApplicationPolicyVersion: ev.ApplicationPolicyVersion,
				ApplicationID:            ev.ApplicationID,
				ApplicationIntent:        ev.ApplicationIntent,
				ApplicationDisposition:   ev.ApplicationDisposition,
				ApplicationReason:        ev.ApplicationReason,
				RuleOutcomes:             append([]runtimeRuleOutcome(nil), ev.RuleOutcomes...),
				MatchedRules:             verifiedSensorActivityMatchedRules(ev),
				EvidenceTrust: func() string {
					if ev.PolicyVersion != "" {
						return verifiedPolicyEvidenceTrust
					}
					return ""
				}(),
			}
			accepted, usageErr := s.rt.fleetStore.RecordUsageAcceptedContext(r.Context(), usageEvent)
			if usageErr != nil {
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
			} else if accepted {
				s.rt.operationalMetrics().recordRuleOutcomes(tenantFromClaims, usageEvent.RuleOutcomes)
			}
		}
	}

	result := map[string]any{"accepted": len(prepared), "rejected": rejected}
	if currentSchema {
		result["schema_version"] = sensorEventSchemaV2
	}
	writeJSON(w, 200, result)
}

func verifiedSensorActivityMatchedRules(ev sensorEvent) []string {
	if ev.PolicyVersion == "" {
		return append([]string(nil), ev.RuleIDs...)
	}
	rules := make([]string, 0, len(ev.RuleIDs)+1)
	for _, ruleID := range ev.RuleIDs {
		if ruleID != applicationPolicyMatchedRuleID {
			rules = append(rules, ruleID)
		}
	}
	if ev.ApplicationDisposition == applicationpolicy.DispositionMonitor ||
		ev.ApplicationDisposition == applicationpolicy.DispositionBlock {
		rules = append([]string{applicationPolicyMatchedRuleID}, rules...)
	}
	return rules
}

func normalizeSensorEvent(ev sensorEvent, tenantFromClaims, deviceFromClaims string) (sensorEvent, string, error) {
	return normalizeSensorEventContract(ev, tenantFromClaims, deviceFromClaims, false)
}

func normalizeCurrentSensorEvent(ev sensorEvent, tenantFromClaims, deviceFromClaims string) (sensorEvent, string, error) {
	return normalizeSensorEventContract(ev, tenantFromClaims, deviceFromClaims, true)
}

func normalizeSensorEventContract(ev sensorEvent, tenantFromClaims, deviceFromClaims string, currentSchema bool) (sensorEvent, string, error) {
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
	if err := normalizeSensorBlockActivityContext(&ev, currentSchema); err != nil {
		return sensorEvent{}, "", err
	}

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

	normalizeRuleIDs := normalizeSensorRuleIDs
	if currentSchema {
		normalizeRuleIDs = normalizeCurrentSensorRuleIDs
	}
	ruleIDs, err := normalizeRuleIDs(ev.RuleIDs)
	if err != nil {
		return sensorEvent{}, "", err
	}
	ev.RuleIDs = ruleIDs

	if err := normalizeSensorPolicyEvidenceContract(&ev, expectedVerdict, currentSchema); err != nil {
		return sensorEvent{}, "", err
	}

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

func normalizeSensorBlockActivityContext(ev *sensorEvent, currentSchema bool) error {
	ev.Host = strings.TrimSpace(ev.Host)
	ev.Version = strings.TrimSpace(ev.Version)
	hasContext := ev.Host != "" || ev.Path != "" || ev.StatusCode != 0 || ev.Version != ""
	if !hasContext {
		if currentSchema && strings.EqualFold(strings.TrimSpace(ev.Type), "block") {
			return errors.New("schema v2 blocked sensor event requires complete Activity context")
		}
		return nil // Backward-compatible sparse sensor events remain valid.
	}
	if strings.ToLower(strings.TrimSpace(ev.Type)) != "block" {
		return errors.New("sensor Activity context is only valid for blocked submissions")
	}
	host, err := normalizeToolDomain(ev.Host)
	if err != nil || host != ev.Domain {
		return errors.New("sensor Activity host must match the event domain")
	}
	ev.Host = host
	if len(ev.Path) == 0 || len(ev.Path) > 2048 || !strings.HasPrefix(ev.Path, "/") ||
		containsControlRune(ev.Path) || strings.ContainsAny(ev.Path, "?#") {
		return errors.New("invalid sensor Activity page path")
	}
	if ev.StatusCode != http.StatusForbidden {
		return errors.New("blocked sensor Activity status must be 403")
	}
	if !validSensorExtensionVersion(ev.Version) {
		return errors.New("invalid sensor Activity extension version")
	}
	return nil
}

func validSensorExtensionVersion(version string) bool {
	if version == "" || len(version) > 64 || containsControlRune(version) {
		return false
	}
	parts := strings.Split(version, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, character := range part {
			if character < '0' || character > '9' {
				return false
			}
		}
	}
	return true
}

func normalizeSensorPolicyEvidenceContract(ev *sensorEvent, expectedVerdict string, currentSchema bool) error {
	ev.PolicyVersion = strings.TrimSpace(ev.PolicyVersion)
	ev.BundleVersion = strings.TrimSpace(ev.BundleVersion)
	ev.ApplicationPolicyVersion = strings.TrimSpace(ev.ApplicationPolicyVersion)
	ev.ApplicationID = strings.TrimSpace(ev.ApplicationID)
	ev.ApplicationReason = strings.TrimSpace(ev.ApplicationReason)
	hasEvidence := ev.PolicyVersion != "" || ev.BundleVersion != "" || ev.ApplicationPolicyVersion != "" ||
		ev.ApplicationID != "" || ev.ApplicationIntent != "" || ev.ApplicationDisposition != "" ||
		ev.ApplicationReason != "" || len(ev.RuleOutcomes) > 0 || ev.EvidenceProof != nil
	if !hasEvidence {
		return nil
	}
	if !validPolicyIdentifier(ev.PolicyVersion, 128) || len(ev.BundleVersion) != 35 ||
		!strings.HasPrefix(ev.BundleVersion, "sb_") || !sensorLowerHex(ev.BundleVersion[3:]) ||
		!strings.HasPrefix(ev.ApplicationPolicyVersion, ev.PolicyVersion+".apps_") ||
		len(ev.ApplicationPolicyVersion) != len(ev.PolicyVersion)+len(".apps_")+12 ||
		!sensorLowerHex(ev.ApplicationPolicyVersion[len(ev.PolicyVersion)+len(".apps_"):]) {
		return errors.New("invalid sensor policy evidence version")
	}
	if ev.EvidenceProof == nil {
		return errors.New("sensor policy evidence proof is required")
	}
	if ev.ApplicationID != "" && !validPolicyIdentifier(ev.ApplicationID, 128) {
		return errors.New("invalid sensor application identity")
	}
	if !applicationpolicy.ValidIntent(ev.ApplicationIntent) ||
		(ev.ApplicationDisposition != applicationpolicy.DispositionAllow &&
			ev.ApplicationDisposition != applicationpolicy.DispositionBlock &&
			ev.ApplicationDisposition != applicationpolicy.DispositionMonitor) {
		return errors.New("invalid sensor application decision")
	}
	switch ev.ApplicationReason {
	case "application_allowlisted", "application_not_allowlisted", "application_denylisted",
		"application_not_denylisted", "application_monitor_only":
	default:
		return errors.New("invalid sensor application reason")
	}
	normalizeOutcomes := normalizeUsageRuleOutcomes
	if currentSchema {
		normalizeOutcomes = normalizeCurrentUsageRuleOutcomes
	}
	outcomes, err := normalizeOutcomes(ev.PolicyVersion, ev.RuleOutcomes)
	if err != nil {
		return fmt.Errorf("invalid sensor rule evidence: %w", err)
	}
	ev.RuleOutcomes = outcomes
	if currentSchema {
		if err := validateCurrentUsageRuleIdentity(ev.RuleIDs, outcomes); err != nil {
			return fmt.Errorf("invalid sensor rule evidence: %w", err)
		}
	} else {
		// Legacy sensor batches did not carry the application-policy marker.
		// Preserve their historical set comparison while schema v2 uses the
		// ordered usage identity contract, which treats that marker separately.
		if len(ev.RuleIDs) != len(outcomes) {
			return errors.New("sensor rule outcomes do not exactly match rule ids")
		}
		for _, outcome := range outcomes {
			matched := false
			for _, ruleID := range ev.RuleIDs {
				matched = matched || ruleID == outcome.RuleID
			}
			if !matched {
				return errors.New("sensor rule outcomes do not exactly match rule ids")
			}
		}
	}
	shouldBlock := ev.ApplicationDisposition == applicationpolicy.DispositionBlock
	for _, outcome := range outcomes {
		shouldBlock = shouldBlock || outcome.EffectiveAction == ruleActionBlock
	}
	if (shouldBlock && expectedVerdict != "block") || (!shouldBlock && expectedVerdict != "allow") {
		return errors.New("sensor policy evidence does not match verdict")
	}
	return nil
}

func (s *demoServer) verifySensorPolicyEvidence(ctx context.Context, tenantID string, ev sensorEvent) error {
	return s.verifySensorPolicyEvidenceContract(ctx, tenantID, ev, false)
}

func (s *demoServer) verifyCurrentSensorPolicyEvidence(ctx context.Context, tenantID string, ev sensorEvent) error {
	return s.verifySensorPolicyEvidenceContract(ctx, tenantID, ev, true)
}

func (s *demoServer) verifySensorPolicyEvidenceContract(ctx context.Context, tenantID string, ev sensorEvent, currentSchema bool) error {
	if s.rt == nil || s.rt.policyStore == nil || s.rt.toolsStore == nil {
		return errors.New("sensor policy evidence verification unavailable")
	}
	if err := verifyEvidenceProof(
		s.rt.orgSigner,
		ev.EvidenceProof,
		tenantID,
		ev.DeviceID,
		evidenceSurfaceSB,
		ev.PolicyVersion,
		ev.BundleVersion,
	); err != nil {
		return err
	}
	verifyPolicyEvidence := s.verifyUsagePolicyEvidence
	if currentSchema {
		verifyPolicyEvidence = s.verifyCurrentUsagePolicyEvidence
	}
	if err := verifyPolicyEvidence(ctx, tenantID, ev.PolicyVersion, ev.RuleOutcomes); err != nil {
		return err
	}
	parts := strings.Split(ev.PolicyVersion, "_")
	revision, ok := parsePositiveInt(parts[1])
	if !ok {
		return errors.New("invalid sensor policy revision")
	}
	snapshot, _, err := s.rt.policyStore.Version(ctx, tenantID, int64(revision))
	if err != nil || snapshot.Version != ev.PolicyVersion {
		return errors.New("unknown sensor policy version")
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return err
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		return err
	}
	applicationBytes, _ := json.Marshal(applications.Services)
	applicationHash := sha256.Sum256(applicationBytes)
	applications.Version = snapshot.Version + ".apps_" + hex.EncodeToString(applicationHash[:6])
	if applications.Version != ev.ApplicationPolicyVersion {
		return errors.New("sensor application policy version mismatch")
	}
	decision, err := applicationpolicy.Evaluate(applications, ev.Domain)
	if err != nil || decision.ServiceID != ev.ApplicationID || decision.Intent != ev.ApplicationIntent ||
		decision.Disposition != ev.ApplicationDisposition || decision.ReasonCode != ev.ApplicationReason {
		return errors.New("sensor application decision mismatch")
	}
	return nil
}

func sensorEvidenceVersion(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.TrimSpace(value)
}

func sensorLowerHex(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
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

func normalizeCurrentSensorRuleIDs(raw []string) ([]string, error) {
	// Schema v2 reserves one leading slot for the application-policy
	// observation in addition to the 64 managed/custom rule outcomes.
	if len(raw) > maxSensorRuleIDs+1 {
		return nil, fmt.Errorf("too many sensor rule ids")
	}
	if len(raw) == 0 {
		return nil, nil
	}
	normalized := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	nonApplicationRules := 0
	for index, rawID := range raw {
		ruleID, err := normalizeSensorText(rawID, maxSensorRuleIDRunes, false)
		if err != nil {
			return nil, fmt.Errorf("invalid sensor rule id: %w", err)
		}
		if _, duplicate := seen[ruleID]; duplicate {
			return nil, fmt.Errorf("duplicate sensor rule id")
		}
		seen[ruleID] = struct{}{}
		if ruleID == applicationPolicyMatchedRuleID {
			if index != 0 {
				return nil, fmt.Errorf("application-policy sensor rule id must be first")
			}
		} else {
			nonApplicationRules++
			if nonApplicationRules > maxSensorRuleIDs {
				return nil, fmt.Errorf("too many sensor rule ids")
			}
		}
		normalized = append(normalized, ruleID)
	}
	return normalized, nil
}
