package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/detection/rules/legacyv1014"
)

const (
	clientPolicyBundleSchemaVersion       = 2
	clientPolicyCapabilityPriorityAdminV1 = "rule_priority_admin_v1"
	clientPolicyNoPriorityCurrentV1015    = "1.0.15"
	clientPolicyNoPriorityCurrentV1016    = "1.0.16"
	clientPolicyNoPriorityCurrentV1017    = "1.0.17"
)

// clientPolicyWireProfile freezes the three desktop contracts a gateway can
// publish. Feature support must not be inferred from the presence or absence
// of priority negotiation: v1.0.15-v1.0.17 predate that capability while still
// supporting fail_open, traffic_modes, and tenant-admin managed-rule controls.
type clientPolicyWireProfile uint8

const (
	clientPolicyWireV1014 clientPolicyWireProfile = iota
	clientPolicyWireCurrentNoPriority
	clientPolicyWirePriorityAdminV1
)

func (profile clientPolicyWireProfile) managedRuleSet() *rules.RuleSet {
	if profile == clientPolicyWireV1014 {
		return legacyv1014.MustLoad()
	}
	return builtin.MustLoad()
}

func (profile clientPolicyWireProfile) includesPriority() bool {
	return profile == clientPolicyWirePriorityAdminV1
}

func (profile clientPolicyWireProfile) includesFailOpenAndTrafficModes() bool {
	return profile != clientPolicyWireV1014
}

func (profile clientPolicyWireProfile) includesTrafficExclusions() bool {
	return profile == clientPolicyWirePriorityAdminV1
}

func (profile clientPolicyWireProfile) preservesV1014SafetyFloor() bool {
	return profile == clientPolicyWireV1014
}

// clientRoleDTO deliberately matches the frozen v1.0.14 desktop role wire.
// Dashboard-only role metadata must never leak into either policy-bundle
// variant because shipped clients decode nested roles strictly.
type clientRoleDTO struct {
	Name        string   `json:"name"`
	Sensitive   bool     `json:"sensitive"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
	ModelsAllow []string `json:"models_allow"`
	TokensDay   int      `json:"tokens_per_day"`
	RPM         int      `json:"requests_per_minute"`
	PIIPolicy   string   `json:"pii_policy"`
	Mode        string   `json:"mode"`
}

type clientManagedRuleDTO struct {
	ID               string     `json:"id"`
	Version          string     `json:"version"`
	Status           ruleStatus `json:"status"`
	ConfiguredAction ruleAction `json:"configured_action"`
	EffectiveAction  ruleAction `json:"effective_action"`
	OverrideLocked   bool       `json:"override_locked"`
	Priority         int        `json:"priority,omitempty"`
}

type clientCustomRuleDTO struct {
	ID               string         `json:"id"`
	Version          int64          `json:"version"`
	Status           ruleStatus     `json:"status"`
	ConfiguredAction ruleAction     `json:"configured_action"`
	EffectiveAction  ruleAction     `json:"effective_action"`
	Priority         int            `json:"priority,omitempty"`
	Conditions       ruleConditions `json:"conditions"`
	Exceptions       ruleConditions `json:"exceptions"`
}

type clientPolicyBundleV2 struct {
	SchemaVersion          int                        `json:"schema_version"`
	BundleVersion          string                     `json:"bundle_version"`
	PolicyVersion          string                     `json:"policy_version"`
	AssignedRole           string                     `json:"assigned_role"`
	Policies               []clientRoleDTO            `json:"policies"`
	ApplicationPolicy      applicationpolicy.Snapshot `json:"application_policy"`
	ManagedRulePackVersion string                     `json:"managed_rule_pack_version"`
	ManagedRules           []clientManagedRuleDTO     `json:"managed_rules"`
	CustomRules            []clientCustomRuleDTO      `json:"custom_rules"`
	// FailOpen tells the client what to do when a request cannot be completely
	// inspected.
	// It is only serialized when the tenant deviates from the safe default
	// (fail open): an ABSENT field means "use the client's built-in default
	// (fail open)". Emitting it only for the non-default (fail closed) keeps the
	// wire minimal and lets clients that predate this field decode the bundle on
	// the common posture — new wire fields must not fail-close an older proxy.
	FailOpen *bool `json:"fail_open,omitempty"`
	// TrafficModes is the per-OS routing posture (windows|macos|linux =>
	// all|ai_only|all_plus_exclusions). The client selects the entry for its own
	// OS to decide what to route through the gateway. Absent => ai_only default.
	TrafficModes map[string]string `json:"traffic_modes,omitempty"`
	// TrafficExclusions carries the per-OS host carve-outs for the
	// all_plus_exclusions mode (windows|macos|linux => list). Absent when no OS
	// defines exclusions, keeping the wire minimal for older proxies.
	TrafficExclusions map[string][]trafficExclusion `json:"traffic_exclusions,omitempty"`
	EvidenceProof     *evidenceProof                `json:"evidence_proof,omitempty"`
}

// handleClientPolicyBundle serves one atomic runtime snapshot. Clients keep
// their last verified bundle when this request fails; partial policy state is
// never returned.
func (s *demoServer) handleClientPolicyBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed", "code": "method_not_allowed"})
		return
	}
	if r.URL.Query().Get("schema_version") != "2" {
		writeJSON(w, http.StatusNotAcceptable, map[string]any{
			"error": "schema_version=2 is required", "code": "unsupported_policy_bundle_schema",
			"supported_schema_versions": []int{clientPolicyBundleSchemaVersion},
		})
		return
	}
	priorityAdmin, err := clientPolicyPriorityAdminCapability(r)
	if err != nil {
		writeJSON(w, http.StatusNotAcceptable, map[string]any{
			"error": err.Error(), "code": "unsupported_client_policy_capability",
			"supported_capabilities": []string{clientPolicyCapabilityPriorityAdminV1},
		})
		return
	}
	if s.rt == nil || s.rt.orgRegistry == nil || s.rt.fleetStore == nil || s.rt.roleMgr == nil ||
		s.rt.policyStore == nil || s.rt.toolsStore == nil || s.rt.orgSigner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable", "code": "policy_service_unavailable"})
		return
	}
	appID := strings.TrimSpace(r.URL.Query().Get("app_id"))
	if !validAppID.MatchString(appID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid app_id query param required", "code": "invalid_app_id"})
		return
	}
	rec, err := s.rt.orgRegistry.LookupByAppID(r.Context(), appID)
	if errors.Is(err, ErrOrgNotFound) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid app_id", "code": "unknown_app_id"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable", "code": "policy_service_unavailable"})
		return
	}
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if !validDeviceID.MatchString(deviceID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid device_id query param required", "code": "invalid_device_id"})
		return
	}
	if err := s.authClientDevice(r, rec, deviceID); err != nil {
		if errors.Is(err, errClientAuthUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy authentication unavailable", "code": "policy_authentication_unavailable"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "code": "client_unauthorized"})
		return
	}

	assignedRole, err := s.rt.fleetStore.GetDeviceRoleContext(r.Context(), rec.TenantID, deviceID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable", "code": "policy_service_unavailable"})
		return
	}
	roles, err := s.clientRolePolicies(rec.TenantID, assignedRole)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "code": "assigned_policy_unavailable"})
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), rec.TenantID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable", "code": "policy_snapshot_unavailable"})
		return
	}
	tools, err := s.policyTools(r.Context(), rec.TenantID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "application policy unavailable", "code": "application_policy_unavailable"})
		return
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "application policy invalid", "code": "application_policy_invalid"})
		return
	}
	applicationBytes, _ := json.Marshal(applications.Services)
	applicationHash := sha256.Sum256(applicationBytes)
	applications.Version = snapshot.Version + ".apps_" + hex.EncodeToString(applicationHash[:6])

	// Per-policy exclusions carve managed rules (by ID) or whole categories out
	// of the assigned role's applicable set. The complete managed pack remains in
	// the wire contract: excluded controls are published as disabled so strict
	// clients can still prove pack completeness and safely skip evaluation.
	excludedRuleIDs := map[string]bool{}
	excludedCats := map[string]bool{}
	for _, rp := range roles {
		addManagedRuleExclusions(excludedRuleIDs, excludedCats, rp.ExcludedRules, rp.ExcludedCategories)
	}
	// Build the frozen client role shape rather than serializing the evolving
	// dashboard DTO. display_name, inheritance, ABAC, and exclusion metadata are
	// either cosmetic or already resolved into controls above; any of those fields
	// would break a shipped strict decoder.
	clientRoles := clientRoleWireDTOs(roles)

	profile := clientPolicyWirePriorityAdminV1
	if !priorityAdmin {
		clientVersion, err := s.rt.fleetStore.GetDeviceEnrollmentVersionContext(r.Context(), rec.TenantID, deviceID)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable", "code": "policy_service_unavailable"})
			return
		}
		profile = clientPolicyNoCapabilityWireProfile(clientVersion)
	}
	routingConfig := defaultDeviceRoutingConfig()
	if profile.includesFailOpenAndTrafficModes() {
		routingConfig, err = s.rt.deviceRoutingConfig(r.Context(), rec.TenantID)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "device routing config unavailable", "code": "device_routing_config_unavailable",
			})
			return
		}
	}
	ruleSet := profile.managedRuleSet()
	managed := make([]clientManagedRuleDTO, 0, len(ruleSet.Rules)+len(ruleSet.Combos))
	appendManaged := func(id, category string, severity rules.Severity, configured ruleAction, failClosed bool, version string) {
		status := ruleStatusActive
		priority := 0
		if profile.includesPriority() {
			priority = rules.DefaultPriority(severity)
		}
		if control, ok := snapshot.Document.ManagedRules[id]; ok {
			configured = control.ConfiguredAction
			status = control.Status
			if profile.includesPriority() && control.Priority > 0 {
				priority = control.Priority
			}
		}
		if managedRuleExcluded(id, category, failClosed, excludedRuleIDs, excludedCats) &&
			(!profile.preservesV1014SafetyFloor() || !failClosed) {
			status = ruleStatusDisabled
		}
		overrideLocked := false
		effective := ruleAction("")
		if profile.preservesV1014SafetyFloor() && failClosed {
			// v1.0.14 validates these exact safety invariants. Mask modern tenant
			// weakening/exclusions from a legacy consumer instead of sending a
			// bundle it must reject (or weakening its historical safety floor).
			configured = managedRuleDefaultAction(severity, true)
			status = ruleStatusActive
			effective = ruleActionBlock
			overrideLocked = true
		} else {
			effective, _ = effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, false)
		}
		managed = append(managed, clientManagedRuleDTO{
			ID: id, Version: version, Status: status, ConfiguredAction: configured,
			EffectiveAction: effective, OverrideLocked: overrideLocked, Priority: priority,
		})
	}
	for _, rule := range ruleSet.Rules {
		appendManaged(rule.ID, string(rule.Category), rule.Severity, managedRuleDefaultAction(rule.Severity, rule.FailClosed), rule.FailClosed, ruleSet.Version)
	}
	for _, combo := range ruleSet.Combos {
		appendManaged(combo.ID, string(combo.Category), combo.Severity, managedRuleDefaultAction(combo.Severity, combo.FailClosed), combo.FailClosed, ruleSet.Version)
	}
	custom := make([]clientCustomRuleDTO, 0, len(snapshot.Document.Rules))
	for _, rule := range snapshot.Document.Rules {
		if rule.Status != ruleStatusActive {
			continue
		}
		effective, _ := effectiveRuleAction(rule.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
		priority := 0
		if profile.includesPriority() {
			priority = ruleDefaultPriority(rule.Severity)
			if rule.Priority > 0 {
				priority = rule.Priority
			}
		}
		custom = append(custom, clientCustomRuleDTO{
			ID: rule.ID, Version: rule.Version, Status: rule.Status,
			ConfiguredAction: rule.ConfiguredAction, EffectiveAction: effective, Priority: priority,
			Conditions: rule.Conditions, Exceptions: rule.Exceptions,
		})
	}

	// Only carry fail_open when it deviates from the safe default (fail open);
	// otherwise omit it so the absent field means "use the client default".
	var failOpen *bool
	if profile.includesFailOpenAndTrafficModes() && !s.rt.deviceFailOpenFor(rec.TenantID) {
		v := false
		failOpen = &v
	}

	// Only carry traffic_modes when at least one OS deviates from the ai_only
	// default. Emitting it only on deviation keeps the wire minimal and lets a
	// client that predates this field decode the common posture — a new wire
	// field must never fail-close an older proxy (see FailOpen above).
	var trafficModes map[string]string
	if profile.includesFailOpenAndTrafficModes() {
		for _, mode := range routingConfig.TrafficModes {
			if mode != "ai_only" {
				trafficModes = routingConfig.TrafficModes
				break
			}
		}
	}
	// Only carry exclusions for OSes that actually define at least one; drop
	// empty lists so the wire stays minimal (matches traffic_modes above).
	var trafficExclusions map[string][]trafficExclusion
	if profile.includesTrafficExclusions() {
		for os, list := range routingConfig.TrafficExclusions {
			if len(list) == 0 {
				continue
			}
			if trafficExclusions == nil {
				trafficExclusions = map[string][]trafficExclusion{}
			}
			trafficExclusions[os] = list
		}
	}
	bundle := clientPolicyBundleV2{
		SchemaVersion: clientPolicyBundleSchemaVersion, PolicyVersion: snapshot.Version,
		AssignedRole: assignedRole, Policies: clientRoles, ApplicationPolicy: applications,
		ManagedRulePackVersion: ruleSet.Version, ManagedRules: managed, CustomRules: custom,
		FailOpen:          failOpen,
		TrafficModes:      trafficModes,
		TrafficExclusions: trafficExclusions,
	}
	bundleBytes, err := json.Marshal(bundle)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to encode policy bundle", "code": "policy_bundle_encoding_failed"})
		return
	}
	bundleHash := sha256.Sum256(bundleBytes)
	bundle.BundleVersion = "pb_" + hex.EncodeToString(bundleHash[:16])
	proof, err := issueEvidenceProof(
		s.rt.orgSigner,
		rec.TenantID,
		deviceID,
		evidenceSurfacePB,
		bundle.PolicyVersion,
		bundle.BundleVersion,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to sign policy evidence", "code": "policy_evidence_signing_failed"})
		return
	}
	bundle.EvidenceProof = &proof
	w.Header().Set("ETag", `"`+bundle.BundleVersion+`"`)
	writeJSON(w, http.StatusOK, bundle)
}

// managedRuleExcluded reports whether a role excludes a managed rule. The
// negotiated priority/admin contract publishes every exclusion as disabled;
// the legacy variant's caller preserves its historical fail-closed safety floor.
// No variant omits a rule from the complete client pack.
func managedRuleExcluded(id, category string, failClosed bool, excludedIDs, excludedCats map[string]bool) bool {
	_ = failClosed
	return excludedIDs[id] || excludedCats[strings.ToUpper(category)]
}

func addManagedRuleExclusions(excludedIDs, excludedCats map[string]bool, ids, categories []string) {
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			excludedIDs[id] = true
		}
	}
	for _, category := range categories {
		if category = strings.ToUpper(strings.TrimSpace(category)); category != "" {
			excludedCats[category] = true
		}
	}
}

func clientPolicyPriorityAdminCapability(r *http.Request) (bool, error) {
	values, present := r.URL.Query()["capability"]
	if !present {
		return false, nil
	}
	if len(values) != 1 || values[0] != clientPolicyCapabilityPriorityAdminV1 {
		return false, errors.New("unsupported client policy capability")
	}
	return true, nil
}

// clientPolicyNoCapabilityWireProfile preserves the exact contracts accepted
// by shipped strict desktop clients. v1.0.15-v1.0.17 shipped with the current
// 8e27 pack and fail_open/traffic_modes, but before priority negotiation and
// traffic exclusions. An empty trusted enrollment version preserves the prior
// server behavior during rollout for rows created before enrollment-version
// persistence. Every nonempty unknown version gets the frozen v1.0.14 contract;
// future clients must negotiate their capability rather than being guessed
// compatible from a version string.
func clientPolicyNoCapabilityWireProfile(clientVersion string) clientPolicyWireProfile {
	switch strings.TrimSpace(clientVersion) {
	case "", clientPolicyNoPriorityCurrentV1015, clientPolicyNoPriorityCurrentV1016, clientPolicyNoPriorityCurrentV1017:
		return clientPolicyWireCurrentNoPriority
	default:
		return clientPolicyWireV1014
	}
}

func clientRoleWireDTOs(dtos []adminRoleDTO) []clientRoleDTO {
	result := make([]clientRoleDTO, len(dtos))
	for i, dto := range dtos {
		result[i] = clientRoleDTO{
			Name: dto.Name, Sensitive: dto.Sensitive,
			ToolsAllow: dto.ToolsAllow, ToolsDeny: dto.ToolsDeny,
			ScopesAllow: dto.ScopesAllow, ScopesDeny: dto.ScopesDeny,
			TopicsDeny: dto.TopicsDeny, ModelsAllow: dto.ModelsAllow,
			TokensDay: dto.TokensDay, RPM: dto.RPM, PIIPolicy: dto.PIIPolicy, Mode: dto.Mode,
		}
	}
	return result
}

func (s *demoServer) clientRolePolicies(tenantID, assignedRole string) ([]adminRoleDTO, error) {
	assignedRole = strings.TrimSpace(assignedRole)
	if assignedRole == "" {
		// An absent assignment is an explicit policy state. Do not make the
		// device a member of every tenant role by returning the role catalog.
		return []adminRoleDTO{}, nil
	}
	s.rt.roleMgr.mu.RLock()
	defer s.rt.roleMgr.mu.RUnlock()
	tenantRoles := s.rt.roleMgr.getRolesForTenant(tenantID)
	if len(tenantRoles) == 0 {
		return nil, errors.New("tenant has no policy roles configured")
	}
	for i := range tenantRoles {
		if tenantRoles[i].Name == assignedRole {
			return []adminRoleDTO{roleToDTO(&tenantRoles[i])}, nil
		}
	}
	return nil, errors.New("assigned policy role is unavailable")
}
