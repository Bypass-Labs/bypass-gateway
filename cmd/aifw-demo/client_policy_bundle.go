package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

const clientPolicyBundleSchemaVersion = 2

type clientManagedRuleDTO struct {
	ID               string     `json:"id"`
	Version          string     `json:"version"`
	Status           ruleStatus `json:"status"`
	ConfiguredAction ruleAction `json:"configured_action"`
	EffectiveAction  ruleAction `json:"effective_action"`
	OverrideLocked   bool       `json:"override_locked"`
	// Priority is populated in signed browser sensor bundles. It remains
	// omitted from the legacy desktop bundle so strict older clients continue
	// to decode that stable wire contract.
	Priority int `json:"priority,omitempty"`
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
	Policies               []adminRoleDTO             `json:"policies"`
	ApplicationPolicy      applicationpolicy.Snapshot `json:"application_policy"`
	ManagedRulePackVersion string                     `json:"managed_rule_pack_version"`
	ManagedRules           []clientManagedRuleDTO     `json:"managed_rules"`
	CustomRules            []clientCustomRuleDTO      `json:"custom_rules"`
	// FailOpen tells the client what to do when the gateway is unreachable.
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

	// Per-policy exclusions: the assigned role may carve managed rules (by ID)
	// or whole categories out of its applicable set. Fail-closed managed rules
	// are never droppable — see managedRuleExcluded (safety floor).
	excludedRuleIDs := map[string]bool{}
	excludedCats := map[string]bool{}
	for _, rp := range roles {
		for _, id := range rp.ExcludedRules {
			excludedRuleIDs[id] = true
		}
		for _, c := range rp.ExcludedCategories {
			excludedCats[strings.ToUpper(c)] = true
		}
	}
	// The client policy bundle is a stable wire contract consumed by shipped
	// clients with strict JSON decoders. Strip dashboard-only fields the client
	// neither needs nor knows: display_name is cosmetic, and the exclusion lists
	// have already been resolved into excludedRuleIDs/excludedCats above (the
	// managed rules they drop simply won't appear in the bundle). Keeping them
	// would break older clients on an unknown field.
	stripClientRoleWireFields(roles)

	ruleSet := builtin.MustLoad()
	managed := make([]clientManagedRuleDTO, 0, len(ruleSet.Rules)+len(ruleSet.Combos))
	appendManaged := func(id, category string, configured ruleAction, failClosed bool, version string) {
		if managedRuleExcluded(id, category, failClosed, excludedRuleIDs, excludedCats) {
			return // excluded for this policy
		}
		status := ruleStatusActive
		if control, ok := snapshot.Document.ManagedRules[id]; ok {
			configured = control.ConfiguredAction
			status = control.Status
		}
		effective, _ := effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, failClosed)
		managed = append(managed, clientManagedRuleDTO{
			ID: id, Version: version, Status: status, ConfiguredAction: configured,
			EffectiveAction: effective, OverrideLocked: failClosed,
		})
	}
	for _, rule := range ruleSet.Rules {
		appendManaged(rule.ID, string(rule.Category), managedRuleDefaultAction(rule.Severity, rule.FailClosed), rule.FailClosed, ruleSet.Version)
	}
	for _, combo := range ruleSet.Combos {
		appendManaged(combo.ID, string(combo.Category), managedRuleDefaultAction(combo.Severity, combo.FailClosed), combo.FailClosed, ruleSet.Version)
	}
	custom := make([]clientCustomRuleDTO, 0, len(snapshot.Document.Rules))
	for _, rule := range snapshot.Document.Rules {
		if rule.Status != ruleStatusActive {
			continue
		}
		effective, _ := effectiveRuleAction(rule.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
		custom = append(custom, clientCustomRuleDTO{
			ID: rule.ID, Version: rule.Version, Status: rule.Status,
			ConfiguredAction: rule.ConfiguredAction, EffectiveAction: effective,
			Conditions: rule.Conditions, Exceptions: rule.Exceptions,
		})
	}

	// Only carry fail_open when it deviates from the safe default (fail open);
	// otherwise omit it so the absent field means "use the client default".
	var failOpen *bool
	if !s.rt.deviceFailOpenFor(rec.TenantID) {
		v := false
		failOpen = &v
	}

	// Only carry traffic_modes when at least one OS deviates from the ai_only
	// default. Emitting it only on deviation keeps the wire minimal and lets a
	// client that predates this field decode the common posture — a new wire
	// field must never fail-close an older proxy (see FailOpen above).
	var trafficModes map[string]string
	for _, mode := range s.rt.deviceTrafficModesFor(rec.TenantID) {
		if mode != "ai_only" {
			trafficModes = s.rt.deviceTrafficModesFor(rec.TenantID)
			break
		}
	}
	// Only carry exclusions for OSes that actually define at least one; drop
	// empty lists so the wire stays minimal (matches traffic_modes above).
	var trafficExclusions map[string][]trafficExclusion
	for os, list := range s.rt.deviceTrafficExclusionsFor(rec.TenantID) {
		if len(list) == 0 {
			continue
		}
		if trafficExclusions == nil {
			trafficExclusions = map[string][]trafficExclusion{}
		}
		trafficExclusions[os] = list
	}
	bundle := clientPolicyBundleV2{
		SchemaVersion: clientPolicyBundleSchemaVersion, PolicyVersion: snapshot.Version,
		AssignedRole: assignedRole, Policies: roles, ApplicationPolicy: applications,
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

// managedRuleExcluded reports whether a managed rule is carved out of a policy
// by per-policy exclusions. Every managed rule — including former fail-closed
// detectors — can now be excluded per policy; the failClosed argument is
// retained for signature stability but no longer forces inclusion.
func managedRuleExcluded(id, category string, failClosed bool, excludedIDs, excludedCats map[string]bool) bool {
	_ = failClosed
	return excludedIDs[id] || excludedCats[strings.ToUpper(category)]
}

// stripClientRoleWireFields removes dashboard-only fields from role DTOs before
// they are sent to a shipped client. Clients decode the policy wire strictly
// (DisallowUnknownFields) and a single unknown field fails the whole bundle,
// fail-closing the proxy. display_name is cosmetic; the exclusion lists are
// resolved into the managed rule set server-side and are not part of the client
// contract. Keep the client wire minimal and stable.
func stripClientRoleWireFields(dtos []adminRoleDTO) {
	for i := range dtos {
		dtos[i].DisplayName = ""
		dtos[i].ExcludedRules = nil
		dtos[i].ExcludedCategories = nil
	}
}

func (s *demoServer) clientRolePolicies(tenantID, assignedRole string) ([]adminRoleDTO, error) {
	s.rt.roleMgr.mu.RLock()
	defer s.rt.roleMgr.mu.RUnlock()
	tenantRoles := s.rt.roleMgr.getRolesForTenant(tenantID)
	if len(tenantRoles) == 0 {
		return nil, errors.New("tenant has no policy roles configured")
	}
	if assignedRole != "" {
		for i := range tenantRoles {
			if tenantRoles[i].Name == assignedRole {
				return []adminRoleDTO{roleToDTO(&tenantRoles[i])}, nil
			}
		}
		return nil, errors.New("assigned policy role is unavailable")
	}
	result := make([]adminRoleDTO, len(tenantRoles))
	for i := range tenantRoles {
		result[i] = roleToDTO(&tenantRoles[i])
	}
	return result, nil
}
