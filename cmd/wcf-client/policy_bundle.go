package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/trafficrouting"
)

const (
	clientPolicyBundleSchemaVersion       = 2
	clientPolicyCapabilityPriorityAdminV1 = "rule_priority_admin_v1"
)

// Policy priorities cross the browser and desktop contracts, so they remain
// inside JavaScript's exact-integer range even when decoded by a native client.
const maxClientRulePriority int64 = 9_007_199_254_740_991

// A v1.0.15-v1.0.17 persisted bundle has no priority fields. Giving every
// validated rule the same internal rank preserves those clients' Block-first
// conflict behavior after an upgrade.
const legacyClientRulePriority = 1

type clientPolicyBundleValidationMode uint8

const (
	clientPolicyBundleOnline clientPolicyBundleValidationMode = iota
	clientPolicyBundlePersisted
)

type clientRuleAction string

const (
	clientRuleMonitor clientRuleAction = "monitor"
	clientRuleBlock   clientRuleAction = "block"
)

type clientRuleConditions struct {
	Applications []string `json:"applications"`
	Roles        []string `json:"roles"`
	DataTypes    []string `json:"data_types"`
	Keywords     []string `json:"keywords"`
}

type clientManagedRule struct {
	ID               string           `json:"id"`
	Version          string           `json:"version"`
	Status           string           `json:"status"`
	ConfiguredAction clientRuleAction `json:"configured_action"`
	EffectiveAction  clientRuleAction `json:"effective_action"`
	OverrideLocked   bool             `json:"override_locked"`
	Priority         int              `json:"priority,omitempty"`
}

type clientCustomRule struct {
	ID               string               `json:"id"`
	Version          int64                `json:"version"`
	Status           string               `json:"status"`
	ConfiguredAction clientRuleAction     `json:"configured_action"`
	EffectiveAction  clientRuleAction     `json:"effective_action"`
	Priority         int                  `json:"priority,omitempty"`
	Conditions       clientRuleConditions `json:"conditions"`
	Exceptions       clientRuleConditions `json:"exceptions"`
}

// clientTrafficExclusion mirrors the signed device-routing contract. The PAC
// evaluates every type against the destination URL; the proxy also recognizes
// host exclusions as a fail-safe when a caller explicitly targets the local
// proxy instead of honoring the OS PAC decision.
type clientTrafficExclusion = trafficrouting.Exclusion

const maxClientTrafficExclusionsPerOS = trafficrouting.MaxExclusionsPerOS

// clientPolicyBundleV2 is the strict, runtime-only contract. Draft and
// archived custom rules never belong in an enforcement bundle.
type clientPolicyBundleV2 struct {
	SchemaVersion          int                        `json:"schema_version"`
	BundleVersion          string                     `json:"bundle_version"`
	PolicyVersion          string                     `json:"policy_version"`
	AssignedRole           string                     `json:"assigned_role"`
	Policies               []ClientRole               `json:"policies"`
	ApplicationPolicy      applicationpolicy.Snapshot `json:"application_policy"`
	ManagedRulePackVersion string                     `json:"managed_rule_pack_version"`
	ManagedRules           []clientManagedRule        `json:"managed_rules"`
	CustomRules            []clientCustomRule         `json:"custom_rules"`
	// FailOpen: the gateway only sends this when the tenant deviates from the
	// safe default (fail open). Absent (nil) => fail open. On an uninspectable
	// request (e.g. body too large to normalize), fail-open observes instead of
	// blocking; fail-closed blocks. See WCF-ENFORCE-NORMALIZE-BLOCKS-CLAUDE.
	FailOpen *bool `json:"fail_open,omitempty"`
	// TrafficModes is the per-OS routing posture set on Device config
	// (windows|macos|linux => all|ai_only|all_plus_exclusions). The client reads
	// the entry for its own OS to decide what to route through the gateway.
	// Absent / unknown OS => ai_only (route only known AI destinations).
	TrafficModes map[string]string `json:"traffic_modes,omitempty"`
	// TrafficExclusions contains the signed per-OS direct-routing carve-outs
	// used only by all_plus_exclusions.
	TrafficExclusions map[string][]clientTrafficExclusion `json:"traffic_exclusions,omitempty"`
	EvidenceProof     *clientEvidenceProof                `json:"evidence_proof,omitempty"`
}

// failOpenPosture returns the effective fail-open posture: absent field => true.
func (b clientPolicyBundleV2) failOpenPosture() bool {
	return b.FailOpen == nil || *b.FailOpen
}

// trafficModeForOS returns the routing posture the client should apply for its
// operating system. Absent field or unknown OS falls back to ai_only, so an
// older gateway (or an OS the tenant did not configure) keeps the safe,
// minimal-interception default.
func (b clientPolicyBundleV2) trafficModeForOS(os string) string {
	if b.TrafficModes != nil {
		if m := b.TrafficModes[os]; m == "all" || m == "ai_only" || m == "all_plus_exclusions" {
			return m
		}
	}
	return "ai_only"
}

type clientEvidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// PolicyRuleOutcome is retained in the local request log and included in v2
// usage evidence. It records both configured and effective action so a global
// override remains visible during incident review.
type PolicyRuleOutcome struct {
	RuleID           string           `json:"rule_id"`
	RuleVersion      string           `json:"rule_version"`
	ConfiguredAction clientRuleAction `json:"configured_action"`
	EffectiveAction  clientRuleAction `json:"effective_action"`
	Outcome          string           `json:"outcome"`
	OverrideApplied  bool             `json:"override_applied"`
}

var (
	desktopManagedRuleSet        = builtin.MustLoad()
	desktopManagedEngine         = rules.NewEngine(desktopManagedRuleSet)
	clientPolicySSNPattern       = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	clientPolicyCardPattern      = regexp.MustCompile(`\b4\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}\b`)
	clientPolicyAPIKeyPattern    = regexp.MustCompile(`(?i)(\b(?:api[_-]?key|secret|token)\s*[:=]\s*[a-z0-9_-]{16,})|\b(?:sk-ant-[a-z0-9_-]{20,}|sk-proj-[a-z0-9_-]{20,}|sk-[a-z0-9]{20,}|(?:sk|rk|pk)_(?:live|test)_[a-z0-9]{16,}|akia[0-9a-z]{16}|gh[posur]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|glpat-[a-z0-9_-]{20,}|aiza[a-z0-9_-]{35}|xox[baprs]-[a-z0-9-]{10,})\b`)
	clientPolicyInjectionPattern = regexp.MustCompile(`(?i)(ignore|disregard).{0,24}(previous|prior).{0,24}(instruction|prompt|rule)`)
)

func validClientRuleAction(action clientRuleAction) bool {
	return action == clientRuleMonitor || action == clientRuleBlock
}

func validClientRulePriority(priority int) bool {
	return priority > 0 && int64(priority) <= maxClientRulePriority
}

func validateClientPolicyBundle(bundle clientPolicyBundleV2) (clientPolicyBundleV2, error) {
	return validateClientPolicyBundleForModeAgainstVersion(bundle, clientPolicyBundleOnline, "")
}

// validateClientPolicyBundleAgainstVersion validates a decoded bundle against
// the gateway's complete wire hash when expectedBundleVersion is provided. A
// direct struct caller leaves it empty and gets the original known-field hash.
// Keeping the wire-derived path separate lets an older client ignore a future
// field while still requiring that field to be covered by bundle_version.
func validateClientPolicyBundleAgainstVersion(bundle clientPolicyBundleV2, expectedBundleVersion string) (clientPolicyBundleV2, error) {
	return validateClientPolicyBundleForModeAgainstVersion(bundle, clientPolicyBundleOnline, expectedBundleVersion)
}

// validatePersistedClientPolicyBundle retains the authenticated LKG contract
// written by v1.0.15-v1.0.17. Those clients used the current managed pack and
// full tenant-admin controls, but predated explicit priority negotiation. The
// live endpoint never uses this compatibility mode.
func validatePersistedClientPolicyBundle(bundle clientPolicyBundleV2) (clientPolicyBundleV2, error) {
	return validateClientPolicyBundleForModeAgainstVersion(bundle, clientPolicyBundlePersisted, "")
}

func validatePersistedClientPolicyBundleAgainstVersion(
	bundle clientPolicyBundleV2,
	expectedBundleVersion string,
) (clientPolicyBundleV2, error) {
	return validateClientPolicyBundleForModeAgainstVersion(bundle, clientPolicyBundlePersisted, expectedBundleVersion)
}

func validateClientPolicyBundleForModeAgainstVersion(
	bundle clientPolicyBundleV2,
	mode clientPolicyBundleValidationMode,
	expectedBundleVersion string,
) (clientPolicyBundleV2, error) {
	if bundle.SchemaVersion != clientPolicyBundleSchemaVersion {
		return clientPolicyBundleV2{}, fmt.Errorf("unsupported policy bundle schema %d", bundle.SchemaVersion)
	}
	bundle.PolicyVersion = strings.TrimSpace(bundle.PolicyVersion)
	if bundle.PolicyVersion == "" || len(bundle.PolicyVersion) > 128 || containsControl(bundle.PolicyVersion) {
		return clientPolicyBundleV2{}, errors.New("policy bundle has an invalid version")
	}
	bundle.BundleVersion = strings.TrimSpace(bundle.BundleVersion)
	if bundle.BundleVersion == "" || len(bundle.BundleVersion) > 128 || containsControl(bundle.BundleVersion) {
		return clientPolicyBundleV2{}, errors.New("policy bundle has an invalid bundle_version")
	}
	if err := validateClientEvidenceProof(bundle.EvidenceProof); err != nil {
		return clientPolicyBundleV2{}, err
	}
	if expectedBundleVersion == "" {
		var err error
		expectedBundleVersion, err = computeClientPolicyBundleVersion(bundle)
		if err != nil {
			return clientPolicyBundleV2{}, errors.New("policy bundle content does not match bundle_version")
		}
	}
	if bundle.BundleVersion != expectedBundleVersion {
		return clientPolicyBundleV2{}, errors.New("policy bundle content does not match bundle_version")
	}
	if err := validateClientRoles(bundle.Policies); err != nil {
		return clientPolicyBundleV2{}, err
	}
	if err := validateAssignedRole(bundle.AssignedRole, bundle.Policies); err != nil {
		return clientPolicyBundleV2{}, err
	}
	applicationPolicy, err := applicationpolicy.Validate(bundle.ApplicationPolicy)
	if err != nil {
		return clientPolicyBundleV2{}, fmt.Errorf("validate application policy: %w", err)
	}
	applicationPrefix := bundle.PolicyVersion + ".apps_"
	if !strings.HasPrefix(applicationPolicy.Version, applicationPrefix) || len(applicationPolicy.Version) != len(applicationPrefix)+12 ||
		!isLowerHex(applicationPolicy.Version[len(applicationPrefix):]) {
		return clientPolicyBundleV2{}, errors.New("application policy version is not bound to policy_version")
	}
	bundle.ApplicationPolicy = applicationPolicy
	if err := validateClientTrafficRouting(&bundle); err != nil {
		return clientPolicyBundleV2{}, err
	}

	if bundle.ManagedRulePackVersion != desktopManagedRuleSet.Version {
		return clientPolicyBundleV2{}, fmt.Errorf("managed rule pack version %q is not supported by this client", bundle.ManagedRulePackVersion)
	}
	expectedManagedRules := len(desktopManagedRuleSet.Rules) + len(desktopManagedRuleSet.Combos)
	if len(bundle.ManagedRules) != expectedManagedRules {
		return clientPolicyBundleV2{}, fmt.Errorf("policy bundle has %d managed rules; expected %d", len(bundle.ManagedRules), expectedManagedRules)
	}
	hasPriority := false
	hasMissingPriority := false
	for _, rule := range bundle.ManagedRules {
		hasPriority = hasPriority || rule.Priority != 0
		hasMissingPriority = hasMissingPriority || rule.Priority == 0
	}
	for _, rule := range bundle.CustomRules {
		hasPriority = hasPriority || rule.Priority != 0
		hasMissingPriority = hasMissingPriority || rule.Priority == 0
	}
	if hasPriority && hasMissingPriority {
		return clientPolicyBundleV2{}, errors.New("policy bundle mixes priority-capable and legacy rules")
	}
	if !hasPriority && mode != clientPolicyBundlePersisted {
		return clientPolicyBundleV2{}, errors.New("policy bundle is missing negotiated rule priorities")
	}
	priorityAdmin := hasPriority
	if !priorityAdmin && len(bundle.TrafficExclusions) != 0 {
		return clientPolicyBundleV2{}, errors.New("priority-free persisted policy bundle contains unsupported traffic exclusions")
	}
	knownManaged := make(map[string]struct{}, len(desktopManagedRuleSet.Rules)+len(desktopManagedRuleSet.Combos))
	for _, rule := range desktopManagedRuleSet.Rules {
		knownManaged[rule.ID] = struct{}{}
	}
	for _, rule := range desktopManagedRuleSet.Combos {
		knownManaged[rule.ID] = struct{}{}
	}
	seenManaged := make(map[string]struct{}, len(bundle.ManagedRules))
	for i := range bundle.ManagedRules {
		rule := &bundle.ManagedRules[i]
		rule.ID = strings.TrimSpace(rule.ID)
		_, known := knownManaged[rule.ID]
		if !known || rule.Version != bundle.ManagedRulePackVersion {
			return clientPolicyBundleV2{}, fmt.Errorf("managed rule %q is not supported by this client", rule.ID)
		}
		if _, duplicate := seenManaged[rule.ID]; duplicate {
			return clientPolicyBundleV2{}, fmt.Errorf("duplicate managed rule %q", rule.ID)
		}
		seenManaged[rule.ID] = struct{}{}
		if rule.Status != "active" && rule.Status != "disabled" {
			return clientPolicyBundleV2{}, fmt.Errorf("managed rule %q has invalid status", rule.ID)
		}
		if !validClientRuleAction(rule.ConfiguredAction) || !validClientRuleAction(rule.EffectiveAction) {
			return clientPolicyBundleV2{}, fmt.Errorf("managed rule %q has invalid action", rule.ID)
		}
		if priorityAdmin && !validClientRulePriority(rule.Priority) {
			return clientPolicyBundleV2{}, fmt.Errorf("managed rule %q has invalid priority", rule.ID)
		}
	}

	if len(bundle.CustomRules) > 1000 {
		return clientPolicyBundleV2{}, errors.New("policy bundle has too many custom rules")
	}
	seenCustom := make(map[string]struct{}, len(bundle.CustomRules))
	for i := range bundle.CustomRules {
		rule := &bundle.CustomRules[i]
		rule.ID = strings.TrimSpace(rule.ID)
		if rule.ID == "" || len(rule.ID) > 128 || containsControl(rule.ID) || rule.Version < 1 {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %d has an invalid identity", i)
		}
		if _, duplicate := seenCustom[rule.ID]; duplicate {
			return clientPolicyBundleV2{}, fmt.Errorf("duplicate custom rule %q", rule.ID)
		}
		seenCustom[rule.ID] = struct{}{}
		if rule.Status != "active" || !validClientRuleAction(rule.ConfiguredAction) || !validClientRuleAction(rule.EffectiveAction) {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %q is not an active valid rule", rule.ID)
		}
		if priorityAdmin && !validClientRulePriority(rule.Priority) {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %q has invalid priority", rule.ID)
		}
		if err := validateClientRuleConditions(&rule.Conditions, false); err != nil {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %q conditions: %w", rule.ID, err)
		}
		if err := validateClientRuleConditions(&rule.Exceptions, true); err != nil {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %q exceptions: %w", rule.ID, err)
		}
	}
	if !priorityAdmin {
		for i := range bundle.ManagedRules {
			bundle.ManagedRules[i].Priority = legacyClientRulePriority
		}
		for i := range bundle.CustomRules {
			bundle.CustomRules[i].Priority = legacyClientRulePriority
		}
	}
	sort.Slice(bundle.ManagedRules, func(i, j int) bool { return bundle.ManagedRules[i].ID < bundle.ManagedRules[j].ID })
	sort.Slice(bundle.CustomRules, func(i, j int) bool { return bundle.CustomRules[i].ID < bundle.CustomRules[j].ID })
	return bundle, nil
}

func validateClientTrafficRouting(bundle *clientPolicyBundleV2) error {
	validOS := map[string]bool{"windows": true, "macos": true, "linux": true}
	for os, mode := range bundle.TrafficModes {
		if !validOS[os] {
			return fmt.Errorf("traffic_modes has unsupported OS %q", os)
		}
		if mode != "all" && mode != "ai_only" && mode != "all_plus_exclusions" {
			return fmt.Errorf("traffic_modes has invalid %s mode %q", os, mode)
		}
	}
	for os, exclusions := range bundle.TrafficExclusions {
		if !validOS[os] {
			return fmt.Errorf("traffic_exclusions has unsupported OS %q", os)
		}
		cleaned, err := trafficrouting.ValidateExclusions(exclusions)
		if err != nil {
			return fmt.Errorf("traffic_exclusions %s: %w", os, err)
		}
		bundle.TrafficExclusions[os] = cleaned
	}
	return nil
}

func computeClientPolicyBundleVersion(bundle clientPolicyBundleV2) (string, error) {
	bundle.BundleVersion = ""
	bundle.EvidenceProof = nil
	raw, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	return "pb_" + hex.EncodeToString(hash[:16]), nil
}

func validateClientEvidenceProof(proof *clientEvidenceProof) error {
	if proof == nil || proof.Version != "1" || strings.TrimSpace(proof.KeyID) == "" ||
		len(proof.KeyID) > 128 || containsControl(proof.KeyID) {
		return errors.New("policy bundle has an invalid evidence_proof")
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof.Signature)
	if err != nil || len(signature) != 64 {
		return errors.New("policy bundle has an invalid evidence_proof")
	}
	return nil
}

func isLowerHex(value string) bool {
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

func validateAssignedRole(raw string, policies []ClientRole) error {
	role := strings.TrimSpace(raw)
	if role == "" {
		return nil
	}
	if len([]rune(role)) > 128 || containsControl(role) {
		return errors.New("assigned_role is invalid")
	}
	for _, policy := range policies {
		if policy.Name == role {
			return nil
		}
	}
	return fmt.Errorf("assigned role %q is absent from policies", role)
}

func validateClientRuleConditions(conditions *clientRuleConditions, allowEmpty bool) error {
	var err error
	if conditions.Applications, err = normalizeClientConditionValues(conditions.Applications, 128, 128); err != nil {
		return err
	}
	if conditions.Roles, err = normalizeClientConditionValues(conditions.Roles, 128, 128); err != nil {
		return err
	}
	if conditions.DataTypes, err = normalizeClientConditionValues(conditions.DataTypes, 16, 64); err != nil {
		return err
	}
	for _, dataType := range conditions.DataTypes {
		switch dataType {
		case "api_key", "ssn", "credit_card", "prompt_injection":
		default:
			return fmt.Errorf("unsupported data type %q", dataType)
		}
	}
	if conditions.Keywords, err = normalizeClientConditionValues(conditions.Keywords, 20, 128); err != nil {
		return err
	}
	for _, keyword := range conditions.Keywords {
		if len([]rune(keyword)) < 2 {
			return errors.New("keyword is too short")
		}
	}
	if !allowEmpty && clientRuleConditionsEmpty(*conditions) {
		return errors.New("at least one condition is required")
	}
	return nil
}

func normalizeClientConditionValues(values []string, maxItems, maxRunes int) ([]string, error) {
	if len(values) > maxItems {
		return nil, errors.New("too many condition values")
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.ToLower(strings.Join(strings.Fields(raw), " "))
		if value == "" || len([]rune(value)) > maxRunes || containsControl(value) {
			return nil, errors.New("invalid condition value")
		}
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func clientRuleConditionsEmpty(conditions clientRuleConditions) bool {
	return len(conditions.Applications)+len(conditions.Roles)+len(conditions.DataTypes)+len(conditions.Keywords) == 0
}

func (pe *PolicyEnforcer) ApplicationDomains() []string {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	if !pe.hasApplicationPolicy {
		return nil
	}
	domains := make([]string, 0, len(pe.applicationPolicy.Services)*2)
	for _, service := range pe.applicationPolicy.Services {
		domains = append(domains, service.Domain)
		domains = append(domains, service.Aliases...)
	}
	return domains
}

func (pe *PolicyEnforcer) BundleVersion() string {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.bundleVersion
}

func policyEvidenceKey(policyVersion, bundleVersion string) string {
	return policyVersion + "\x00" + bundleVersion
}

// EvidenceProof returns a copy of a proof retained for the exact bundle that
// produced an event. A bounded history covers requests that finish after a
// newer policy bundle has already been activated.
func (pe *PolicyEnforcer) EvidenceProof(policyVersion, bundleVersion string) *clientEvidenceProof {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	proof, ok := pe.evidenceProofs[policyEvidenceKey(policyVersion, bundleVersion)]
	if !ok {
		return nil
	}
	return &proof
}

// policyEvaluationSnapshot is one immutable request-time view of every policy
// surface the proxy evaluates. A bundle refresh may publish a new snapshot in
// parallel, but application, provider, runtime, content, and quota decisions
// for an individual request must all come from this same signed tuple.
type policyEvaluationSnapshot struct {
	policyUnavailable     bool
	failOpenWithoutPolicy bool
	roles                 []ClientRole
	assignedRole          string
	policyVersion         string
	bundleVersion         string
	applicationPolicy     applicationpolicy.Snapshot
	hasApplicationPolicy  bool
	managedRules          []clientManagedRule
	customRules           []clientCustomRule
	failOpen              bool
	evidenceProof         *clientEvidenceProof
}

func (pe *PolicyEnforcer) evaluationSnapshot() policyEvaluationSnapshot {
	if pe == nil {
		return policyEvaluationSnapshot{}
	}
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	snapshot := policyEvaluationSnapshot{
		policyUnavailable:     pe.cfg != nil && !pe.synced,
		failOpenWithoutPolicy: pe.failOpenKnown && pe.failOpen,
		roles:                 append([]ClientRole(nil), pe.roles...),
		assignedRole:          pe.assignedRole,
		policyVersion:         pe.policyVersion,
		bundleVersion:         pe.bundleVersion,
		applicationPolicy:     pe.applicationPolicy,
		hasApplicationPolicy:  pe.hasApplicationPolicy,
		managedRules:          append([]clientManagedRule(nil), pe.managedRules...),
		customRules:           append([]clientCustomRule(nil), pe.customRules...),
		failOpen:              pe.failOpen,
	}
	if proof, ok := pe.evidenceProofs[policyEvidenceKey(pe.policyVersion, pe.bundleVersion)]; ok {
		snapshot.evidenceProof = &proof
	}
	return snapshot
}

func (snapshot policyEvaluationSnapshot) EvidenceProof() *clientEvidenceProof {
	if snapshot.evidenceProof == nil {
		return nil
	}
	proof := *snapshot.evidenceProof
	return &proof
}

// unavailablePolicyVerdict preserves the signed first-sync posture while
// keeping every request decision on one immutable policy snapshot. The second
// return value distinguishes an unsynchronized fail-open client from a client
// that has a synchronized (possibly empty) policy.
func (snapshot policyEvaluationSnapshot) unavailablePolicyVerdict() (*BlockVerdict, bool) {
	if !snapshot.policyUnavailable {
		return nil, false
	}
	if snapshot.failOpenWithoutPolicy {
		return nil, true
	}
	return policySyncUnavailableVerdict(), true
}

// clientTrafficOS maps the Go runtime OS to the traffic-mode key the gateway
// uses in the policy bundle (windows|macos|linux).
func clientTrafficOS() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	default:
		return "linux"
	}
}

// TrafficMode returns the routing posture the gateway set for this client's OS
// (all | ai_only | all_plus_exclusions). Absent / unsynced => ai_only, the safe
// minimal-interception default.
func (pe *PolicyEnforcer) TrafficMode() string {
	pe.mu.RLock()
	modes := pe.trafficModes
	pe.mu.RUnlock()
	if modes != nil {
		if m := modes[clientTrafficOS()]; m == "all" || m == "ai_only" || m == "all_plus_exclusions" {
			return m
		}
	}
	return "ai_only"
}

// TrafficExclusions returns an immutable copy of this OS's signed routing
// exclusions. They take effect only when TrafficMode is all_plus_exclusions.
func (pe *PolicyEnforcer) TrafficExclusions() []clientTrafficExclusion {
	pe.mu.RLock()
	exclusions := append([]clientTrafficExclusion(nil), pe.trafficExclusions[clientTrafficOS()]...)
	pe.mu.RUnlock()
	return exclusions
}

// systemProxyPolicy is the authenticated routing subset needed by native OS
// adapters. Process proxy variables can represent only full coverage; host
// bypasses are meaningful only in all_plus_exclusions.
type systemProxyPolicy struct {
	TrafficMode        string
	HostExclusions     []clientTrafficExclusion
	FullCoverage       bool
	ApplicationDomains []string
	Exclusions         []clientTrafficExclusion
	PACRevision        string
}

func (policy systemProxyPolicy) clone() systemProxyPolicy {
	policy.HostExclusions = append([]clientTrafficExclusion(nil), policy.HostExclusions...)
	policy.ApplicationDomains = append([]string(nil), policy.ApplicationDomains...)
	policy.Exclusions = append([]clientTrafficExclusion(nil), policy.Exclusions...)
	return policy
}

func systemProxyPolicyForBundle(bundle clientPolicyBundleV2) systemProxyPolicy {
	mode := bundle.TrafficModes[clientTrafficOS()]
	if mode != "all" && mode != "all_plus_exclusions" {
		mode = "ai_only"
	}
	policy := systemProxyPolicy{
		TrafficMode: mode,
		FullCoverage: bundle.ApplicationPolicy.Mode == applicationpolicy.ModeAllowlist ||
			bundle.ApplicationPolicy.Mode == applicationpolicy.ModeMonitor,
	}
	for _, service := range bundle.ApplicationPolicy.Services {
		policy.ApplicationDomains = append(policy.ApplicationDomains, service.Domain)
		policy.ApplicationDomains = append(policy.ApplicationDomains, service.Aliases...)
	}
	if mode == "all_plus_exclusions" {
		policy.Exclusions = append([]clientTrafficExclusion(nil), bundle.TrafficExclusions[clientTrafficOS()]...)
		for _, exclusion := range bundle.TrafficExclusions[clientTrafficOS()] {
			if exclusion.Type == "host" {
				policy.HostExclusions = append(policy.HostExclusions, exclusion)
			}
		}
	}
	return policy
}

func (pe *PolicyEnforcer) SystemProxyPolicy() systemProxyPolicy {
	pe.mu.RLock()
	policy := systemProxyPolicyForBundle(clientPolicyBundleV2{
		ApplicationPolicy: pe.applicationPolicy,
		TrafficModes:      pe.trafficModes, TrafficExclusions: pe.trafficExclusions,
	})
	synced, hasApplicationPolicy := pe.synced, pe.hasApplicationPolicy
	failOpenWithoutPolicy := pe.failOpenKnown && pe.failOpen
	pe.mu.RUnlock()
	if !hasApplicationPolicy {
		policy.ApplicationDomains = nil
		policy.FullCoverage = false
	}
	if !synced {
		policy.FullCoverage = false
		if !failOpenWithoutPolicy && pe.cfg != nil {
			snapshot := pe.cfg.Snapshot()
			policy.FullCoverage = snapshot.Mode == "org" && snapshot.Enrolled()
		}
	}
	return policy
}

func (pe *PolicyEnforcer) RequiresFullApplicationCoverage() bool {
	pe.mu.RLock()
	synced := pe.synced
	hasApplicationPolicy := pe.hasApplicationPolicy
	mode := pe.applicationPolicy.Mode
	failOpenWithoutPolicy := pe.failOpenKnown && pe.failOpen
	pe.mu.RUnlock()
	if synced {
		return hasApplicationPolicy && (mode == applicationpolicy.ModeAllowlist || mode == applicationpolicy.ModeMonitor)
	}
	if failOpenWithoutPolicy {
		return false
	}
	// An enrolled organization client without an authenticated v2 bundle must
	// capture all web destinations. EvaluateApplication then denies them with a
	// policy-unavailable verdict. PAC infrastructure bypasses remain available
	// so policy refresh, token rotation, updates, and the local dashboard recover.
	if pe.cfg == nil {
		return false
	}
	snapshot := pe.cfg.Snapshot()
	return snapshot.Mode == "org" && snapshot.Enrolled()
}

func (pe *PolicyEnforcer) EvaluateApplication(host string) *BlockVerdict {
	verdict, _, _ := pe.EvaluateApplicationWithIdentity(host)
	return verdict
}

// EvaluateApplicationWithIdentity returns the application decision and the
// exact signed policy tuple used to make it. An Allow decision intentionally
// has no verdict/evidence marker, but callers still need the tuple so benign
// native traffic is reported with the current desktop usage schema.
func (pe *PolicyEnforcer) EvaluateApplicationWithIdentity(host string) (*BlockVerdict, string, string) {
	return pe.evaluationSnapshot().EvaluateApplicationWithIdentity(host)
}

func (snapshot policyEvaluationSnapshot) EvaluateApplicationWithIdentity(host string) (*BlockVerdict, string, string) {
	if verdict, unavailable := snapshot.unavailablePolicyVerdict(); unavailable {
		if verdict == nil {
			return nil, "", ""
		}
		return verdict, verdict.PolicyVersion, verdict.BundleVersion
	}
	if !snapshot.hasApplicationPolicy {
		return nil, "", ""
	}
	policy := snapshot.applicationPolicy
	policyVersion := snapshot.policyVersion
	bundleVersion := snapshot.bundleVersion

	decision, err := applicationpolicy.Evaluate(policy, host)
	if err != nil {
		verdict := &BlockVerdict{
			Blocked: true, Mode: "block", Rule: "application-policy", Type: "application_policy_invalid",
			Label: "Application policy unavailable", Reason: "Application policy could not evaluate the destination; request denied",
			PolicyVersion: policyVersion, ApplicationPolicyVersion: policy.Version,
			BundleVersion: bundleVersion,
		}
		return snapshot.bindPolicyEvidence(verdict), policyVersion, bundleVersion
	}
	if decision.Disposition == applicationpolicy.DispositionAllow {
		return nil, policyVersion, bundleVersion
	}
	service := decision.ServiceID
	if service == "" {
		service = "unlisted-application"
	}
	prepared := string(decision.Intent)
	label := service
	if decision.Disposition == applicationpolicy.DispositionMonitor {
		label += " (prepared intent: " + prepared + ")"
	}
	verdict := &BlockVerdict{
		Blocked:                  decision.Disposition == applicationpolicy.DispositionBlock,
		Mode:                     mapApplicationDispositionMode(decision.Disposition),
		Rule:                     "application-policy",
		Reason:                   applicationDecisionReason(decision, service),
		Type:                     "application_policy",
		Label:                    label,
		PolicyVersion:            policyVersion,
		ApplicationPolicyVersion: decision.PolicyVersion,
		BundleVersion:            bundleVersion,
		ApplicationID:            decision.ServiceID,
		ApplicationIntent:        string(decision.Intent),
		ApplicationReason:        decision.ReasonCode,
	}
	return snapshot.bindPolicyEvidence(verdict), policyVersion, bundleVersion
}

func mapApplicationDispositionMode(disposition applicationpolicy.Disposition) string {
	if disposition == applicationpolicy.DispositionMonitor {
		return "monitor"
	}
	return "block"
}

func applicationDecisionReason(decision applicationpolicy.Decision, service string) string {
	switch decision.ReasonCode {
	case "application_denylisted":
		return "Application " + service + " is blocked by the organization denylist"
	case "application_not_allowlisted":
		return "Application " + service + " is not on the organization allowlist"
	default:
		return "Application " + service + " is monitored; prepared intent is " + string(decision.Intent)
	}
}

func (pe *PolicyEnforcer) applicationID(host string) string {
	pe.mu.RLock()
	if !pe.hasApplicationPolicy {
		pe.mu.RUnlock()
		return ""
	}
	policy := pe.applicationPolicy
	pe.mu.RUnlock()
	decision, err := applicationpolicy.Evaluate(policy, host)
	if err != nil || !decision.Matched {
		return ""
	}
	return decision.ServiceID
}

func (pe *PolicyEnforcer) EvaluateRuntimeRules(host, body string) []*BlockVerdict {
	return pe.evaluationSnapshot().EvaluateRuntimeRules(host, body)
}

func (snapshot policyEvaluationSnapshot) EvaluateRuntimeRules(host, body string) []*BlockVerdict {
	if verdict, unavailable := snapshot.unavailablePolicyVerdict(); unavailable {
		if verdict == nil {
			return nil
		}
		return []*BlockVerdict{verdict}
	}
	if !snapshot.hasApplicationPolicy {
		return nil
	}
	policyVersion := snapshot.policyVersion
	assignedRole := snapshot.assignedRole
	managed := snapshot.managedRules
	custom := snapshot.customRules
	applicationPolicy := snapshot.applicationPolicy
	bundleVersion := snapshot.bundleVersion
	failOpen := snapshot.failOpen

	applicationID := ""
	if decision, err := applicationpolicy.Evaluate(applicationPolicy, host); err == nil && decision.Matched {
		applicationID = decision.ServiceID
	}
	roleNames := make([]string, 0, 1)
	if assignedRole != "" {
		roleNames = append(roleNames, strings.ToLower(assignedRole))
	}

	// Provider-owned system instructions, prior turns, tool schemas, and
	// request metadata are not the current user message. Managed and custom
	// rules therefore share the same current-message inspection view.
	// Grok's browser transports must never fall back to scanning an unknown or
	// malformed wire envelope because its metadata contains numeric IDs that
	// can resemble governed data.
	decodedCurrentPrompt := extractRuntimeRuleCurrentUserText(host, body)
	inputBytes := []byte(body)
	scopedInspection := false
	managedInspectionUnavailable := false
	if _, recognized := extractRuntimeRuleScopedText(host, body); recognized {
		inputBytes = decodedCurrentPrompt
		scopedInspection = true
		if body != "" && len(inputBytes) == 0 {
			managedInspectionUnavailable = true
		}
	} else if body != "" && runtimeRuleUsesGrokPrompt(host) {
		inputBytes = nil
		scopedInspection = true
		managedInspectionUnavailable = true
	}
	if managedInspectionUnavailable && !failOpen {
		// Fail-closed inspection posture is authoritative. A role/application-
		// only custom Monitor must not outrank an unavailable content view.
		return runtimeRuleInspectionUnavailable(false, policyVersion, bundleVersion)
	}
	incompleteInspection := len(inputBytes) > normalizer.MaxInputBytes ||
		(scopedInspection && len(inputBytes) >= normalizer.MaxInputBytes && len(body) > len(inputBytes))
	if incompleteInspection && !failOpen {
		return runtimeRuleInspectionIncomplete(false, policyVersion, bundleVersion)
	}
	// A body larger than the normalizer's 64 KiB cap (common for coding
	// assistants that send file contents / long context) can't be normalized
	// whole. Fail-closed was denied above; fail-open inspects the bounded head
	// and emits explicit incomplete-inspection evidence below.
	if len(inputBytes) > normalizer.MaxInputBytes {
		inputBytes = inputBytes[:normalizer.MaxInputBytes]
	}
	var normalized []byte
	var err error
	if !managedInspectionUnavailable {
		normalized, _, err = normalizer.Normalize(context.Background(), inputBytes)
		if err != nil {
			return runtimeRuleInspectionUnavailable(failOpen, policyVersion, bundleVersion)
		}
	}

	var normalizedCurrentPrompt []byte
	if len(decodedCurrentPrompt) > 0 {
		normalizedCurrentPrompt, _, err = normalizer.Normalize(context.Background(), decodedCurrentPrompt)
		if err != nil {
			return runtimeRuleInspectionUnavailable(failOpen, policyVersion, bundleVersion)
		}
	}
	managedByID := make(map[string]clientManagedRule, len(managed))
	for _, control := range managed {
		managedByID[control.ID] = control
	}

	type prioritizedVerdict struct {
		priority int
		verdict  *BlockVerdict
	}
	prioritized := make([]prioritizedVerdict, 0)
	var managedMatches []rules.Match
	if !managedInspectionUnavailable {
		managedMatches = desktopManagedEngine.Match(context.Background(), normalized)
	}
	seenManaged := make(map[string]bool, len(managedMatches))
	for _, match := range managedMatches {
		if seenManaged[match.RuleID] {
			continue
		}
		seenManaged[match.RuleID] = true
		control, exists := managedByID[match.RuleID]
		if !exists {
			control = defaultClientManagedRule(match)
		}
		if control.Status != "active" {
			continue
		}
		prioritized = append(prioritized, prioritizedVerdict{
			priority: control.Priority,
			verdict:  runtimeRuleVerdict(match.RuleID, control.Version, control.ConfiguredAction, control.EffectiveAction, policyVersion, bundleVersion, "Managed rule matched request content"),
		})
	}

	// Custom rules evaluate the same current user/provider segment as managed
	// rules. Request keys and old-turn conditions or exceptions must not change
	// the tenant-authored decision for the current prompt.
	rawText := string(decodedCurrentPrompt)
	normalizedText := string(normalizedCurrentPrompt)
	context := clientRuntimeRuleContext{
		ApplicationID:           strings.ToLower(applicationID),
		Roles:                   roleNames,
		RawText:                 rawText,
		NormalizedText:          normalizedText,
		LowerText:               strings.ToLower(rawText),
		LowerNormalizedText:     strings.ToLower(normalizedText),
		CanonicalNormalizedText: strings.ToLower(strings.Join(strings.Fields(normalizedText), " ")),
	}
	for _, rule := range custom {
		if !clientRuleConditionsMatch(rule.Conditions, context) ||
			(!clientRuleConditionsEmpty(rule.Exceptions) && clientRuleConditionsMatch(rule.Exceptions, context)) {
			continue
		}
		prioritized = append(prioritized, prioritizedVerdict{
			priority: rule.Priority,
			verdict:  runtimeRuleVerdict(rule.ID, fmt.Sprintf("%d", rule.Version), rule.ConfiguredAction, rule.EffectiveAction, policyVersion, bundleVersion, "Custom rule matched request content"),
		})
	}
	// Lower numbers run first. Block is only a tiebreaker for rules with the
	// same priority; a lower-priority Block must not preempt a higher-priority
	// Monitor. Keep every match in the returned slice so evidence remains
	// complete even though the first verdict decides the request.
	sort.SliceStable(prioritized, func(i, j int) bool {
		if prioritized[i].priority != prioritized[j].priority {
			return prioritized[i].priority < prioritized[j].priority
		}
		if prioritized[i].verdict.Blocked != prioritized[j].verdict.Blocked {
			return prioritized[i].verdict.Blocked
		}
		return prioritized[i].verdict.Rule < prioritized[j].verdict.Rule
	})
	verdicts := make([]*BlockVerdict, len(prioritized))
	for i := range prioritized {
		verdicts[i] = prioritized[i].verdict
	}
	if managedInspectionUnavailable {
		// Keep any application/role-only custom-rule match ahead of the
		// inspection posture. With no such match, the explicit unavailable
		// verdict becomes the request decision without attributing metadata to
		// a managed content rule.
		verdicts = append(verdicts, runtimeRuleInspectionUnavailable(failOpen, policyVersion, bundleVersion)[0])
	}
	if incompleteInspection {
		// Keep actual covered matches ahead of the fail-open observation so a
		// detected Block still wins. With no covered match, the explicit
		// incomplete verdict prevents Activity from claiming a clean inspection.
		verdicts = append(verdicts, runtimeRuleInspectionIncomplete(true, policyVersion, bundleVersion)[0])
	}
	return verdicts
}

func runtimeRuleInspectionUnavailable(failOpen bool, policyVersion, bundleVersion string) []*BlockVerdict {
	// Honor the tenant's posture for every managed-rule inspection view:
	// fail-open observes while fail-closed denies an uninspectable request.
	if failOpen {
		return []*BlockVerdict{{
			Blocked: false, Mode: "observe", Rule: "managed-rule-engine", Type: "rule_engine_unavailable",
			Label: "Content inspection unavailable", Reason: "Request content could not be normalized for managed-rule evaluation; allowed under fail-open policy",
			PolicyVersion: policyVersion,
			BundleVersion: bundleVersion,
		}}
	}
	return []*BlockVerdict{{
		Blocked: true, Mode: "block", Rule: "managed-rule-engine", Type: "rule_engine_unavailable",
		Label: "Content inspection unavailable", Reason: "Request content could not be normalized for managed-rule evaluation; request denied",
		PolicyVersion: policyVersion,
		BundleVersion: bundleVersion,
	}}
}

func runtimeRuleInspectionIncomplete(failOpen bool, policyVersion, bundleVersion string) []*BlockVerdict {
	if failOpen {
		return []*BlockVerdict{{
			Blocked: false, Mode: "observe", Rule: "managed-rule-engine", Type: "rule_engine_unavailable",
			Label: "Content inspection incomplete", Reason: "Request exceeded bounded managed-rule inspection coverage; allowed under fail-open policy with incomplete inspection",
			PolicyVersion: policyVersion,
			BundleVersion: bundleVersion,
		}}
	}
	return []*BlockVerdict{{
		Blocked: true, Mode: "block", Rule: "managed-rule-engine", Type: "rule_engine_unavailable",
		Label: "Content inspection incomplete", Reason: "Request exceeded bounded managed-rule inspection coverage; request denied",
		PolicyVersion: policyVersion,
		BundleVersion: bundleVersion,
	}}
}

type runtimeRuleMessage struct {
	Role        string `json:"role"`
	Type        string `json:"type"`
	Text        string `json:"text"`
	ContentType string `json:"content_type"`
	Author      struct {
		Role string `json:"role"`
	} `json:"author"`
	Content json.RawMessage   `json:"content"`
	Output  json.RawMessage   `json:"output"`
	Parts   []json.RawMessage `json:"parts"`
}

type runtimeRuleGeminiPart struct {
	Text             string `json:"text"`
	FunctionResponse *struct {
		Response json.RawMessage `json:"response"`
	} `json:"functionResponse"`
}

type runtimeRuleGeminiContent struct {
	Role  string                  `json:"role"`
	Parts []runtimeRuleGeminiPart `json:"parts"`
}

type runtimeRuleRequest struct {
	Messages []runtimeRuleMessage       `json:"messages"`
	Contents []runtimeRuleGeminiContent `json:"contents"`
	Input    json.RawMessage            `json:"input"`
	Message  json.RawMessage            `json:"message"`
	Prompt   json.RawMessage            `json:"prompt"`
}

// redactRuntimeRequestBody transforms only the current user/tool segment in
// recognized provider envelopes. Unknown JSON shapes are redacted recursively
// instead of being forwarded unchanged; this mirrors the detector's raw-body
// fallback while avoiding mutation of provider-owned metadata in known shapes.
func redactRuntimeRequestBody(host string, body []byte) ([]byte, detection.RedactionSummary, error) {
	if len(body) == 0 {
		return body, detection.RedactionSummary{}, nil
	}
	var root any
	if err := json.Unmarshal(body, &root); err != nil {
		redacted, summary := detection.RedactText(string(body))
		return []byte(redacted), summary, nil
	}
	object, ok := root.(map[string]any)
	if !ok {
		redacted, summary := redactRuntimeJSONValue(root)
		encoded, err := json.Marshal(redacted)
		return encoded, summary, err
	}

	var summary detection.RedactionSummary
	redactField := func(key string) bool {
		value, exists := object[key]
		if !exists {
			return false
		}
		object[key], summary = redactRuntimeJSONValue(value)
		return true
	}

	if runtimeRuleUsesGrokPrompt(host) {
		if redactField("prompt") {
			encoded, err := json.Marshal(object)
			return encoded, summary, err
		}
	}
	if runtimeRuleUsesCohereMessage(host) {
		if redactField("message") && summary.Count > 0 {
			encoded, err := json.Marshal(object)
			return encoded, summary, err
		}
	}
	if messages, exists := object["messages"].([]any); exists {
		for i := len(messages) - 1; i >= 0; i-- {
			message, ok := messages[i].(map[string]any)
			if !ok || !runtimeJSONMessageInspectable(message) {
				continue
			}
			if content, ok := message["content"]; ok {
				message["content"], summary = redactRuntimeJSONValue(content)
			}
			break
		}
		encoded, err := json.Marshal(object)
		return encoded, summary, err
	}
	if contents, exists := object["contents"].([]any); exists {
		for i := len(contents) - 1; i >= 0; i-- {
			content, ok := contents[i].(map[string]any)
			if !ok {
				continue
			}
			role, _ := content["role"].(string)
			if role != "" && !strings.EqualFold(strings.TrimSpace(role), "user") {
				continue
			}
			if parts, ok := content["parts"]; ok {
				content["parts"], summary = redactRuntimeJSONValue(parts)
			}
			break
		}
		encoded, err := json.Marshal(object)
		return encoded, summary, err
	}
	if input, exists := object["input"]; exists {
		switch value := input.(type) {
		case string:
			object["input"], summary = redactRuntimeJSONValue(value)
		case []any:
			for i := len(value) - 1; i >= 0; i-- {
				item, ok := value[i].(map[string]any)
				if !ok || !runtimeJSONMessageInspectable(item) {
					continue
				}
				value[i], summary = redactRuntimeJSONValue(item)
				break
			}
		}
		encoded, err := json.Marshal(object)
		return encoded, summary, err
	}
	if redactField("prompt") {
		encoded, err := json.Marshal(object)
		return encoded, summary, err
	}

	// Unknown envelopes use the same conservative whole-body scope as legacy
	// detection. Only string values are changed, so JSON types stay intact.
	redacted, summary := redactRuntimeJSONValue(object)
	encoded, err := json.Marshal(redacted)
	return encoded, summary, err
}

func runtimeJSONMessageInspectable(message map[string]any) bool {
	role, _ := message["role"].(string)
	if strings.TrimSpace(role) == "" {
		if author, ok := message["author"].(map[string]any); ok {
			role, _ = author["role"].(string)
		}
	}
	if strings.EqualFold(strings.TrimSpace(role), "user") || strings.EqualFold(strings.TrimSpace(role), "tool") {
		return true
	}
	if strings.TrimSpace(role) != "" {
		return false
	}
	typeName, _ := message["type"].(string)
	switch strings.ToLower(strings.TrimSpace(typeName)) {
	case "input_text", "text", "function_call_output":
		return true
	}
	return false
}

func redactRuntimeJSONValue(value any) (any, detection.RedactionSummary) {
	switch current := value.(type) {
	case string:
		redacted, summary := detection.RedactText(current)
		return redacted, summary
	case []any:
		var total detection.RedactionSummary
		for i := range current {
			var summary detection.RedactionSummary
			current[i], summary = redactRuntimeJSONValue(current[i])
			total = mergeRuntimeRedactionSummary(total, summary)
		}
		return current, total
	case map[string]any:
		var total detection.RedactionSummary
		for key, item := range current {
			var summary detection.RedactionSummary
			current[key], summary = redactRuntimeJSONValue(item)
			total = mergeRuntimeRedactionSummary(total, summary)
		}
		return current, total
	default:
		return value, detection.RedactionSummary{}
	}
}

func mergeRuntimeRedactionSummary(left, right detection.RedactionSummary) detection.RedactionSummary {
	left.Count += right.Count
	seen := make(map[string]bool, len(left.Categories)+len(right.Categories))
	for _, category := range left.Categories {
		seen[category] = true
	}
	for _, category := range right.Categories {
		if !seen[category] {
			left.Categories = append(left.Categories, category)
			seen[category] = true
		}
	}
	sort.Strings(left.Categories)
	return left
}

// extractRuntimeRuleScopedText distinguishes a recognized provider request
// envelope from an unknown JSON shape. Recognized envelopes must never fall
// back to scanning provider-owned system/tool metadata merely because the
// current user text is empty.
func extractRuntimeRuleScopedText(host, body string) ([]byte, bool) {
	if body == "" || int64(len(body)) > maxInspectedRequestBody {
		return nil, false
	}
	if runtimeRuleUsesGeminiWebPrompt(host) {
		if prompt, recognized := extractGeminiWebPrompt([]byte(body)); recognized {
			return prompt, true
		}
	}
	var request runtimeRuleRequest
	if json.Unmarshal([]byte(body), &request) != nil {
		if runtimeRuleUsesGeminiWebPrompt(host) {
			// This function is reached only for a route already classified as a
			// generation request. An unknown Gemini browser envelope has no safe
			// raw-body fallback because the form also contains provider metadata.
			return nil, true
		}
		return nil, false
	}
	recognized := request.Messages != nil || request.Contents != nil ||
		len(request.Input) > 0 || len(request.Message) > 0 || len(request.Prompt) > 0
	if !recognized {
		if runtimeRuleUsesGeminiWebPrompt(host) {
			return nil, true
		}
		return nil, false
	}
	return extractRuntimeRuleUserText(host, body), true
}

// extractRuntimeRuleUserText returns a normalizer-sized decoded inspection
// view of user-authored text in the request shapes handled by the proxy. It is
// deliberately separate from extractUserPrompt: activity logging retains its
// 2,000-byte cap, while enforcement may inspect up to the normalizer's 64 KiB
// input limit. The proxy rejects bodies over maxInspectedRequestBody, and direct
// callers receive raw-body-only inspection above that same bound.
func extractRuntimeRuleUserText(host, body string) []byte {
	if body == "" || int64(len(body)) > maxInspectedRequestBody {
		return nil
	}
	if runtimeRuleUsesGeminiWebPrompt(host) {
		if prompt, recognized := extractGeminiWebPrompt([]byte(body)); recognized {
			return prompt
		}
	}
	var request runtimeRuleRequest
	if json.Unmarshal([]byte(body), &request) != nil {
		return nil
	}

	var text strings.Builder
	// Inspect the current prompt first so a long conversation history cannot
	// push it outside the 64 KiB inspection window, then include older user
	// turns while capacity remains.
	if runtimeRuleUsesCohereMessage(host) {
		appendRuntimeRuleContent(&text, request.Message)
	}
	for i := len(request.Messages) - 1; i >= 0; i-- {
		if runtimeRuleMessageIsInspectable(request.Messages[i]) {
			appendRuntimeRuleContent(&text, request.Messages[i].Content)
		}
	}
	for i := len(request.Contents) - 1; i >= 0; i-- {
		role := strings.TrimSpace(request.Contents[i].Role)
		// Gemini permits the role to be omitted for user input, but an explicit
		// model role is never treated as user-authored text.
		if role != "" && !strings.EqualFold(role, "user") {
			continue
		}
		for _, part := range request.Contents[i].Parts {
			appendRuntimeRuleText(&text, part.Text)
			if part.FunctionResponse != nil {
				appendRuntimeRuleFunctionResponse(&text, part.FunctionResponse.Response)
			}
		}
	}
	appendRuntimeRuleInput(&text, request.Input)
	appendRuntimeRuleContent(&text, request.Prompt)
	return []byte(text.String())
}

// extractRuntimeRuleCurrentUserText returns only the current provider/user
// segment used by custom conditions and exceptions. Unlike managed rules,
// custom rules must not let request metadata or an older conversation turn
// trigger a condition or suppress it through an exception.
func extractRuntimeRuleCurrentUserText(host, body string) []byte {
	if body == "" || int64(len(body)) > maxInspectedRequestBody {
		return nil
	}
	if runtimeRuleUsesGeminiWebPrompt(host) {
		if prompt, recognized := extractGeminiWebPrompt([]byte(body)); recognized {
			return prompt
		}
	}
	var request runtimeRuleRequest
	if json.Unmarshal([]byte(body), &request) != nil {
		return nil
	}
	var text strings.Builder
	if runtimeRuleUsesGrokPrompt(host) && len(request.Prompt) > 0 {
		appendRuntimeRuleContent(&text, request.Prompt)
		// An explicit Grok prompt field defines the current-user boundary even
		// when empty or unrecognized. Never fall through to older messages.
		return []byte(text.String())
	}
	if runtimeRuleUsesCohereMessage(host) && len(request.Message) > 0 {
		appendRuntimeRuleContent(&text, request.Message)
		if text.Len() > 0 {
			return []byte(text.String())
		}
	}
	for i := len(request.Messages) - 1; i >= 0; i-- {
		if runtimeRuleMessageIsInspectable(request.Messages[i]) {
			appendRuntimeRuleContent(&text, request.Messages[i].Content)
			return []byte(text.String())
		}
	}
	for i := len(request.Contents) - 1; i >= 0; i-- {
		role := strings.TrimSpace(request.Contents[i].Role)
		if role == "" || strings.EqualFold(role, "user") {
			appendRuntimeRuleGeminiParts(&text, request.Contents[i].Parts)
			return []byte(text.String())
		}
	}
	if len(request.Input) > 0 {
		appendRuntimeRuleCurrentInput(&text, request.Input)
		if text.Len() > 0 {
			return []byte(text.String())
		}
	}
	appendRuntimeRuleContent(&text, request.Prompt)
	return []byte(text.String())
}

func runtimeRuleUsesGrokPrompt(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "grok.com" || host == "api.x.ai"
}

func runtimeRuleUsesGeminiWebPrompt(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "gemini.google.com"
}

func runtimeRuleUsesCohereMessage(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	return host == "api.cohere.ai" || host == "api.cohere.com"
}

func appendRuntimeRuleGeminiParts(dst *strings.Builder, parts []runtimeRuleGeminiPart) {
	for _, part := range parts {
		appendRuntimeRuleText(dst, part.Text)
		if part.FunctionResponse != nil {
			appendRuntimeRuleFunctionResponse(dst, part.FunctionResponse.Response)
		}
	}
}

func appendRuntimeRuleCurrentInput(dst *strings.Builder, raw json.RawMessage) {
	var input string
	if json.Unmarshal(raw, &input) == nil {
		appendRuntimeRuleText(dst, input)
		return
	}
	var items []runtimeRuleMessage
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for i := len(items) - 1; i >= 0; i-- {
		item := items[i]
		if runtimeRuleMessageIsInspectable(item) {
			appendRuntimeRuleContent(dst, item.Content)
			return
		}
		if runtimeRuleMessageRole(item) != "" {
			continue
		}
		if strings.EqualFold(item.Type, "input_text") || strings.EqualFold(item.Type, "text") {
			appendRuntimeRuleText(dst, item.Text)
			return
		}
		if strings.EqualFold(item.Type, "function_call_output") {
			appendRuntimeRuleContent(dst, item.Output)
			return
		}
	}
}

func appendRuntimeRuleInput(dst *strings.Builder, raw json.RawMessage) {
	if len(raw) == 0 || dst.Len() >= normalizer.MaxInputBytes {
		return
	}
	var input string
	if json.Unmarshal(raw, &input) == nil {
		appendRuntimeRuleText(dst, input)
		return
	}
	var items []runtimeRuleMessage
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for i := len(items) - 1; i >= 0; i-- {
		item := items[i]
		if runtimeRuleMessageIsInspectable(item) {
			appendRuntimeRuleContent(dst, item.Content)
			continue
		}
		if runtimeRuleMessageRole(item) != "" {
			continue
		}
		if strings.EqualFold(item.Type, "input_text") || strings.EqualFold(item.Type, "text") {
			appendRuntimeRuleText(dst, item.Text)
			continue
		}
		if strings.EqualFold(item.Type, "function_call_output") {
			appendRuntimeRuleContent(dst, item.Output)
		}
	}
}

func appendRuntimeRuleContent(dst *strings.Builder, raw json.RawMessage) {
	appendRuntimeRuleContentDepth(dst, raw, 0)
}

func appendRuntimeRuleContentDepth(dst *strings.Builder, raw json.RawMessage, depth int) {
	if len(raw) == 0 || dst.Len() >= normalizer.MaxInputBytes {
		return
	}
	if depth > 4 {
		return
	}
	var content string
	if json.Unmarshal(raw, &content) == nil {
		appendRuntimeRuleText(dst, content)
		return
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) == nil {
		for _, entry := range entries {
			appendRuntimeRuleContentDepth(dst, entry, depth+1)
		}
		return
	}
	var part runtimeRuleMessage
	if json.Unmarshal(raw, &part) != nil {
		return
	}
	partType := strings.ToLower(strings.TrimSpace(part.Type))
	switch partType {
	case "", "text", "input_text":
		appendRuntimeRuleText(dst, part.Text)
	case "tool_result":
		appendRuntimeRuleContentDepth(dst, part.Content, depth+1)
	}
	// ChatGPT web represents user text as content.parts, usually an array of
	// strings. Only allowlisted text content objects are traversed.
	contentType := strings.ToLower(strings.TrimSpace(part.ContentType))
	if len(part.Parts) > 0 && (contentType == "" || contentType == "text" || contentType == "multimodal_text") {
		for _, entry := range part.Parts {
			appendRuntimeRuleContentDepth(dst, entry, depth+1)
		}
	}
}

func appendRuntimeRuleFunctionResponse(dst *strings.Builder, raw json.RawMessage) {
	if len(raw) == 0 || dst.Len() >= normalizer.MaxInputBytes {
		return
	}
	var direct string
	if json.Unmarshal(raw, &direct) == nil {
		appendRuntimeRuleText(dst, direct)
		return
	}
	// Function responses are provider/tool data, not arbitrary request
	// metadata. Traverse only documented text-bearing result keys.
	var response struct {
		Output  json.RawMessage `json:"output"`
		Result  json.RawMessage `json:"result"`
		Content json.RawMessage `json:"content"`
		Text    json.RawMessage `json:"text"`
		Payload json.RawMessage `json:"payload"`
	}
	if json.Unmarshal(raw, &response) != nil {
		return
	}
	for _, value := range []json.RawMessage{response.Output, response.Result, response.Content, response.Text, response.Payload} {
		appendRuntimeRuleContentDepth(dst, value, 0)
	}
}

func runtimeRuleMessageRole(message runtimeRuleMessage) string {
	if role := strings.TrimSpace(message.Role); role != "" {
		return role
	}
	return strings.TrimSpace(message.Author.Role)
}

func runtimeRuleMessageIsInspectable(message runtimeRuleMessage) bool {
	role := runtimeRuleMessageRole(message)
	return strings.EqualFold(role, "user") || strings.EqualFold(role, "tool")
}

func appendRuntimeRuleText(dst *strings.Builder, value string) {
	if value == "" || dst.Len() >= normalizer.MaxInputBytes {
		return
	}
	if dst.Len() > 0 {
		dst.WriteByte('\n')
		if dst.Len() >= normalizer.MaxInputBytes {
			return
		}
	}
	remaining := normalizer.MaxInputBytes - dst.Len()
	if len(value) > remaining {
		value = value[:remaining]
		// JSON decoding yields valid UTF-8. If the byte cap cuts through the
		// last rune, remove only that incomplete suffix so normalization does
		// not misclassify a bounded valid prompt as invalid UTF-8.
		for value != "" && !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	dst.WriteString(value)
}

func defaultClientManagedRule(match rules.Match) clientManagedRule {
	action := clientRuleMonitor
	if match.FailClosed || match.Severity == rules.SevCritical {
		action = clientRuleBlock
	}
	return clientManagedRule{
		ID: match.RuleID, Version: desktopManagedRuleSet.Version, Status: "active",
		ConfiguredAction: action, EffectiveAction: action, OverrideLocked: false, Priority: match.Priority,
	}
}

func runtimeRuleVerdict(id, version string, configured, effective clientRuleAction, policyVersion, bundleVersion, reason string) *BlockVerdict {
	blocked := effective == clientRuleBlock
	mode := "monitor"
	if blocked {
		mode = "block"
	}
	return &BlockVerdict{
		Blocked: blocked, Mode: mode, Rule: id, RuleVersion: version, Type: "content_rule",
		Label: id, Reason: reason, PolicyVersion: policyVersion, BundleVersion: bundleVersion,
		ConfiguredAction: string(configured), EffectiveAction: string(effective), OverrideApplied: configured != effective,
	}
}

type clientRuntimeRuleContext struct {
	ApplicationID           string
	Roles                   []string
	RawText                 string
	NormalizedText          string
	LowerText               string
	LowerNormalizedText     string
	CanonicalNormalizedText string
}

func clientRuleConditionsMatch(conditions clientRuleConditions, runtime clientRuntimeRuleContext) bool {
	if clientRuleConditionsEmpty(conditions) {
		return false
	}
	if len(conditions.Applications) > 0 && !containsClientCondition(conditions.Applications, runtime.ApplicationID) {
		return false
	}
	if len(conditions.Roles) > 0 && !intersectsClientConditions(conditions.Roles, runtime.Roles) {
		return false
	}
	if len(conditions.DataTypes) > 0 {
		matched := false
		for _, dataType := range conditions.DataTypes {
			switch dataType {
			case "ssn":
				matched = matched || clientRuntimePatternMatch(clientPolicySSNPattern, runtime)
			case "credit_card":
				matched = matched || clientRuntimePatternMatch(clientPolicyCardPattern, runtime)
			case "api_key":
				matched = matched || clientRuntimePatternMatch(clientPolicyAPIKeyPattern, runtime)
			case "prompt_injection":
				matched = matched || clientRuntimePatternMatch(clientPolicyInjectionPattern, runtime)
			}
		}
		if !matched {
			return false
		}
	}
	if len(conditions.Keywords) > 0 {
		matched := false
		for _, keyword := range conditions.Keywords {
			matched = matched || strings.Contains(runtime.LowerText, keyword) ||
				strings.Contains(runtime.LowerNormalizedText, keyword) ||
				strings.Contains(runtime.CanonicalNormalizedText, keyword)
		}
		if !matched {
			return false
		}
	}
	return true
}

func clientRuntimePatternMatch(pattern *regexp.Regexp, runtime clientRuntimeRuleContext) bool {
	return pattern.MatchString(runtime.RawText) || pattern.MatchString(runtime.NormalizedText)
}

func containsClientCondition(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func intersectsClientConditions(left, right []string) bool {
	for _, value := range left {
		if containsClientCondition(right, value) {
			return true
		}
	}
	return false
}
