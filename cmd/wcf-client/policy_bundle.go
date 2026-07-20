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

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

const clientPolicyBundleSchemaVersion = 2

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
}

type clientCustomRule struct {
	ID               string               `json:"id"`
	Version          int64                `json:"version"`
	Status           string               `json:"status"`
	ConfiguredAction clientRuleAction     `json:"configured_action"`
	EffectiveAction  clientRuleAction     `json:"effective_action"`
	Conditions       clientRuleConditions `json:"conditions"`
	Exceptions       clientRuleConditions `json:"exceptions"`
}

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
	// TrafficExclusions is the per-OS set of DIRECT routing carve-outs used by
	// all_plus_exclusions. The signed bundle is the only source of truth; the
	// client never trusts dashboard-local state for routing decisions.
	TrafficExclusions map[string][]clientTrafficExclusion `json:"traffic_exclusions,omitempty"`
	EvidenceProof     *clientEvidenceProof                `json:"evidence_proof,omitempty"`
}

type clientTrafficExclusion struct {
	Type  string `json:"type"`
	Value string `json:"value"`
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

func (b clientPolicyBundleV2) trafficExclusionsForOS(os string) []clientTrafficExclusion {
	if b.TrafficExclusions == nil {
		return nil
	}
	return append([]clientTrafficExclusion(nil), b.TrafficExclusions[os]...)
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

func validateClientPolicyBundle(bundle clientPolicyBundleV2) (clientPolicyBundleV2, error) {
	return validateClientPolicyBundleAgainstVersion(bundle, "")
}

// validateClientPolicyBundleAgainstVersion validates a decoded bundle against
// the gateway's complete wire hash when expectedBundleVersion is provided. A
// direct struct caller leaves it empty and gets the original known-field hash.
// Keeping the wire-derived path separate lets an older client ignore a future
// field while still requiring that field to be covered by bundle_version.
func validateClientPolicyBundleAgainstVersion(bundle clientPolicyBundleV2, expectedBundleVersion string) (clientPolicyBundleV2, error) {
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
	trafficExclusions, err := validateClientTrafficExclusions(bundle.TrafficExclusions)
	if err != nil {
		return clientPolicyBundleV2{}, err
	}
	bundle.TrafficExclusions = trafficExclusions

	if bundle.ManagedRulePackVersion != desktopManagedRuleSet.Version {
		return clientPolicyBundleV2{}, fmt.Errorf("managed rule pack version %q is not supported by this client", bundle.ManagedRulePackVersion)
	}
	expectedManagedRules := len(desktopManagedRuleSet.Rules) + len(desktopManagedRuleSet.Combos)
	if len(bundle.ManagedRules) != expectedManagedRules {
		return clientPolicyBundleV2{}, fmt.Errorf("policy bundle has %d managed rules; expected %d", len(bundle.ManagedRules), expectedManagedRules)
	}
	knownManaged := make(map[string]bool, len(desktopManagedRuleSet.Rules)+len(desktopManagedRuleSet.Combos))
	for _, rule := range desktopManagedRuleSet.Rules {
		knownManaged[rule.ID] = rule.FailClosed
	}
	for _, rule := range desktopManagedRuleSet.Combos {
		knownManaged[rule.ID] = rule.FailClosed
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
		// Fail-closed rules used to be rejected here if weakened/disabled. The
		// tenant may now disable or weaken any managed rule (admin full control),
		// so the client accepts whatever active/disabled + monitor/block posture
		// the gateway published for it.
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
		if err := validateClientRuleConditions(&rule.Conditions, false); err != nil {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %q conditions: %w", rule.ID, err)
		}
		if err := validateClientRuleConditions(&rule.Exceptions, true); err != nil {
			return clientPolicyBundleV2{}, fmt.Errorf("custom rule %q exceptions: %w", rule.ID, err)
		}
	}
	sort.Slice(bundle.ManagedRules, func(i, j int) bool { return bundle.ManagedRules[i].ID < bundle.ManagedRules[j].ID })
	sort.Slice(bundle.CustomRules, func(i, j int) bool { return bundle.CustomRules[i].ID < bundle.CustomRules[j].ID })
	return bundle, nil
}

func validateClientTrafficExclusions(raw map[string][]clientTrafficExclusion) (map[string][]clientTrafficExclusion, error) {
	if raw == nil {
		return nil, nil
	}
	out := make(map[string][]clientTrafficExclusion, len(raw))
	for os, exclusions := range raw {
		if os != "windows" && os != "macos" && os != "linux" {
			return nil, fmt.Errorf("traffic exclusions contain unsupported OS %q", os)
		}
		if len(exclusions) > 100 {
			return nil, fmt.Errorf("traffic exclusions for %s exceed 100 entries", os)
		}
		cleaned := make([]clientTrafficExclusion, 0, len(exclusions))
		for _, exclusion := range exclusions {
			exclusion.Type = strings.TrimSpace(exclusion.Type)
			exclusion.Value = strings.TrimSpace(exclusion.Value)
			if exclusion.Value == "" || len(exclusion.Value) > 512 || containsControl(exclusion.Value) {
				return nil, fmt.Errorf("traffic exclusion for %s has an invalid value", os)
			}
			switch exclusion.Type {
			case "host":
				host, err := applicationpolicy.NormalizeHost(exclusion.Value)
				if err != nil {
					return nil, fmt.Errorf("traffic exclusion for %s has an invalid host", os)
				}
				exclusion.Value = host
			case "path", "contains":
			case "regex":
				if _, err := regexp.Compile(exclusion.Value); err != nil {
					return nil, fmt.Errorf("traffic exclusion for %s has an invalid regex", os)
				}
			default:
				return nil, fmt.Errorf("traffic exclusion for %s has unsupported type %q", os, exclusion.Type)
			}
			cleaned = append(cleaned, exclusion)
		}
		out[os] = cleaned
	}
	return out, nil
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

// TrafficExclusions returns a defensive copy of the signed exclusions for the
// current OS. Policy sync swaps this list atomically with the rest of the
// bundle, so the next PAC fetch observes additions and removals without a
// client restart.
func (pe *PolicyEnforcer) TrafficExclusions() []clientTrafficExclusion {
	pe.mu.RLock()
	exclusions := pe.trafficExclusions[clientTrafficOS()]
	pe.mu.RUnlock()
	return append([]clientTrafficExclusion(nil), exclusions...)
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
	pe.mu.RLock()
	if pe.cfg != nil && !pe.synced {
		verdict := pe.policyUnavailableVerdictLocked()
		pe.mu.RUnlock()
		return verdict
	}
	if !pe.hasApplicationPolicy {
		pe.mu.RUnlock()
		return nil
	}
	policy := pe.applicationPolicy
	policyVersion := pe.policyVersion
	bundleVersion := pe.bundleVersion
	pe.mu.RUnlock()

	decision, err := applicationpolicy.Evaluate(policy, host)
	if err != nil {
		return &BlockVerdict{
			Blocked: true, Mode: "block", Rule: "application-policy", Type: "application_policy_invalid",
			Label: "Application policy unavailable", Reason: "Application policy could not evaluate the destination; request denied",
			PolicyVersion: policyVersion, ApplicationPolicyVersion: policy.Version,
			BundleVersion: bundleVersion,
		}
	}
	if decision.Disposition == applicationpolicy.DispositionAllow {
		return nil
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
	return &BlockVerdict{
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
	pe.mu.RLock()
	if pe.cfg != nil && !pe.synced {
		verdict := pe.policyUnavailableVerdictLocked()
		pe.mu.RUnlock()
		if verdict == nil {
			return nil
		}
		return []*BlockVerdict{verdict}
	}
	if !pe.hasApplicationPolicy {
		pe.mu.RUnlock()
		return nil
	}
	policyVersion := pe.policyVersion
	assignedRole := pe.assignedRole
	managed := append([]clientManagedRule(nil), pe.managedRules...)
	custom := append([]clientCustomRule(nil), pe.customRules...)
	applicationPolicy := pe.applicationPolicy
	bundleVersion := pe.bundleVersion
	failOpen := pe.failOpen
	pe.mu.RUnlock()

	applicationID := ""
	if decision, err := applicationpolicy.Evaluate(applicationPolicy, host); err == nil && decision.Matched {
		applicationID = decision.ServiceID
	}
	roleNames := make([]string, 0, 1)
	if assignedRole != "" {
		roleNames = append(roleNames, strings.ToLower(assignedRole))
	}

	inputBytes := []byte(body)
	// A body larger than the normalizer's 64 KiB cap (common for coding assistants
	// that send file contents / long context) can't be normalized whole. Inspect
	// the first 64 KiB instead of failing — detection on the head is far better
	// than denying or skipping the whole request.
	if len(inputBytes) > normalizer.MaxInputBytes {
		inputBytes = inputBytes[:normalizer.MaxInputBytes]
	}
	normalized, _, err := normalizer.Normalize(context.Background(), inputBytes)
	if err != nil {
		// The request can't be inspected. Honor the tenant's posture: fail-open
		// observes (does not block) so legitimate uninspectable traffic isn't
		// hard-denied; fail-closed blocks. Prior behavior always blocked, which
		// hard-denied fail-open tenants on any normalize error.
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
	managedByID := make(map[string]clientManagedRule, len(managed))
	for _, control := range managed {
		managedByID[control.ID] = control
	}

	verdicts := make([]*BlockVerdict, 0)
	for _, match := range desktopManagedEngine.Match(context.Background(), normalized) {
		control, exists := managedByID[match.RuleID]
		if !exists {
			control = defaultClientManagedRule(match)
		}
		if control.Status != "active" {
			continue
		}
		effective := control.EffectiveAction
		if match.FailClosed {
			effective = clientRuleBlock
		}
		verdicts = append(verdicts, runtimeRuleVerdict(match.RuleID, control.Version, control.ConfiguredAction, effective, policyVersion, bundleVersion, "Managed rule matched request content"))
	}

	rawLower := strings.ToLower(body)
	context := clientRuntimeRuleContext{ApplicationID: strings.ToLower(applicationID), Roles: roleNames, RawText: body, NormalizedText: string(normalized), LowerText: rawLower}
	for _, rule := range custom {
		if !clientRuleConditionsMatch(rule.Conditions, context) ||
			(!clientRuleConditionsEmpty(rule.Exceptions) && clientRuleConditionsMatch(rule.Exceptions, context)) {
			continue
		}
		verdicts = append(verdicts, runtimeRuleVerdict(rule.ID, fmt.Sprintf("%d", rule.Version), rule.ConfiguredAction, rule.EffectiveAction, policyVersion, bundleVersion, "Custom rule matched request content"))
	}
	sort.SliceStable(verdicts, func(i, j int) bool {
		if verdicts[i].Blocked != verdicts[j].Blocked {
			return verdicts[i].Blocked
		}
		return verdicts[i].Rule < verdicts[j].Rule
	})
	return verdicts
}

func defaultClientManagedRule(match rules.Match) clientManagedRule {
	action := clientRuleMonitor
	if match.FailClosed || match.Severity == rules.SevCritical {
		action = clientRuleBlock
	}
	return clientManagedRule{
		ID: match.RuleID, Version: desktopManagedRuleSet.Version, Status: "active",
		ConfiguredAction: action, EffectiveAction: action, OverrideLocked: match.FailClosed,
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
	ApplicationID  string
	Roles          []string
	RawText        string
	NormalizedText string
	LowerText      string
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
				matched = matched || clientPolicySSNPattern.MatchString(runtime.RawText)
			case "credit_card":
				matched = matched || clientPolicyCardPattern.MatchString(runtime.RawText)
			case "api_key":
				matched = matched || clientPolicyAPIKeyPattern.MatchString(runtime.RawText)
			case "prompt_injection":
				matched = matched || clientPolicyInjectionPattern.MatchString(runtime.RawText)
			}
		}
		if !matched {
			return false
		}
	}
	if len(conditions.Keywords) > 0 {
		matched := false
		for _, keyword := range conditions.Keywords {
			matched = matched || strings.Contains(runtime.LowerText, keyword)
		}
		if !matched {
			return false
		}
	}
	return true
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
