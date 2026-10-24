// enforce.go implements desktop policy synchronization and the legacy
// role-based model/PII controls. Versioned application and rule policy lives
// in policy_bundle.go and is published atomically with these roles.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/policy"
)

// ClientRole mirrors adminRoleDTO from the gateway — same policy language
// the admin manages via the Roles & Policies views.
type ClientRole struct {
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
	PIIPolicy   string   `json:"pii_policy"` // block, redact, log, ""
	Mode        string   `json:"mode"`       // block, monitor, shadow, ""
}

// PolicyEnforcer evaluates requests against one last-known-good organization
// policy bundle. Legacy servers can still supply role-only policy.
type PolicyEnforcer struct {
	mu                   sync.RWMutex
	roles                []ClientRole
	assignedRole         string
	policyVersion        string
	bundleVersion        string
	applicationPolicy    applicationpolicy.Snapshot
	hasApplicationPolicy bool
	managedRules         []clientManagedRule
	customRules          []clientCustomRule
	failOpen             bool
	failOpenKnown        bool
	failOpenTokenDigest  [sha256.Size]byte
	trafficModes         map[string]string
	trafficExclusions    map[string][]clientTrafficExclusion
	synced               bool
	v2Accepted           bool
	evidenceProofs       map[string]clientEvidenceProof
	evidenceProofOrder   []string
	syncError            string
	lastSyncedAt         time.Time
	policySource         string
	routingReconcilerMu  sync.RWMutex
	routingReconciler    func(systemProxyPolicy) error
	cfg                  *Config
	stopCh               chan struct{}
	stopOnce             sync.Once
}

type PolicyEnforcerStatus struct {
	Ready         bool
	SyncError     string
	LastSyncedAt  time.Time
	PolicyVersion string
	BundleVersion string
	PolicySource  string
}

// NewPolicyEnforcer creates an enforcer that syncs roles from the gateway.
func NewPolicyEnforcer(cfg *Config) *PolicyEnforcer {
	return &PolicyEnforcer{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
}

// SetSystemProxyPolicyReconciler installs the synchronous OS-routing boundary
// used before a newly authenticated policy is published. If reconciliation
// fails, the old policy remains active and the sync is reported failed.
func (pe *PolicyEnforcer) SetSystemProxyPolicyReconciler(reconcile func(systemProxyPolicy) error) {
	pe.routingReconcilerMu.Lock()
	pe.routingReconciler = reconcile
	pe.routingReconcilerMu.Unlock()
}

func (pe *PolicyEnforcer) reconcileSystemProxyPolicy(policy systemProxyPolicy) error {
	pe.routingReconcilerMu.RLock()
	reconcile := pe.routingReconciler
	pe.routingReconcilerMu.RUnlock()
	if reconcile == nil {
		return nil
	}
	return reconcile(policy.clone())
}

// Start begins periodic policy sync. Call after enrollment.
func (pe *PolicyEnforcer) Start() {
	pe.syncOnce()
	goSafe("policy_sync", pe.syncLoop)
}

// Stop halts the sync loop.
func (pe *PolicyEnforcer) Stop() {
	pe.stopOnce.Do(func() { close(pe.stopCh) })
}

// Policies returns the current role list (for the dashboard).
func (pe *PolicyEnforcer) Policies() []ClientRole {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	out := make([]ClientRole, len(pe.roles))
	copy(out, pe.roles)
	return out
}

// Status returns one coherent snapshot of policy synchronization state.
func (pe *PolicyEnforcer) Status() PolicyEnforcerStatus {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return PolicyEnforcerStatus{
		Ready:         pe.synced,
		SyncError:     pe.syncError,
		LastSyncedAt:  pe.lastSyncedAt,
		PolicyVersion: pe.policyVersion,
		BundleVersion: pe.bundleVersion,
		PolicySource:  pe.policySource,
	}
}

// RestoreLastKnownGood authenticates and activates the v2 policy persisted for
// the exact current enrollment. Call this before exposing PAC/routing services.
func (pe *PolicyEnforcer) RestoreLastKnownGood() error {
	if pe == nil || pe.cfg == nil {
		return errNoPersistedPolicyBundle
	}
	bundle, syncedAt, err := loadClientPolicyBundle(pe.cfg, pe.cfg.Snapshot())
	if err != nil {
		return err
	}
	return pe.applyPolicyBundleAt(bundle, syncedAt, "persisted_lkg")
}

func (pe *PolicyEnforcer) recordSyncFailure(err error) {
	pe.mu.Lock()
	pe.syncError = err.Error()
	pe.mu.Unlock()
	slog.Warn("policy_sync_failed", "err", err)
}

// policySyncInterval is how often the client polls the gateway for policy
// changes. Kept short so an admin's rule/mode change propagates to agents
// within seconds rather than up to a minute.
const policySyncInterval = 15 * time.Second

const maxPolicyResponseBytes = 1 << 20

func (pe *PolicyEnforcer) syncLoop() {
	ticker := time.NewTicker(policySyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			pe.syncOnce()
		case <-pe.stopCh:
			return
		}
	}
}

func (pe *PolicyEnforcer) syncOnce() {
	snap := pe.cfg.Snapshot()
	if snap.Mode != "org" || snap.TenantURL == "" || snap.AppID == "" || snap.DeviceID == "" {
		pe.recordSyncFailure(errors.New("organization enrollment is incomplete"))
		return
	}
	// Include device_id so the gateway can return only the assigned role.
	// Escape query values — a space in a Windows username or an '&' would
	// otherwise corrupt the URL and make policy sync silently fail.
	q := neturl.Values{}
	q.Set("app_id", snap.AppID)
	q.Set("device_id", snap.DeviceID)
	baseURL, err := normalizeRemoteGatewayURL(snap.TenantURL)
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("invalid gateway URL: %w", err))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Authenticate the small fail-safe posture carried independently in the
	// signed device token before attempting the full bundle. If a fresh client
	// cannot decode that bundle, this trusted posture—not an unsafe default—
	// decides whether policy-unavailable traffic is allowed or denied.
	if err := pe.authenticateTokenFailSafePosture(ctx, snap, baseURL); err != nil {
		slog.Warn("policy_fail_safe_posture_unavailable", "err", err)
	}
	// Use the refresh-aware client: org auth tokens expire hourly, so a bare
	// request would 401 and — without a refresh — policy sync would silently
	// freeze, leaving the agent on stale policy that never updates. On 401 this
	// refreshes the token and retries. Failures are logged at Warn so a broken
	// sync is visible, not swallowed.
	v2Query := neturl.Values{}
	for key, values := range q {
		v2Query[key] = append([]string(nil), values...)
	}
	v2Query.Set("schema_version", "2")
	v2Query.Set("capability", clientPolicyCapabilityPriorityAdminV1)
	v2URL := baseURL + "/api/client/policy-bundle?" + v2Query.Encode()
	raw, status, err := pe.fetchPolicyResponse(ctx, v2URL)
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("request policy bundle: %w", err))
		return
	}
	if status == http.StatusOK {
		bundle, err := decodeClientPolicyBundle(raw)
		if err != nil {
			pe.recordSyncFailure(fmt.Errorf("decode policy bundle: %w", err))
			return
		}
		tenantID := snap.TenantID
		if strings.TrimSpace(tenantID) == "" {
			tenantID, err = tokenAudienceTenant(pe.cfg.GetAuthToken())
			if err != nil {
				pe.recordSyncFailure(fmt.Errorf("bind policy bundle: %w", err))
				return
			}
		}
		enrollment, err := policyEnrollmentBindingWithTenant(snap, tenantID)
		if err != nil {
			pe.recordSyncFailure(fmt.Errorf("bind policy bundle: %w", err))
			return
		}
		signingKey, err := fetchClientGatewaySigningKey(ctx, baseURL, bundle.EvidenceProof.KeyID)
		if err != nil {
			pe.recordSyncFailure(fmt.Errorf("authenticate policy bundle: %w", err))
			return
		}
		if err := verifyClientPolicyBundleProof(bundle, enrollment, signingKey); err != nil {
			pe.recordSyncFailure(fmt.Errorf("authenticate policy bundle: %w", err))
			return
		}
		currentEnrollment, err := policyEnrollmentBinding(pe.cfg.Snapshot())
		if err != nil || currentEnrollment != enrollment {
			pe.recordSyncFailure(errors.New("organization enrollment changed during policy synchronization"))
			return
		}
		syncedAt := time.Now().UTC()
		if err := persistClientPolicyBundle(pe.cfg, enrollment, raw, signingKey, syncedAt); err != nil {
			pe.recordSyncFailure(fmt.Errorf("persist authenticated policy bundle: %w", err))
			return
		}
		if err := pe.applyPolicyBundleAt(bundle, syncedAt, "gateway"); err != nil {
			pe.recordSyncFailure(fmt.Errorf("reconcile native routing policy: %w", err))
			return
		}
		slog.Debug("policy_bundle_synced", "bundle_version", bundle.BundleVersion, "policy_version", bundle.PolicyVersion, "roles", len(bundle.Policies), "applications", len(bundle.ApplicationPolicy.Services), "custom_rules", len(bundle.CustomRules))
		return
	}
	if !policyBundleUnsupportedStatus(status) {
		pe.recordSyncFailure(fmt.Errorf("policy bundle endpoint returned HTTP %d", status))
		return
	}
	if pe.hasAcceptedV2() {
		pe.recordSyncFailure(fmt.Errorf("policy bundle endpoint returned downgrade status HTTP %d after v2 activation", status))
		return
	}

	legacyURL := baseURL + "/api/client/policies?" + q.Encode()
	raw, status, err = pe.fetchPolicyResponse(ctx, legacyURL)
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("request legacy policies: %w", err))
		return
	}
	if status != http.StatusOK {
		pe.recordSyncFailure(fmt.Errorf("legacy policy endpoint returned HTTP %d", status))
		return
	}
	legacy, err := decodeLegacyClientPolicies(raw)
	if err != nil {
		pe.recordSyncFailure(fmt.Errorf("decode legacy policy response: %w", err))
		return
	}
	if err := pe.applyLegacyPolicies(legacy); err != nil {
		pe.recordSyncFailure(fmt.Errorf("reconcile legacy native routing policy: %w", err))
		return
	}
	slog.Debug("legacy_policy_synced", "count", len(legacy.Policies), "assigned_role", legacy.AssignedRole)
}

func (pe *PolicyEnforcer) authenticateTokenFailSafePosture(ctx context.Context, snapshot ConfigSnapshot, gatewayURL string) error {
	rawToken := strings.TrimSpace(snapshot.AuthToken)
	digest := sha256.Sum256([]byte(rawToken))
	pe.mu.RLock()
	alreadyAuthenticated := pe.synced || (pe.failOpenKnown && pe.failOpenTokenDigest == digest)
	pe.mu.RUnlock()
	if alreadyAuthenticated {
		return nil
	}
	failOpen, err := verifyTokenFailSafePosture(ctx, snapshot, gatewayURL, rawToken)
	if err != nil {
		return err
	}
	pe.mu.Lock()
	if !pe.synced {
		pe.failOpen = failOpen
		pe.failOpenKnown = true
		pe.failOpenTokenDigest = digest
	}
	pe.mu.Unlock()
	return nil
}

func verifyTokenFailSafePosture(ctx context.Context, snapshot ConfigSnapshot, gatewayURL, rawToken string) (bool, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || len(rawToken) > 128<<10 {
		return false, errors.New("device token has no authenticated fail-safe posture")
	}
	decodeSegment := func(segment string, maxBytes int) ([]byte, error) {
		decoded, err := base64.RawURLEncoding.DecodeString(segment)
		if err != nil || len(decoded) == 0 || len(decoded) > maxBytes || base64.RawURLEncoding.EncodeToString(decoded) != segment {
			return nil, errors.New("device token is not canonical")
		}
		return decoded, nil
	}
	headerBytes, err := decodeSegment(parts[0], 4<<10)
	if err != nil {
		return false, err
	}
	var header struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Algorithm != "EdDSA" || strings.TrimSpace(header.KeyID) == "" {
		return false, errors.New("device token has an invalid signing header")
	}
	signingKey, err := fetchClientGatewaySigningKey(ctx, gatewayURL, header.KeyID)
	if err != nil {
		return false, fmt.Errorf("authenticate device token posture: %w", err)
	}
	publicKey, err := clientGatewayPublicKey(signingKey)
	if err != nil {
		return false, err
	}
	signature, err := decodeSegment(parts[2], ed25519.SignatureSize)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, []byte(parts[0]+"."+parts[1]), signature) {
		return false, errors.New("device token posture signature is invalid")
	}
	payload, err := decodeSegment(parts[1], 16<<10)
	if err != nil {
		return false, err
	}
	var claims struct {
		Issuer         string `json:"iss"`
		TokenUse       string `json:"token_use"`
		DeviceID       string `json:"device_id"`
		PolicyFailOpen *bool  `json:"policy_fail_open"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.PolicyFailOpen == nil ||
		claims.Issuer != "wcf-gateway" || claims.TokenUse != "access" {
		return false, errors.New("device token has no authenticated fail-safe posture")
	}
	tenantID, err := tokenAudienceTenant(rawToken)
	if err != nil {
		return false, err
	}
	if snapshot.TenantID != "" && tenantID != snapshot.TenantID {
		return false, errors.New("device token posture does not match the active tenant")
	}
	enrollment, err := policyEnrollmentBindingWithTenant(snapshot, tenantID)
	if err != nil || claims.DeviceID != enrollment.DeviceID {
		return false, errors.New("device token posture does not match the active enrollment")
	}
	return *claims.PolicyFailOpen, nil
}

func (pe *PolicyEnforcer) hasAcceptedV2() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.v2Accepted
}

type legacyClientPolicyResponse struct {
	Policies     []ClientRole `json:"policies"`
	AssignedRole string       `json:"assigned_role"`
}

func (pe *PolicyEnforcer) fetchPolicyResponse(ctx context.Context, url string) ([]byte, int, error) {
	resp, err := doClientRequestWithRefresh(ctx, pe.cfg, http.MethodGet, url, nil, "")
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	if len(raw) > maxPolicyResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("response exceeds %d bytes", maxPolicyResponseBytes)
	}
	return raw, resp.StatusCode, nil
}

func policyBundleUnsupportedStatus(status int) bool {
	switch status {
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotAcceptable, http.StatusNotImplemented:
		return true
	default:
		return false
	}
}

func decodeClientPolicyBundle(raw []byte) (clientPolicyBundleV2, error) {
	var bundle clientPolicyBundleV2
	if err := decodePolicyJSON(raw, &bundle); err != nil {
		return clientPolicyBundleV2{}, err
	}
	expectedVersion, err := computeWirePolicyBundleVersion(raw)
	if err != nil {
		return clientPolicyBundleV2{}, fmt.Errorf("compute policy bundle wire version: %w", err)
	}
	return validateClientPolicyBundleAgainstVersion(bundle, expectedVersion)
}

// computeWirePolicyBundleVersion reconstructs the gateway's bundle-version
// preimage from the complete top-level JSON object. It preserves every value,
// including fields this client version does not understand, while replacing
// bundle_version with its pre-hash empty value and omitting evidence_proof (the
// gateway adds that proof after hashing). This makes unknown fields safe to
// ignore without making them unauthenticated.
func computeWirePolicyBundleVersion(raw []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return "", err
	}
	if delimiter, ok := token.(json.Delim); !ok || delimiter != '{' {
		return "", errors.New("policy bundle must be a JSON object")
	}

	var preimage bytes.Buffer
	preimage.WriteByte('{')
	first := true
	hasBundleVersion := false
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return "", err
		}
		key, ok := keyToken.(string)
		if !ok {
			return "", errors.New("policy bundle contains a non-string field name")
		}
		if _, duplicate := seen[key]; duplicate {
			return "", fmt.Errorf("policy bundle contains duplicate field %q", key)
		}
		seen[key] = struct{}{}

		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return "", err
		}
		if key == "evidence_proof" {
			continue
		}
		if !first {
			preimage.WriteByte(',')
		}
		first = false
		encodedKey, _ := json.Marshal(key)
		preimage.Write(encodedKey)
		preimage.WriteByte(':')
		if key == "bundle_version" {
			hasBundleVersion = true
			preimage.WriteString(`""`)
			continue
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, value); err != nil {
			return "", err
		}
		preimage.Write(compact.Bytes())
	}
	closing, err := decoder.Token()
	if err != nil {
		return "", err
	}
	if delimiter, ok := closing.(json.Delim); !ok || delimiter != '}' {
		return "", errors.New("policy bundle JSON object is not closed")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return "", errors.New("trailing policy data")
		}
		return "", fmt.Errorf("trailing policy data: %w", err)
	}
	if !hasBundleVersion {
		return "", errors.New("policy bundle has no bundle_version")
	}
	preimage.WriteByte('}')
	hash := sha256.Sum256(preimage.Bytes())
	return "pb_" + hex.EncodeToString(hash[:16]), nil
}

func decodePersistedClientPolicyBundle(raw []byte) (clientPolicyBundleV2, error) {
	var bundle clientPolicyBundleV2
	if err := decodePolicyJSON(raw, &bundle); err != nil {
		return clientPolicyBundleV2{}, err
	}
	expectedVersion, err := computeWirePolicyBundleVersion(raw)
	if err != nil {
		return clientPolicyBundleV2{}, fmt.Errorf("compute persisted policy bundle wire version: %w", err)
	}
	return validatePersistedClientPolicyBundleAgainstVersion(bundle, expectedVersion)
}

func decodeLegacyClientPolicies(raw []byte) (legacyClientPolicyResponse, error) {
	var body legacyClientPolicyResponse
	// Legacy (pre-v2) policy is a frozen contract served only by old gateways
	// that no longer evolve — keep it strict. Forward-compat leniency applies to
	// the v2 bundle (decodeClientPolicyBundle), which is where new fields appear.
	if err := decodeStrictPolicyJSON(raw, &body); err != nil {
		return legacyClientPolicyResponse{}, err
	}
	if err := validateClientRoles(body.Policies); err != nil {
		return legacyClientPolicyResponse{}, fmt.Errorf("validate policies: %w", err)
	}
	body.AssignedRole = strings.TrimSpace(body.AssignedRole)
	if err := validateAssignedRole(body.AssignedRole, body.Policies); err != nil {
		return legacyClientPolicyResponse{}, err
	}
	return body, nil
}

// decodePolicyJSON decodes the v2 policy BUNDLE received FROM the gateway. It is
// deliberately forward-compatible: it does NOT reject unknown fields, so a newer
// gateway that adds a bundle field never fail-closes an older client's proxy
// (see WCF-POLICY-BUNDLE-STRICT-DECODE). Local trust/state files and the frozen
// legacy policy contract keep their own strict decoders.
func decodePolicyJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("trailing policy data: %w", err)
	}
	return nil
}

// decodeStrictPolicyJSON rejects unknown fields — used for the frozen legacy
// policy contract, not the evolving v2 bundle.
func decodeStrictPolicyJSON(raw []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return fmt.Errorf("trailing policy data: %w", err)
	}
	return nil
}

func (pe *PolicyEnforcer) applyPolicyBundle(bundle clientPolicyBundleV2) {
	if err := pe.applyPolicyBundleAt(bundle, time.Now().UTC(), "gateway"); err != nil {
		pe.recordSyncFailure(fmt.Errorf("reconcile native routing policy: %w", err))
	}
}

func (pe *PolicyEnforcer) applyPolicyBundleAt(bundle clientPolicyBundleV2, syncedAt time.Time, source string) error {
	if err := pe.reconcileSystemProxyPolicy(systemProxyPolicyForBundle(bundle)); err != nil {
		return err
	}
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.assignedRole = strings.TrimSpace(bundle.AssignedRole)
	pe.roles = explicitlyAssignedClientRoles(bundle.Policies, pe.assignedRole)
	pe.policyVersion = bundle.PolicyVersion
	pe.bundleVersion = bundle.BundleVersion
	if bundle.EvidenceProof != nil {
		if pe.evidenceProofs == nil {
			pe.evidenceProofs = make(map[string]clientEvidenceProof)
		}
		key := policyEvidenceKey(bundle.PolicyVersion, bundle.BundleVersion)
		if _, exists := pe.evidenceProofs[key]; !exists {
			pe.evidenceProofOrder = append(pe.evidenceProofOrder, key)
		}
		pe.evidenceProofs[key] = *bundle.EvidenceProof
		if len(pe.evidenceProofOrder) > 256 {
			oldest := pe.evidenceProofOrder[0]
			pe.evidenceProofOrder = pe.evidenceProofOrder[1:]
			delete(pe.evidenceProofs, oldest)
		}
	}
	pe.applicationPolicy = bundle.ApplicationPolicy
	pe.hasApplicationPolicy = true
	pe.failOpen = bundle.failOpenPosture()
	pe.failOpenKnown = true
	pe.failOpenTokenDigest = [sha256.Size]byte{}
	pe.managedRules = bundle.ManagedRules
	pe.customRules = bundle.CustomRules
	pe.trafficModes = bundle.TrafficModes
	pe.trafficExclusions = bundle.TrafficExclusions
	pe.synced = true
	pe.v2Accepted = true
	pe.syncError = ""
	pe.lastSyncedAt = syncedAt.UTC()
	pe.policySource = source
	return nil
}

func (pe *PolicyEnforcer) applyLegacyPolicies(body legacyClientPolicyResponse) error {
	if err := pe.reconcileSystemProxyPolicy(systemProxyPolicy{TrafficMode: "ai_only"}); err != nil {
		return err
	}
	pe.mu.Lock()
	defer pe.mu.Unlock()
	pe.assignedRole = strings.TrimSpace(body.AssignedRole)
	pe.roles = explicitlyAssignedClientRoles(body.Policies, pe.assignedRole)
	pe.policyVersion = ""
	pe.bundleVersion = ""
	pe.applicationPolicy = applicationpolicy.Snapshot{}
	pe.hasApplicationPolicy = false
	pe.managedRules = nil
	pe.customRules = nil
	pe.failOpen = false
	pe.failOpenKnown = false
	pe.failOpenTokenDigest = [sha256.Size]byte{}
	pe.trafficModes = nil
	pe.trafficExclusions = nil
	pe.evidenceProofs = nil
	pe.evidenceProofOrder = nil
	pe.synced = true
	pe.syncError = ""
	pe.lastSyncedAt = time.Now().UTC()
	pe.policySource = "legacy_gateway"
	return nil
}

// explicitlyAssignedClientRoles protects upgraded clients from older gateways
// that returned the entire tenant role catalog when assigned_role was empty.
// Role policies are effective only through an explicit device assignment.
func explicitlyAssignedClientRoles(roles []ClientRole, assignedRole string) []ClientRole {
	assignedRole = strings.TrimSpace(assignedRole)
	if assignedRole == "" {
		return []ClientRole{}
	}
	for i := range roles {
		if roles[i].Name == assignedRole {
			return []ClientRole{roles[i]}
		}
	}
	return []ClientRole{}
}

func validateClientRoles(roles []ClientRole) error {
	if len(roles) > 256 {
		return fmt.Errorf("too many policies: %d", len(roles))
	}
	seen := make(map[string]struct{}, len(roles))
	for i := range roles {
		role := &roles[i]
		role.Name = strings.TrimSpace(role.Name)
		if role.Name == "" || len([]rune(role.Name)) > 128 || containsControl(role.Name) {
			return fmt.Errorf("policy %d has an invalid name", i)
		}
		if _, duplicate := seen[role.Name]; duplicate {
			return fmt.Errorf("duplicate policy name %q", role.Name)
		}
		seen[role.Name] = struct{}{}
		switch role.Mode {
		case "", "block", "monitor", "shadow":
		default:
			return fmt.Errorf("policy %q has invalid mode %q", role.Name, role.Mode)
		}
		switch role.PIIPolicy {
		case "", "block", "redact", "log":
		default:
			return fmt.Errorf("policy %q has invalid pii_policy %q", role.Name, role.PIIPolicy)
		}
		if role.TokensDay < 0 || role.TokensDay > policy.MaxTokensPerDay ||
			role.RPM < 0 || role.RPM > policy.MaxRequestsPerMinute {
			return fmt.Errorf("policy %q has invalid budget", role.Name)
		}
		for _, list := range []struct {
			name   string
			values []string
		}{
			{name: "tools_allow", values: role.ToolsAllow},
			{name: "tools_deny", values: role.ToolsDeny},
			{name: "scopes_allow", values: role.ScopesAllow},
			{name: "scopes_deny", values: role.ScopesDeny},
			{name: "topics_deny", values: role.TopicsDeny},
			{name: "models_allow", values: role.ModelsAllow},
		} {
			if len(list.values) > 256 {
				return fmt.Errorf("policy %q has too many %s entries", role.Name, list.name)
			}
			for _, value := range list.values {
				if strings.TrimSpace(value) == "" || len([]rune(value)) > 256 || containsControl(value) {
					return fmt.Errorf("policy %q has an invalid %s entry", role.Name, list.name)
				}
				if list.name == "models_allow" && strings.Contains(strings.TrimSuffix(value, "*"), "*") {
					return fmt.Errorf("policy %q has an invalid model pattern", role.Name)
				}
			}
		}
	}
	return nil
}

func containsControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// BlockVerdict is returned when a request is blocked by a policy.
type BlockVerdict struct {
	Blocked                  bool                 `json:"blocked"`
	Mode                     string               `json:"mode"`   // block, monitor, shadow
	Rule                     string               `json:"rule"`   // role or rule name
	Reason                   string               `json:"reason"` // human-readable reason
	Type                     string               `json:"type"`   // "model_denied", "pii_blocked"
	Label                    string               `json:"label"`  // e.g. role name, "SSN"
	Redact                   string               `json:"redact"` // redacted match for PII
	PolicyVersion            string               `json:"policy_version,omitempty"`
	BundleVersion            string               `json:"bundle_version,omitempty"`
	PolicyRole               string               `json:"policy_role,omitempty"`
	RuleVersion              string               `json:"rule_version,omitempty"`
	ConfiguredAction         string               `json:"configured_action,omitempty"`
	EffectiveAction          string               `json:"effective_action,omitempty"`
	OverrideApplied          bool                 `json:"override_applied,omitempty"`
	ApplicationID            string               `json:"application_id,omitempty"`
	ApplicationIntent        string               `json:"application_intent,omitempty"`
	ApplicationReason        string               `json:"application_reason,omitempty"`
	ApplicationPolicyVersion string               `json:"application_policy_version,omitempty"`
	EvidenceProof            *clientEvidenceProof `json:"-"`
}

// EvaluateProvider checks if a request to a given host/provider/model is blocked
// by the applicable assigned role. models_allow is a GLOBAL allowlist — an
// empty list denies every generation model, while a non-empty list permits only
// matching models regardless of which AI host is targeted. path is the request
// path, used to avoid blocking non-chat endpoints that legitimately carry no
// model.
func (pe *PolicyEnforcer) EvaluateProvider(host, provider, model, path string) *BlockVerdict {
	return pe.evaluationSnapshot().EvaluateProvider(host, provider, model, path)
}

func (snapshot policyEvaluationSnapshot) EvaluateProvider(host, provider, model, path string) *BlockVerdict {
	if verdict, unavailable := snapshot.unavailablePolicyVerdict(); unavailable {
		return verdict
	}
	if strings.TrimSpace(snapshot.assignedRole) == "" {
		return nil
	}
	// Enforcing roles take precedence. Empty/unknown modes fail closed, matching
	// the gateway's enforcement adapter; monitor and shadow only observe.
	if verdict := evaluateProviderRoles(snapshot.roles, func(mode string) bool {
		return mode != "monitor" && mode != "shadow"
	}, model, path, true); verdict != nil {
		return snapshot.bindPolicyEvidence(verdict)
	}
	if verdict := evaluateProviderRoles(snapshot.roles, func(mode string) bool { return mode == "monitor" }, model, path, false); verdict != nil {
		return snapshot.bindPolicyEvidence(verdict)
	}
	return snapshot.bindPolicyEvidence(evaluateProviderRoles(snapshot.roles, func(mode string) bool { return mode == "shadow" }, model, path, false))
}

func (snapshot policyEvaluationSnapshot) bindPolicyEvidence(verdict *BlockVerdict) *BlockVerdict {
	if verdict == nil {
		return nil
	}
	verdict.PolicyVersion = snapshot.policyVersion
	verdict.BundleVersion = snapshot.bundleVersion
	verdict.PolicyRole = snapshot.assignedRole
	verdict.EvidenceProof = snapshot.EvidenceProof()
	return verdict
}

func evaluateProviderRoles(roles []ClientRole, include func(string) bool, model, path string, blocked bool) *BlockVerdict {
	// Union-of-allows across all applicable roles: a model permitted by ANY
	// model-restricting role is allowed. The previous per-role short-circuit
	// blocked on the FIRST role that didn't list the model, making the verdict
	// order-dependent when a device carried more than one such role.
	haveModelRule := false
	emptyAllowlist := true
	firstRuleName, firstMode := "", ""
	for _, r := range roles {
		if !include(r.Mode) {
			continue
		}
		if !haveModelRule {
			firstRuleName = r.Name
			firstMode = r.Mode
		}
		haveModelRule = true
		if len(r.ModelsAllow) > 0 {
			emptyAllowlist = false
		}

		if model == "" {
			// Non-conversation endpoints (model listing, embeddings, file/audio
			// uploads) legitimately carry no model — never block those. Empty
			// model on a chat path can't match any allowlist, so it stays blocked.
			continue
		}
		for _, m := range r.ModelsAllow {
			if matchModel(m, model) {
				return nil // allowed by at least one role
			}
		}
	}

	if !haveModelRule {
		return nil // no model-restricting role applies
	}
	// A model rule exists but nothing allowed this model.
	label := "Model denied: no applicable policy role allows this model"
	if model == "" {
		label = "Model denied: model could not be determined (fail closed)"
	}
	if emptyAllowlist {
		label = "Model denied: applicable policy roles have an empty model allowlist"
	}
	if model == "" {
		if !isConversationPath(path) {
			return nil // non-chat endpoint without a model — not subject to the allowlist
		}
		slog.Debug("policy_block_undetermined_model", "role", firstRuleName)
		return &BlockVerdict{
			Blocked: blocked, Mode: normalizedClientPolicyMode(firstMode), Rule: firstRuleName,
			Reason: "Model not allowed by policy (model undetermined — fail-closed)",
			Type:   "model_denied", Label: label,
		}
	}
	return &BlockVerdict{
		Blocked: blocked, Mode: normalizedClientPolicyMode(firstMode), Rule: firstRuleName,
		Reason: "Model " + model + " not allowed by any policy role",
		Type:   "model_denied", Label: label,
	}
}

// EvaluateContent checks if request body contains PII or sensitive content,
// based on roles with pii_policy=block.
func (pe *PolicyEnforcer) EvaluateContent(body string) *BlockVerdict {
	return pe.evaluationSnapshot().EvaluateContent(body)
}

// EvaluateRequestContent scopes legacy content DLP to the recognized current
// user segment when the proxy has one. Unknown or malformed envelopes retain
// the existing raw-body fallback so generation endpoints still fail closed.
func (pe *PolicyEnforcer) EvaluateRequestContent(host, body string) *BlockVerdict {
	return pe.evaluationSnapshot().EvaluateRequestContent(host, body)
}

func (snapshot policyEvaluationSnapshot) EvaluateContent(body string) *BlockVerdict {
	if verdict, unavailable := snapshot.unavailablePolicyVerdict(); unavailable {
		return verdict
	}
	if strings.TrimSpace(snapshot.assignedRole) == "" {
		return nil
	}
	detection := detectClientPII(body)
	if detection == nil {
		return nil
	}
	if role := firstClientPIIRole(snapshot.roles, func(mode string) bool { return mode != "monitor" && mode != "shadow" }); role != nil {
		return snapshot.bindPolicyEvidence(clientPIIVerdict(*role, detection, true))
	}
	if role := firstClientPIIRole(snapshot.roles, func(mode string) bool { return mode == "monitor" }); role != nil {
		return snapshot.bindPolicyEvidence(clientPIIVerdict(*role, detection, false))
	}
	if role := firstClientPIIRole(snapshot.roles, func(mode string) bool { return mode == "shadow" }); role != nil {
		return snapshot.bindPolicyEvidence(clientPIIVerdict(*role, detection, false))
	}
	return nil
}

func (snapshot policyEvaluationSnapshot) EvaluateRequestContent(host, body string) *BlockVerdict {
	if verdict, unavailable := snapshot.unavailablePolicyVerdict(); unavailable {
		return verdict
	}
	inspectionBody := body
	if current := extractRuntimeRuleCurrentUserText(host, body); len(current) > 0 {
		inspectionBody = string(current)
	} else if _, recognized := extractRuntimeRuleScopedText(host, body); recognized {
		inspectionBody = ""
	} else if runtimeRuleUsesGrokPrompt(host) {
		// Grok browser envelopes contain numeric telemetry identifiers. An
		// unknown or malformed envelope has no safe current-user segment and
		// must never fall back to legacy raw-wire DLP.
		inspectionBody = ""
	}
	detection := detectClientPII(inspectionBody)
	if detection == nil {
		return nil
	}
	if role := firstAssignedClientPIIRole(snapshot.roles, snapshot.assignedRole, func(mode string) bool { return mode != "monitor" && mode != "shadow" }); role != nil {
		return snapshot.bindPolicyEvidence(clientPIIVerdict(*role, detection, true))
	}
	if role := firstAssignedClientPIIRole(snapshot.roles, snapshot.assignedRole, func(mode string) bool { return mode == "monitor" }); role != nil {
		return snapshot.bindPolicyEvidence(clientPIIVerdict(*role, detection, false))
	}
	if role := firstAssignedClientPIIRole(snapshot.roles, snapshot.assignedRole, func(mode string) bool { return mode == "shadow" }); role != nil {
		return snapshot.bindPolicyEvidence(clientPIIVerdict(*role, detection, false))
	}
	return nil
}

type clientContentRedaction struct {
	Body        []byte
	Rule        string
	Summary     detection.RedactionSummary
	Description string
}

// RedactRequestContent applies the assigned role's pii_policy=redact action to
// the current user/tool segment before the request is forwarded. Redaction is
// a content transformation, not a request verdict, so callers retain their
// existing Allowed/Monitored/Blocked outcome.
func (snapshot policyEvaluationSnapshot) RedactRequestContent(host string, body []byte) (*clientContentRedaction, error) {
	if verdict, unavailable := snapshot.unavailablePolicyVerdict(); unavailable {
		return nil, errors.New(verdict.Reason)
	}
	role := firstAssignedClientPIIRoleForPolicy(snapshot.roles, snapshot.assignedRole, "redact")
	if role == nil || len(body) == 0 {
		return nil, nil
	}

	inspectionBody := string(body)
	if current := extractRuntimeRuleCurrentUserText(host, string(body)); len(current) > 0 {
		inspectionBody = string(current)
	} else if _, recognized := extractRuntimeRuleScopedText(host, string(body)); recognized {
		inspectionBody = ""
	} else if runtimeRuleUsesGrokPrompt(host) {
		inspectionBody = ""
	}
	_, inspected := detection.RedactText(inspectionBody)
	if inspected.Count == 0 {
		return nil, nil
	}

	redactedBody, summary, err := redactRuntimeRequestBody(host, body)
	if err != nil {
		return nil, fmt.Errorf("redact request content: %w", err)
	}
	if summary.Count == 0 {
		return nil, errors.New("redact request content: detected sensitive content could not be safely transformed")
	}
	return &clientContentRedaction{
		Body: redactedBody, Rule: role.Name, Summary: summary,
		Description: detection.RedactionDescription(summary),
	}, nil
}

type clientPIIDetection struct {
	label  string
	redact string
}

func detectClientPII(body string) *clientPIIDetection {
	if match := findSSN(body); match != "" {
		return &clientPIIDetection{label: "SSN", redact: redactSSN(match)}
	}
	if match := findCreditCard(body); match != "" {
		return &clientPIIDetection{label: "Credit Card", redact: redactCard(match)}
	}
	if match := findAPIKey(body); match != "" {
		return &clientPIIDetection{label: "API Key", redact: redactKey(match)}
	}
	return nil
}

func firstClientPIIRole(roles []ClientRole, include func(string) bool) *ClientRole {
	for i := range roles {
		if roles[i].PIIPolicy == "block" && include(roles[i].Mode) {
			return &roles[i]
		}
	}
	return nil
}

func firstAssignedClientPIIRoleForPolicy(roles []ClientRole, assignedRole, piiPolicy string) *ClientRole {
	assignedRole = strings.TrimSpace(assignedRole)
	if assignedRole == "" {
		return nil
	}
	for i := range roles {
		if strings.EqualFold(strings.TrimSpace(roles[i].Name), assignedRole) && roles[i].PIIPolicy == piiPolicy {
			return &roles[i]
		}
	}
	return nil
}

func firstAssignedClientPIIRole(roles []ClientRole, assignedRole string, include func(string) bool) *ClientRole {
	assignedRole = strings.TrimSpace(assignedRole)
	if assignedRole == "" {
		return nil
	}
	for i := range roles {
		if !strings.EqualFold(strings.TrimSpace(roles[i].Name), assignedRole) {
			continue
		}
		if roles[i].PIIPolicy == "block" && include(roles[i].Mode) {
			return &roles[i]
		}
		return nil
	}
	return nil
}

func clientPIIVerdict(role ClientRole, detection *clientPIIDetection, blocked bool) *BlockVerdict {
	action := "Observed"
	if blocked {
		action = "Blocked"
	}
	return &BlockVerdict{
		Blocked: blocked,
		Mode:    normalizedClientPolicyMode(role.Mode),
		Rule:    role.Name,
		Type:    "pii_blocked",
		Reason:  action + ": " + detection.label + " detected (pii_policy: block, role: " + role.Name + ")",
		Label:   detection.label,
		Redact:  detection.redact,
	}
}

func normalizedClientPolicyMode(mode string) string {
	if mode == "monitor" || mode == "shadow" {
		return mode
	}
	return "block"
}

func policySyncUnavailableVerdict() *BlockVerdict {
	return &BlockVerdict{
		Blocked: true,
		Mode:    "block",
		Rule:    "policy-sync",
		Type:    "policy_unavailable",
		Label:   "Policy unavailable",
		Reason:  "Organization policy has not been synchronized; request denied to prevent an uninspected bypass",
	}
}

// --- Pattern matching (PII detection, implements pii_policy: block) ---

// SSN: 3-2-4 digits with dashes or spaces.
var ssnPattern = regexp.MustCompile(`\b(\d{3}[-\s]\d{2}[-\s]\d{4})\b`)

func findSSN(text string) string {
	m := ssnPattern.FindString(text)
	if m == "" {
		return ""
	}
	digits := extractDigits(m)
	if len(digits) != 9 {
		return ""
	}
	if digits[:3] == "000" || digits[3:5] == "00" || digits[5:] == "0000" {
		return ""
	}
	return m
}

func redactSSN(ssn string) string {
	digits := extractDigits(ssn)
	if len(digits) < 4 {
		return "***-**-****"
	}
	return "***-**-" + digits[len(digits)-4:]
}

// Credit card: 13-19 digit sequences that pass Luhn.
var cardPattern = regexp.MustCompile(`\b(\d[ -]?){13,19}\b`)

func findCreditCard(text string) string {
	matches := cardPattern.FindAllString(text, 10)
	for _, m := range matches {
		digits := extractDigits(m)
		if len(digits) >= 13 && len(digits) <= 19 && luhnCheck(digits) {
			return m
		}
	}
	return ""
}

func luhnCheck(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func redactCard(card string) string {
	digits := extractDigits(card)
	if len(digits) < 4 {
		return "****"
	}
	return "****-****-****-" + digits[len(digits)-4:]
}

// API keys: common patterns.
var apiKeyPatterns = []*regexp.Regexp{
	regexp.MustCompile(`sk-ant-[a-zA-Z0-9_-]{20,}`),               // Anthropic (sk-ant-...; dashes/underscores)
	regexp.MustCompile(`sk-[a-zA-Z0-9]{20,}`),                     // OpenAI (classic sk-...)
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),                        // AWS access key
	regexp.MustCompile(`ghp_[a-zA-Z0-9]{36}`),                     // GitHub PAT
	regexp.MustCompile(`gho_[a-zA-Z0-9]{36}`),                     // GitHub OAuth
	regexp.MustCompile(`glpat-[a-zA-Z0-9\-_]{20,}`),               // GitLab PAT
	regexp.MustCompile(`xoxb-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]+`), // Slack bot
	regexp.MustCompile(`AIza[a-zA-Z0-9_\-]{35}`),                  // Google API key
	regexp.MustCompile(`-----BEGIN (RSA |EC )?PRIVATE KEY-----`),  // Private keys
}

func findAPIKey(text string) string {
	for _, re := range apiKeyPatterns {
		if m := re.FindString(text); m != "" {
			return m
		}
	}
	return ""
}

func redactKey(key string) string {
	if len(key) <= 8 {
		return "****"
	}
	return key[:4] + "..." + key[len(key)-4:]
}

// matchModel checks if a model name matches a pattern (supports trailing *).
func matchModel(pattern, model string) bool {
	if pattern == "" || model == "" {
		return false
	}
	pattern = strings.ToLower(pattern)
	model = strings.ToLower(model)
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(model, pattern[:len(pattern)-1])
	}
	return pattern == model
}

func extractDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
