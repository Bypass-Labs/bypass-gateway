// Command enrollment-smoke-gateway is a deterministic, loopback-only gateway
// used by release CI to exercise the installed native client's enrollment wire
// protocol. It never accepts a non-loopback listen address or external secrets.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/detection/rules/legacyv1014"
	"github.com/google/uuid"
)

const (
	enrollmentSchemaVersion         = 1
	policyBundleSchemaVersion       = 2
	policyCapabilityPriorityAdminV1 = "rule_priority_admin_v1"
	smokeUsageSchemaVersion         = 2
	smokePolicyVersion              = "pv_release_smoke_v1"
	smokePolicyKeyID                = "release-smoke-ed25519-v1"
	smokeEvidenceProofDomain        = "WCF_EVIDENCE_PROOF_V1"
	smokeSensorEventSchemaVersion   = 2
	smokeSensorDefaultPhase         = "monitor"
	smokeDesktopDefaultPhase        = "monitor"
	smokeExtensionUsageSource       = "extension"
	smokeMaxSensorEventBatch        = 100
	smokeMaxDesktopIssuedBundles    = 64
	smokeMaxQuotaEvidenceTokens     = int64(1_000_000_000_000)
)

var smokeSensorPolicyPhases = []string{
	"monitor",
	"denylist",
	"allowlist",
	"rule-controls",
}

// These phases are desktop-only. The browser extension fixture deliberately
// keeps the smaller smokeSensorPolicyPhases set so a native-client role or
// routing mutation can never change an enrolled extension's signed bundle.
var smokeDesktopRoleRoutingPolicyPhases = []string{
	"role-model-block",
	"role-model-monitor",
	"role-pii-block",
	"role-pii-monitor",
	"role-rpm",
	"role-token-budget",
	"routing-ai-only",
	"routing-all",
	"routing-all-plus-exclusions",
}

func smokeDesktopPolicyPhases() []string {
	phases := make([]string, 0, len(smokeSensorPolicyPhases)+len(smokeDesktopRoleRoutingPolicyPhases))
	phases = append(phases, smokeSensorPolicyPhases...)
	phases = append(phases, smokeDesktopRoleRoutingPolicyPhases...)
	return phases
}

var smokePolicySigningKey = func() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("WCF deterministic release smoke policy key v1"))
	return ed25519.NewKeyFromSeed(seed[:])
}()

type enrollmentRequest struct {
	SchemaVersion  int             `json:"schema_version"`
	ClientVersion  string          `json:"client_version"`
	ClientBuild    string          `json:"client_build"`
	ExpectedTenant string          `json:"expected_tenant_id,omitempty"`
	AppID          string          `json:"app_id"`
	DeviceID       string          `json:"device_id"`
	Device         json.RawMessage `json:"device"`
}

type extensionEnrollmentRequest struct {
	AppID    string          `json:"app_id"`
	DeviceID string          `json:"device_id"`
	Device   json.RawMessage `json:"device"`
}

type extensionDeviceMetadata struct {
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	OSVersion string `json:"os_version"`
	Username  string `json:"username"`
}

type scenarioState struct {
	Attempts        int             `json:"attempts"`
	UniqueDevices   map[string]bool `json:"-"`
	UniqueDeviceIDs int             `json:"unique_device_ids"`
	SchemaVersions  []int           `json:"schema_versions"`
	ClientVersions  []string        `json:"client_versions"`
	ClientBuilds    []string        `json:"client_builds"`
	ExpectedTenants []string        `json:"expected_tenants"`
}

type smokeClientRole struct {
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

type smokeTrafficExclusion struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type smokeManagedRule struct {
	ID               string `json:"id"`
	Version          string `json:"version"`
	Status           string `json:"status"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
	OverrideLocked   bool   `json:"override_locked"`
	Priority         int    `json:"priority,omitempty"`
}

type smokeRuleConditions struct {
	Applications []string `json:"applications"`
	Roles        []string `json:"roles"`
	DataTypes    []string `json:"data_types"`
	Keywords     []string `json:"keywords"`
}

type smokeCustomRule struct {
	ID               string              `json:"id"`
	Version          int64               `json:"version"`
	Status           string              `json:"status"`
	ConfiguredAction string              `json:"configured_action"`
	EffectiveAction  string              `json:"effective_action"`
	Priority         int                 `json:"priority,omitempty"`
	Conditions       smokeRuleConditions `json:"conditions"`
	Exceptions       smokeRuleConditions `json:"exceptions"`
}

type smokeEvidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type smokeUsageRuleOutcome struct {
	RuleID           string `json:"rule_id"`
	RuleVersion      string `json:"rule_version"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
	Outcome          string `json:"outcome"`
	OverrideApplied  bool   `json:"override_applied"`
}

type smokeSensorCompiledRuleSet struct {
	Regex  []smokeSensorRegexRule `json:"regex"`
	Combos []smokeSensorComboRule `json:"combos"`
}

type smokeSensorRegexRule struct {
	ID          string `json:"id"`
	Pattern     string `json:"pattern"`
	Severity    string `json:"severity"`
	Action      string `json:"action"`
	Description string `json:"description,omitempty"`
}

type smokeSensorComboRule struct {
	ID       string   `json:"id"`
	All      []string `json:"all"`
	Severity string   `json:"severity"`
	Action   string   `json:"action"`
}

type smokeSensorRole struct {
	Name      string `json:"name"`
	Sensitive bool   `json:"sensitive"`
	When      string `json:"when,omitempty"`
}

type smokeSensorAdapters struct {
	AIDomains []string `json:"ai_domains"`
}

type smokeSensorNormalizer struct {
	Lowercase   bool              `json:"lowercase"`
	Confusables map[string]string `json:"confusables"`
}

// smokeSensorBundlePayload is the exact JSON authenticated by the outer
// Ed25519 envelope. Field order is intentionally stable for deterministic
// bundle identities and release-smoke artifacts.
type smokeSensorBundlePayload struct {
	AppID                  string                     `json:"app_id"`
	Version                string                     `json:"version"`
	BundleVersion          string                     `json:"bundle_version"`
	PolicyVersion          string                     `json:"policy_version"`
	AssignedRole           string                     `json:"assigned_role"`
	Rules                  string                     `json:"rules"`
	CompiledRules          smokeSensorCompiledRuleSet `json:"compiled_rules"`
	Roles                  []smokeSensorRole          `json:"roles"`
	Adapters               smokeSensorAdapters        `json:"adapters"`
	Normalizer             smokeSensorNormalizer      `json:"normalizer"`
	ApplicationPolicy      applicationpolicy.Snapshot `json:"application_policy"`
	ManagedRulePackVersion string                     `json:"managed_rule_pack_version"`
	ManagedRules           []smokeManagedRule         `json:"managed_rules"`
	CustomRules            []smokeCustomRule          `json:"custom_rules"`
	EvidenceProof          *smokeEvidenceProof        `json:"evidence_proof,omitempty"`
}

type smokeSignedSensorBundle struct {
	AppID         string `json:"app_id"`
	Version       string `json:"version"`
	KeyID         string `json:"key_id"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
	Rules         string `json:"rules"`
}

type smokeSensorEvent struct {
	ID                       string                        `json:"id,omitempty"`
	Type                     string                        `json:"type"`
	Domain                   string                        `json:"domain"`
	Timestamp                string                        `json:"timestamp"`
	Tenant                   string                        `json:"tenant"`
	DeviceID                 string                        `json:"device_id,omitempty"`
	UserEmail                string                        `json:"user_email,omitempty"`
	Role                     string                        `json:"role,omitempty"`
	RuleIDs                  []string                      `json:"rule_ids,omitempty"`
	Verdict                  string                        `json:"verdict,omitempty"`
	Model                    string                        `json:"model,omitempty"`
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
	RuleOutcomes             []smokeUsageRuleOutcome       `json:"rule_outcomes,omitempty"`
	EvidenceProof            *smokeEvidenceProof           `json:"evidence_proof,omitempty"`
}

type smokeSensorEventsRequest struct {
	SchemaVersion int                `json:"schema_version"`
	Events        []smokeSensorEvent `json:"events"`
}

type smokeRefreshRequest struct {
	AppID        string `json:"app_id"`
	RefreshToken string `json:"refresh_token"`
	DeviceID     string `json:"device_id"`
}

type smokeDesktopCredential struct {
	AppID           string
	TenantID        string
	DeviceID        string
	Generation      int
	AccessToken     string
	RefreshToken    string
	AccessExpired   bool
	EnrollmentCount int
	RefreshCount    int
}

type smokeDesktopIdentityReport struct {
	AppID           string `json:"app_id"`
	TenantID        string `json:"tenant_id"`
	DeviceID        string `json:"device_id"`
	Generation      int    `json:"generation"`
	AccessExpired   bool   `json:"access_expired"`
	EnrollmentCount int    `json:"enrollment_count"`
	RefreshCount    int    `json:"refresh_count"`
}

type smokeDesktopLifecycleRecord struct {
	AppID      string `json:"app_id"`
	TenantID   string `json:"tenant_id"`
	DeviceID   string `json:"device_id"`
	Generation int    `json:"generation"`
}

type smokePolicyPhaseRequest struct {
	AppID    string `json:"app_id"`
	DeviceID string `json:"device_id"`
	Phase    string `json:"phase"`
}

type smokeExtensionCredential struct {
	AppID             string
	TenantID          string
	DeviceID          string
	PolicyPhase       string
	Generation        int
	AccessToken       string
	RefreshToken      string
	EnrollmentCount   int
	RefreshCount      int
	BundleRequests    int
	BundleNotModified int
	SensorBatches     int
	SensorEvents      int
	UsageEvents       int
}

type smokeExtensionIdentityReport struct {
	AppID             string `json:"app_id"`
	TenantID          string `json:"tenant_id"`
	DeviceID          string `json:"device_id"`
	PolicyPhase       string `json:"policy_phase"`
	Generation        int    `json:"generation"`
	EnrollmentCount   int    `json:"enrollment_count"`
	RefreshCount      int    `json:"refresh_count"`
	BundleRequests    int    `json:"bundle_requests"`
	BundleNotModified int    `json:"bundle_not_modified"`
	SensorBatches     int    `json:"sensor_batches"`
	SensorEvents      int    `json:"sensor_events"`
	UsageEvents       int    `json:"usage_events"`
}

type smokeExtensionLifecycleRecord struct {
	AppID      string `json:"app_id"`
	TenantID   string `json:"tenant_id"`
	DeviceID   string `json:"device_id"`
	Generation int    `json:"generation"`
}

type smokePolicyPhaseRecord struct {
	AppID         string `json:"app_id"`
	TenantID      string `json:"tenant_id"`
	DeviceID      string `json:"device_id"`
	Phase         string `json:"phase"`
	PolicyVersion string `json:"policy_version"`
	BundleVersion string `json:"bundle_version"`
}

type smokeExtensionCounters struct {
	Enrollments          int `json:"enrollments"`
	Refreshes            int `json:"refreshes"`
	BundleRequests       int `json:"bundle_requests"`
	BundleNotModified    int `json:"bundle_not_modified"`
	PolicyPhaseChanges   int `json:"policy_phase_changes"`
	EventBatchesAccepted int `json:"event_batches_accepted"`
	EventBatchesRejected int `json:"event_batches_rejected"`
	SensorEventsAccepted int `json:"sensor_events_accepted"`
	UsageEventsAccepted  int `json:"usage_events_accepted"`
}

// smokeUsageEvent mirrors the authenticated endpoint-client activity envelope.
// Keeping the fixture strict makes the native release smoke prove the published
// client and gateway still agree on the evidence contract.
type smokeUsageEvent struct {
	UsageSchemaVersion       int                           `json:"usage_schema_version"`
	RequestID                string                        `json:"request_id"`
	DeviceID                 string                        `json:"device_id"`
	Hostname                 string                        `json:"hostname"`
	Username                 string                        `json:"username"`
	PolicyRole               string                        `json:"policy_role,omitempty"`
	AppID                    string                        `json:"app_id"`
	Source                   string                        `json:"source"`
	Version                  string                        `json:"version"`
	Provider                 string                        `json:"provider"`
	Model                    string                        `json:"model"`
	Host                     string                        `json:"host"`
	Path                     string                        `json:"path"`
	StatusCode               int                           `json:"status_code"`
	DurationMS               int64                         `json:"duration_ms"`
	InputTokens              int                           `json:"input_tokens"`
	OutputTokens             int                           `json:"output_tokens"`
	TotalTokens              int                           `json:"total_tokens"`
	TokenUsageEstimated      bool                          `json:"token_usage_estimated,omitempty"`
	UserPrompt               string                        `json:"user_prompt"`
	AIResponse               string                        `json:"ai_response"`
	RequestBody              string                        `json:"request_body,omitempty"`
	ResponseBody             string                        `json:"response_body,omitempty"`
	RequestBodyTruncated     bool                          `json:"request_body_truncated,omitempty"`
	ResponseBodyTruncated    bool                          `json:"response_body_truncated,omitempty"`
	Streaming                bool                          `json:"streaming"`
	CaptureProtocol          string                        `json:"capture_protocol,omitempty"`
	CaptureRequestStatus     string                        `json:"capture_request_status,omitempty"`
	CaptureResponseStatus    string                        `json:"capture_response_status,omitempty"`
	Verdict                  string                        `json:"verdict"`
	Detection                string                        `json:"detection"`
	ContentHandling          string                        `json:"content_handling,omitempty"`
	RedactionCount           int                           `json:"redaction_count,omitempty"`
	RedactionCategories      []string                      `json:"redaction_categories,omitempty"`
	MatchedRules             []string                      `json:"matched_rules"`
	PolicyVersion            string                        `json:"policy_version"`
	BundleVersion            string                        `json:"bundle_version"`
	ApplicationPolicyVersion string                        `json:"application_policy_version"`
	ApplicationID            string                        `json:"application_id"`
	ApplicationIntent        applicationpolicy.Intent      `json:"application_intent"`
	ApplicationDisposition   applicationpolicy.Disposition `json:"application_disposition"`
	ApplicationReason        string                        `json:"application_reason"`
	EvidenceProof            *smokeEvidenceProof           `json:"evidence_proof"`
	RuleOutcomes             []smokeUsageRuleOutcome       `json:"rule_outcomes"`
	RoleBudget               *smokeRoleBudgetEvidence      `json:"role_budget,omitempty"`
	ShadowAI                 bool                          `json:"shadow_ai,omitempty"`
	ShadowAIReason           string                        `json:"shadow_ai_reason,omitempty"`
}

type smokeRoleBudgetEvidence struct {
	Role              string `json:"role"`
	ReasonCode        string `json:"reason_code"`
	RequestsPerMinute int    `json:"requests_per_minute,omitempty"`
	TokensPerDay      int    `json:"tokens_per_day,omitempty"`
	RetryAfterSeconds int64  `json:"retry_after_seconds,omitempty"`
}

// smokePolicyBundle mirrors the installed client's strict v2 wire contract.
// Field order is load-bearing because bundle_version hashes its unsigned JSON.
type smokePolicyBundle struct {
	SchemaVersion          int                                `json:"schema_version"`
	BundleVersion          string                             `json:"bundle_version"`
	PolicyVersion          string                             `json:"policy_version"`
	AssignedRole           string                             `json:"assigned_role"`
	Policies               []smokeClientRole                  `json:"policies"`
	ApplicationPolicy      applicationpolicy.Snapshot         `json:"application_policy"`
	ManagedRulePackVersion string                             `json:"managed_rule_pack_version"`
	ManagedRules           []smokeManagedRule                 `json:"managed_rules"`
	CustomRules            []smokeCustomRule                  `json:"custom_rules"`
	TrafficModes           map[string]string                  `json:"traffic_modes,omitempty"`
	TrafficExclusions      map[string][]smokeTrafficExclusion `json:"traffic_exclusions,omitempty"`
	EvidenceProof          *smokeEvidenceProof                `json:"evidence_proof,omitempty"`
}

type smokeJWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	Alg     string `json:"alg"`
	Use     string `json:"use"`
	KeyID   string `json:"kid"`
	X       string `json:"x"`
}

type smokeJWKSet struct {
	Keys []smokeJWK `json:"keys"`
}

// smokeMacOSOperatorSafetyExclusions keep the active development session out
// of the machine-wide QA route. They exist only in this loopback smoke fixture;
// the shipping client still applies the exact signed production policy. The
// broad ai_only/all phases intentionally remove them for one bounded native
// routing probe, after which the harness immediately restores this posture.
var smokeMacOSOperatorSafetyExclusions = []smokeTrafficExclusion{
	{Type: "host", Value: "openai.com"},
	{Type: "host", Value: "chatgpt.com"},
	{Type: "host", Value: "oaistatic.com"},
	{Type: "host", Value: "oaiusercontent.com"},
}

type smokeGateway struct {
	expectedVersion string
	expectedBuild   string

	mu                    sync.Mutex
	scenarios             map[string]*scenarioState
	usageEvents           []smokeUsageEvent
	desktopDevices        map[string]string
	desktopCredentials    map[string]*smokeDesktopCredential
	desktopRefreshes      []smokeDesktopLifecycleRecord
	desktopPolicyPhases   map[string]string
	desktopPhaseRecords   []smokePolicyPhaseRecord
	desktopIssuedBundles  map[string][]smokePolicyBundle
	windowsTrafficMode    string
	trafficExclusionStage string
	macOSTrafficMode      string
	macOSExclusionStage   string
	extensionDevices      map[string]*smokeExtensionCredential
	extensionEnrollments  []smokeExtensionLifecycleRecord
	extensionRefreshes    []smokeExtensionLifecycleRecord
	extensionPolicyPhases []smokePolicyPhaseRecord
	sensorEvents          []smokeSensorEvent
	sensorEventDigests    map[string][sha256.Size]byte
	extensionCounters     smokeExtensionCounters
}

func newSmokeGateway(expectedVersion, expectedBuild string) *smokeGateway {
	return &smokeGateway{
		expectedVersion:       strings.TrimSpace(expectedVersion),
		expectedBuild:         strings.TrimSpace(expectedBuild),
		scenarios:             make(map[string]*scenarioState),
		desktopDevices:        make(map[string]string),
		desktopCredentials:    make(map[string]*smokeDesktopCredential),
		desktopPolicyPhases:   make(map[string]string),
		desktopIssuedBundles:  make(map[string][]smokePolicyBundle),
		windowsTrafficMode:    "all_plus_exclusions",
		trafficExclusionStage: "initial",
		macOSExclusionStage:   "initial",
		extensionDevices:      make(map[string]*smokeExtensionCredential),
		sensorEventDigests:    make(map[string][sha256.Size]byte),
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:18431", "loopback listen address")
	expectedVersion := flag.String("expected-version", "", "required client version, when set")
	expectedBuild := flag.String("expected-build", "", "required client build identifier, when set")
	macOSOperatorSafeRouting := flag.Bool(
		"macos-operator-safe-routing", false,
		"start the loopback macOS fixture in all_plus_exclusions with OpenAI operator safety hosts",
	)
	flag.Parse()

	host, _, err := net.SplitHostPort(*listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil || !ip.IsLoopback() {
		log.Fatal("enrollment smoke gateway must listen on a numeric loopback address")
	}

	gateway := newSmokeGateway(*expectedVersion, *expectedBuild)
	if *macOSOperatorSafeRouting {
		gateway.macOSTrafficMode = "all_plus_exclusions"
		gateway.macOSExclusionStage = "initial"
	}
	server := &http.Server{
		Addr:              *listenAddr,
		Handler:           gateway,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	log.Printf("native enrollment smoke gateway listening on %s", *listenAddr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func (g *smokeGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !applySmokeExtensionCORS(w, r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "code": "origin_forbidden"})
		return
	}
	if r.Method == http.MethodOptions {
		g.handleOptions(w, r)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/health":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.Method == http.MethodGet && r.URL.Path == "/report":
		g.writeReport(w)
	case r.Method == http.MethodGet && r.URL.Path == "/api/org/jwks":
		g.writeJWKS(w)
	case r.Method == http.MethodGet && r.URL.Path == "/api/client/policy-bundle":
		g.handlePolicyBundle(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/control/traffic-mode":
		g.handleTrafficModeControl(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/control/traffic-exclusions":
		g.handleTrafficExclusionControl(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/control/desktop-token-expiry":
		g.handleDesktopTokenExpiryControl(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sensor/bundle":
		g.handleSensorBundle(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/client/enroll":
		g.handleEnrollment(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/client/refresh":
		g.handleRefresh(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/client/usage":
		g.handleUsage(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sensor/events":
		g.handleSensorEvents(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/test/policy-phase":
		g.handlePolicyPhase(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/test/desktop-policy-phase":
		g.handleDesktopPolicyPhase(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "code": "not_found"})
	}
}

func (g *smokeGateway) handleDesktopTokenExpiryControl(w http.ResponseWriter, r *http.Request) {
	if !requestFromNumericLoopback(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "code": "loopback_required"})
		return
	}
	appID := strings.TrimSpace(r.URL.Query().Get("app_id"))
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	if appID == "" || appID != r.URL.Query().Get("app_id") || !validSmokeDeviceID(deviceID) ||
		deviceID != r.URL.Query().Get("device_id") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_desktop_identity"})
		return
	}
	key := smokeDesktopDeviceKey(appID, deviceID)
	g.mu.Lock()
	credential := g.desktopCredentials[key]
	if credential == nil {
		g.mu.Unlock()
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "code": "desktop_device_not_found"})
		return
	}
	credential.AccessExpired = true
	generation := credential.Generation
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "app_id": appID, "device_id": deviceID, "generation": generation,
	})
}

func (g *smokeGateway) handleTrafficModeControl(w http.ResponseWriter, r *http.Request) {
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		// Preserve the original Windows-only smoke control contract for older
		// native harnesses while allowing macOS to exercise the same policy path.
		platform = "windows"
	}
	if platform != "windows" && platform != "macos" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_platform"})
		return
	}
	mode := strings.TrimSpace(r.URL.Query().Get("mode"))
	if mode != "default" && mode != "ai_only" && mode != "all" && mode != "all_plus_exclusions" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_mode"})
		return
	}
	storedMode := mode
	if mode == "default" {
		storedMode = ""
	}
	g.mu.Lock()
	if platform == "macos" {
		g.macOSTrafficMode = storedMode
	} else {
		g.windowsTrafficMode = storedMode
	}
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "platform": platform, "mode": mode})
}

func (g *smokeGateway) handleTrafficExclusionControl(w http.ResponseWriter, r *http.Request) {
	platform := strings.TrimSpace(r.URL.Query().Get("platform"))
	if platform == "" {
		platform = "windows"
	}
	if platform != "windows" && platform != "macos" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_platform"})
		return
	}
	stage := strings.TrimSpace(r.URL.Query().Get("stage"))
	if stage != "initial" && stage != "replacement" && stage != "removed" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_stage"})
		return
	}
	g.mu.Lock()
	if platform == "macos" {
		g.macOSExclusionStage = stage
	} else {
		g.trafficExclusionStage = stage
	}
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "platform": platform, "stage": stage})
}

func applySmokeExtensionCORS(w http.ResponseWriter, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	if !validSmokeExtensionOrigin(origin) {
		return false
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, If-None-Match")
	w.Header().Set("Access-Control-Expose-Headers", "ETag, X-Correlation-ID")
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Access-Control-Request-Private-Network")), "true") {
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		w.Header().Add("Vary", "Access-Control-Request-Private-Network")
	}
	w.Header().Add("Vary", "Origin")
	return true
}

func validSmokeExtensionOrigin(origin string) bool {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "chrome-extension" || parsed.User != nil || parsed.Port() != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return false
	}
	id := parsed.Hostname()
	if len(id) != 32 {
		return false
	}
	for _, char := range id {
		if char < 'a' || char > 'p' {
			return false
		}
	}
	return true
}

func (g *smokeGateway) handleOptions(w http.ResponseWriter, r *http.Request) {
	wantedMethod := strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))
	allowedMethod := map[string]string{
		"/api/org/jwks":              http.MethodGet,
		"/api/client/enroll":         http.MethodPost,
		"/api/client/refresh":        http.MethodPost,
		"/api/client/usage":          http.MethodPost,
		"/v1/sensor/bundle":          http.MethodGet,
		"/v1/sensor/events":          http.MethodPost,
		"/test/policy-phase":         http.MethodPost,
		"/test/desktop-policy-phase": http.MethodPost,
	}[r.URL.Path]
	if strings.TrimSpace(r.Header.Get("Origin")) == "" || wantedMethod == "" || wantedMethod != allowedMethod ||
		!validSmokeCORSRequestHeaders(r.Header.Get("Access-Control-Request-Headers")) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "code": "cors_preflight_rejected"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func validSmokeCORSRequestHeaders(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return true
	}
	for _, field := range strings.Split(raw, ",") {
		switch strings.ToLower(strings.TrimSpace(field)) {
		case "authorization", "content-type", "if-none-match":
		default:
			return false
		}
	}
	return true
}

func (g *smokeGateway) handleUsage(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	decoder := json.NewDecoder(io.LimitReader(r.Body, 256<<10))
	decoder.DisallowUnknownFields()
	var event smokeUsageEvent
	if err := decoder.Decode(&event); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_usage"})
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_usage"})
		return
	}
	tenantID, ok := smokeScenarioTenant(strings.TrimSpace(event.AppID))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	requestID, requestErr := uuid.Parse(strings.TrimSpace(event.RequestID))
	if requestErr != nil || requestID == uuid.Nil || strings.TrimSpace(event.DeviceID) == "" ||
		strings.TrimSpace(event.Host) == "" || strings.TrimSpace(event.Provider) == "" ||
		event.StatusCode < 0 || event.StatusCode > 599 ||
		event.DurationMS < 0 || event.InputTokens < 0 || event.OutputTokens < 0 || event.TotalTokens < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_usage"})
		return
	}
	if event.Source == smokeExtensionUsageSource {
		g.handleExtensionUsage(w, r, event, tenantID)
		return
	}
	if !g.authenticatedDesktopCredential(r, event.AppID, tenantID, event.DeviceID) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	deviceKey := smokeDesktopDeviceKey(event.AppID, event.DeviceID)
	g.mu.Lock()
	enrolledTenant := g.desktopDevices[deviceKey]
	g.mu.Unlock()
	if enrolledTenant != tenantID {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	bundle, ok := g.findIssuedSmokeDesktopPolicyBundleByEvidence(
		event.AppID, tenantID, event.DeviceID, event.PolicyVersion, event.BundleVersion, event.EvidenceProof,
	)
	if !ok {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "code": "invalid_policy_evidence"})
		return
	}
	if err := validateSmokeUsageEvidence(event, bundle, g.expectedVersion); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "code": "invalid_rule_evidence"})
		return
	}
	event = sanitizedSmokeUsageEvent(event)
	g.mu.Lock()
	g.usageEvents = append(g.usageEvents, event)
	g.mu.Unlock()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}

func validateSmokeUsageEvidence(event smokeUsageEvent, bundle smokePolicyBundle, expectedVersion string) error {
	return validateSmokeUsageEvidenceForSource(event, bundle, expectedVersion, smokeDesktopUsageSource())
}

func validateSmokeUsageEvidenceForSource(
	event smokeUsageEvent,
	bundle smokePolicyBundle,
	expectedVersion string,
	expectedSource string,
) error {
	if expectedVersion != "" && event.Version != expectedVersion {
		return errors.New("usage event has an unexpected client version")
	}
	if expectedVersion == "" && (strings.TrimSpace(event.Version) == "" || len(event.Version) > 128) {
		return errors.New("usage event has an invalid client version")
	}
	if event.UsageSchemaVersion != smokeUsageSchemaVersion {
		return errors.New("usage event has an unexpected schema version")
	}
	if event.Source != expectedSource || event.Source == "" {
		return errors.New("usage event has an unexpected source")
	}
	if err := validateSmokeCurrentUsageFields(event, bundle); err != nil {
		return err
	}
	applicationDecision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, event.Host)
	if err != nil {
		return errors.New("usage event application host is outside the signed policy")
	}
	applicationMarkerCount := 0
	for _, ruleID := range event.MatchedRules {
		if ruleID == "application-policy" {
			applicationMarkerCount++
		}
	}
	wantApplicationMarker := applicationDecision.Disposition != applicationpolicy.DispositionAllow
	if applicationMarkerCount > 1 || (applicationMarkerCount == 1) != wantApplicationMarker {
		return errors.New("usage event application-policy marker does not match the signed decision")
	}
	// The extension reports the signed application decision for allowed usage
	// too, without claiming an application-policy rule match. Desktop usage
	// omits that observation for Allow; validate each producer's real contract.
	if wantApplicationMarker || expectedSource == smokeExtensionUsageSource {
		if event.ApplicationPolicyVersion != bundle.ApplicationPolicy.Version ||
			event.ApplicationID != applicationDecision.ServiceID || event.ApplicationIntent != applicationDecision.Intent ||
			event.ApplicationDisposition != applicationDecision.Disposition || event.ApplicationReason != applicationDecision.ReasonCode {
			return errors.New("usage event application evidence does not match the signed policy")
		}
	} else if event.ApplicationPolicyVersion != "" || event.ApplicationID != "" || event.ApplicationIntent != "" ||
		event.ApplicationDisposition != "" || event.ApplicationReason != "" {
		return errors.New("usage event contains application evidence without an application-policy marker")
	}
	roleObservation := deriveSmokeDesktopRoleObservation(event, bundle, expectedSource)
	type expectedRule struct {
		version    string
		configured string
		effective  string
		priority   int
	}
	expected := make(map[string]expectedRule, len(bundle.ManagedRules)+len(bundle.CustomRules))
	for _, rule := range bundle.ManagedRules {
		if rule.Status == "active" {
			priority := rule.Priority
			if priority == 0 {
				priority = 1
			}
			expected[rule.ID] = expectedRule{rule.Version, rule.ConfiguredAction, rule.EffectiveAction, priority}
		}
	}
	for _, rule := range bundle.CustomRules {
		if rule.Status == "active" {
			priority := rule.Priority
			if priority == 0 {
				priority = 1
			}
			expected[rule.ID] = expectedRule{fmt.Sprintf("%d", rule.Version), rule.ConfiguredAction, rule.EffectiveAction, priority}
		}
	}

	matched := make(map[string]bool, len(event.MatchedRules))
	matchedRuleOrder := make([]string, 0, len(event.MatchedRules))
	for _, id := range event.MatchedRules {
		if id == "" || matched[id] {
			return errors.New("usage event has an invalid matched-rule set")
		}
		if id == "application-policy" {
			matched[id] = true
			continue
		}
		if roleObservation.active && id == roleObservation.marker {
			matched[id] = true
			continue
		}
		if _, exists := expected[id]; !exists {
			return errors.New("usage event references a rule outside the signed bundle")
		}
		matched[id] = true
		matchedRuleOrder = append(matchedRuleOrder, id)
	}
	seenOutcomes := make(map[string]bool, len(event.RuleOutcomes))
	previousPriority := 0
	previousEffective := ""
	previousRuleID := ""
	for index, outcome := range event.RuleOutcomes {
		rule, exists := expected[outcome.RuleID]
		if !exists || seenOutcomes[outcome.RuleID] || !matched[outcome.RuleID] {
			return errors.New("usage event has an invalid rule outcome identity")
		}
		if index >= len(matchedRuleOrder) || matchedRuleOrder[index] != outcome.RuleID {
			return errors.New("usage event matched rules and outcomes are not in the same precedence order")
		}
		if rule.priority <= 0 || (index > 0 && (rule.priority < previousPriority ||
			(rule.priority == previousPriority && rule.effective == "block" && previousEffective != "block") ||
			(rule.priority == previousPriority && rule.effective == previousEffective && outcome.RuleID < previousRuleID))) {
			return errors.New("usage event rule outcomes are not in signed priority order")
		}
		if outcome.RuleVersion != rule.version || outcome.ConfiguredAction != rule.configured ||
			outcome.EffectiveAction != rule.effective || outcome.Outcome != rule.effective ||
			outcome.OverrideApplied != (rule.configured != rule.effective) {
			return errors.New("usage event rule outcome does not match the signed bundle")
		}
		seenOutcomes[outcome.RuleID] = true
		previousPriority = rule.priority
		previousEffective = rule.effective
		previousRuleID = outcome.RuleID
	}
	if len(matchedRuleOrder) != len(seenOutcomes) {
		return errors.New("usage event matched rules and rule outcomes differ")
	}
	roleMarkerCount := 0
	for _, id := range event.MatchedRules {
		if id == bundle.AssignedRole {
			roleMarkerCount++
		}
	}
	if roleMarkerCount > 1 || (roleMarkerCount == 1 && !roleObservation.active) {
		return errors.New("usage event role marker is not derivable from the signed role policy")
	}
	if expectedSource == smokeExtensionUsageSource {
		expectedVerdict := "allow"
		switch {
		case applicationDecision.Disposition == applicationpolicy.DispositionBlock:
			expectedVerdict = "block"
		case len(event.RuleOutcomes) > 0:
			expectedVerdict = event.RuleOutcomes[0].EffectiveAction
		case applicationDecision.Disposition == applicationpolicy.DispositionMonitor:
			expectedVerdict = "monitor"
		}
		if event.Verdict != expectedVerdict {
			return errors.New("usage event verdict contradicts signed precedence")
		}
	} else {
		expectedVerdict := ""
		switch {
		case applicationDecision.Disposition == applicationpolicy.DispositionBlock:
			expectedVerdict = "block"
		case len(event.RuleOutcomes) > 0 && event.RuleOutcomes[0].EffectiveAction == "block":
			expectedVerdict = "block"
		case roleObservation.active && roleObservation.verdict == "block":
			expectedVerdict = "block"
		case len(event.RuleOutcomes) > 0:
			expectedVerdict = "would_block"
		case roleObservation.active:
			expectedVerdict = roleObservation.verdict
		case applicationDecision.Disposition == applicationpolicy.DispositionMonitor:
			expectedVerdict = "observe"
		}
		if event.Verdict != expectedVerdict {
			return errors.New("usage event verdict contradicts signed desktop precedence")
		}
	}
	if expectedSource != smokeExtensionUsageSource &&
		smokeSignedSSNRoleObservationRequired(event, bundle) && !roleObservation.active {
		return errors.New("usage event SSN role observation is outside the exact role-eligible destination")
	}
	return nil
}

// Mirror the optional v2 fields emitted by proxy.reportUsageAsync and accepted
// by aifw-demo's usage DTO. Older v2 producers may omit them; supplied policy
// identities and quota limits must agree with the exact issued signed bundle.
func validateSmokeCurrentUsageFields(event smokeUsageEvent, bundle smokePolicyBundle) error {
	if event.PolicyRole != "" && (event.PolicyRole != bundle.AssignedRole || len(event.PolicyRole) > 128 ||
		strings.IndexFunc(event.PolicyRole, unicode.IsControl) >= 0) {
		return errors.New("usage policy role does not match the signed bundle")
	}
	if event.CaptureProtocol != "" || event.CaptureRequestStatus != "" || event.CaptureResponseStatus != "" {
		if event.CaptureProtocol == "" || len(event.CaptureProtocol) > 64 ||
			(event.CaptureRequestStatus != "parsed" && event.CaptureRequestStatus != "missing") ||
			(event.CaptureResponseStatus != "parsed" && event.CaptureResponseStatus != "missing" && event.CaptureResponseStatus != "http_error") {
			return errors.New("invalid capture health")
		}
		for _, char := range event.CaptureProtocol {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
				return errors.New("invalid capture protocol")
			}
		}
	}
	hasRequest := strings.TrimSpace(event.RequestBody) != ""
	hasResponse := strings.TrimSpace(event.ResponseBody) != ""
	if (event.RequestBodyTruncated && !hasRequest) || (event.ResponseBodyTruncated && !hasResponse) ||
		utf8.RuneCountInString(event.RequestBody) > 8192 || utf8.RuneCountInString(event.ResponseBody) > 8192 ||
		(hasRequest && (strings.TrimSpace(event.UserPrompt) != "" || event.CaptureRequestStatus != "missing")) ||
		(hasResponse && (strings.TrimSpace(event.AIResponse) != "" ||
			(event.CaptureResponseStatus != "missing" && event.CaptureResponseStatus != "http_error"))) {
		return errors.New("invalid fallback body evidence")
	}
	if event.ContentHandling != "" && event.ContentHandling != "redacted" {
		return errors.New("invalid content handling")
	}
	if event.RedactionCount < 0 || event.RedactionCount > 10000 || len(event.RedactionCategories) > 16 ||
		(event.ContentHandling == "redacted" && event.RedactionCount == 0) ||
		(event.ContentHandling == "" && (event.RedactionCount != 0 || len(event.RedactionCategories) != 0)) {
		return errors.New("invalid redaction evidence")
	}
	for _, category := range event.RedactionCategories {
		if strings.TrimSpace(category) == "" || len(category) > 64 {
			return errors.New("invalid redaction category")
		}
	}
	if event.TokenUsageEstimated && (event.CaptureProtocol != "gemini_web" ||
		(event.TotalTokens == 0 && event.InputTokens == 0 && event.OutputTokens == 0)) {
		return errors.New("invalid estimated token evidence")
	}
	if !event.ShadowAI {
		if event.ShadowAIReason != "" || strings.EqualFold(event.Provider, "Shadow AI") {
			return errors.New("shadow AI requires explicit classification evidence")
		}
	} else {
		if event.Source != smokeDesktopUsageSource() || event.Provider != "Shadow AI" ||
			event.ShadowAIReason != "unregistered_ai_application" || event.ApplicationID != "" ||
			event.CaptureRequestStatus != "parsed" || strings.TrimSpace(event.UserPrompt) == "" {
			return errors.New("invalid shadow AI classification")
		}
		decision, err := applicationpolicy.Evaluate(bundle.ApplicationPolicy, event.Host)
		if err != nil || decision.ServiceID != "" {
			return errors.New("shadow AI host identifies a signed registered application")
		}
		switch event.CaptureProtocol {
		case "openai_chat_completions", "openai_responses", "anthropic_messages",
			"gemini_generate_content", "gemini_interactions", "perplexity_sonar", "generic_web_chat":
		default:
			return errors.New("shadow AI requires a recognized generation protocol")
		}
	}
	return validateSmokeRoleBudgetEvidence(event, bundle)
}

func validateSmokeRoleBudgetEvidence(event smokeUsageEvent, bundle smokePolicyBundle) error {
	evidence := event.RoleBudget
	if evidence == nil {
		return nil
	}
	if event.Source != smokeDesktopUsageSource() || event.Verdict != "block" ||
		event.PolicyVersion == "" || event.BundleVersion == "" || event.Detection == "" ||
		!smokeDesktopRoleTargetMatches(event) || evidence.Role == "" || evidence.Role != bundle.AssignedRole ||
		len(evidence.Role) > 128 || strings.IndexFunc(evidence.Role, unicode.IsControl) >= 0 ||
		evidence.RequestsPerMinute < 0 || evidence.RequestsPerMinute > 1_000_000 ||
		evidence.TokensPerDay < 0 || evidence.TokensPerDay > 1_000_000_000 ||
		evidence.RetryAfterSeconds < 0 || evidence.RetryAfterSeconds > 3600 {
		return errors.New("invalid role budget evidence")
	}
	var role *smokeClientRole
	for i := range bundle.Policies {
		if bundle.Policies[i].Name == bundle.AssignedRole {
			role = &bundle.Policies[i]
			break
		}
	}
	if role == nil || evidence.RequestsPerMinute != role.RPM || evidence.TokensPerDay != role.TokensDay {
		return errors.New("role budget limits do not match the signed role")
	}
	switch evidence.ReasonCode {
	case "role_rate_limit_exceeded":
		unit := "seconds"
		if evidence.RetryAfterSeconds == 1 {
			unit = "second"
		}
		if event.StatusCode == http.StatusTooManyRequests && evidence.RetryAfterSeconds > 0 &&
			smokeRPMDetectionMatches(event.Detection, role.Name, role.RPM) &&
			strings.HasSuffix(event.Detection, fmt.Sprintf("retry in %d %s", evidence.RetryAfterSeconds, unit)) {
			return nil
		}
	case "role_token_budget_exceeded":
		if event.StatusCode == http.StatusTooManyRequests && evidence.RetryAfterSeconds == 0 &&
			smokeTokenBudgetDetectionMatches(event.Detection, role.Name, role.TokensDay) {
			return nil
		}
	case "role_quota_unavailable":
		if event.StatusCode == http.StatusServiceUnavailable && evidence.RetryAfterSeconds == 0 &&
			(role.RPM > 0 || role.TokensDay > 0) && event.Detection == smokeQuotaUnavailableDetection {
			return nil
		}
	}
	return errors.New("role budget reason does not match signed limits and observed status")
}

const smokeQuotaUnavailableDetection = "Role quota state is unavailable; request denied to prevent a budget bypass"

type smokeDesktopRoleObservation struct {
	active  bool
	marker  string
	verdict string
}

// deriveSmokeDesktopRoleObservation recognizes only legacy desktop role
// decisions that can be reconstructed from the exact signed bundle and the
// bounded usage metadata. It never runs for extension traffic. The shipped v2
// client currently omits role identity from its managed/custom-only
// matched_rules projection, so the marker is optional; when a future client
// reports it, the validator accepts exactly this derivable assigned role and no
// arbitrary pseudo-rule.
func deriveSmokeDesktopRoleObservation(
	event smokeUsageEvent,
	bundle smokePolicyBundle,
	expectedSource string,
) smokeDesktopRoleObservation {
	if expectedSource == smokeExtensionUsageSource || bundle.AssignedRole == "" {
		return smokeDesktopRoleObservation{}
	}
	var role *smokeClientRole
	for i := range bundle.Policies {
		if bundle.Policies[i].Name == bundle.AssignedRole {
			role = &bundle.Policies[i]
			break
		}
	}
	if role == nil {
		return smokeDesktopRoleObservation{}
	}
	if !smokeDesktopRoleTargetMatches(event) {
		return smokeDesktopRoleObservation{}
	}
	if event.RoleBudget != nil && event.RoleBudget.ReasonCode == "role_quota_unavailable" &&
		validateSmokeRoleBudgetEvidence(event, bundle) == nil {
		return smokeDesktopRoleObservation{active: true, marker: role.Name, verdict: "block"}
	}
	verdictForMode := func(mode string) (string, bool) {
		switch mode {
		case "block", "":
			return "block", event.StatusCode == http.StatusForbidden
		case "monitor":
			return "would_block", event.StatusCode == http.StatusOK
		case "shadow":
			return "observe", event.StatusCode == http.StatusOK
		default:
			return "", false
		}
	}
	if len(role.ModelsAllow) > 0 && smokeConversationPath(event.Path) {
		allowed := false
		for _, pattern := range role.ModelsAllow {
			if smokeModelMatches(pattern, event.Model) {
				allowed = true
				break
			}
		}
		// Current clients describe the denial; older clients used the role name.
		// Both are accepted only after reconstructing the same signed decision.
		if !allowed && (event.Detection == role.Name ||
			event.Detection == "Model denied: no applicable policy role allows this model") {
			if verdict, valid := verdictForMode(role.Mode); valid {
				return smokeDesktopRoleObservation{active: true, marker: role.Name, verdict: verdict}
			}
		}
	}
	if role.PIIPolicy == "block" {
		// The managed SSN detector runs before the legacy role PII control. Its
		// signed structured outcome is retained by v2 telemetry even though the
		// later role marker is currently projected out, so it is the bounded,
		// non-secret proof that makes the role observation derivable.
		for _, outcome := range event.RuleOutcomes {
			if outcome.RuleID == "R-EN-PII-001" {
				if verdict, valid := verdictForMode(role.Mode); valid {
					return smokeDesktopRoleObservation{active: true, marker: role.Name, verdict: verdict}
				}
			}
		}
	}
	if role.RPM > 0 && event.StatusCode == http.StatusTooManyRequests {
		if smokeRPMDetectionMatches(event.Detection, role.Name, role.RPM) {
			return smokeDesktopRoleObservation{active: true, marker: role.Name, verdict: "block"}
		}
	}
	if role.TokensDay > 0 && event.StatusCode == http.StatusTooManyRequests {
		if smokeTokenBudgetDetectionMatches(event.Detection, role.Name, role.TokensDay) {
			return smokeDesktopRoleObservation{active: true, marker: role.Name, verdict: "block"}
		}
	}
	return smokeDesktopRoleObservation{}
}

func smokeDesktopRoleTargetMatches(event smokeUsageEvent) bool {
	return event.Host == "claude.ai" && event.Provider == "Claude" && event.Path == "/v1/messages" &&
		strings.TrimSpace(event.Model) != ""
}

func smokeSignedSSNRoleObservationRequired(event smokeUsageEvent, bundle smokePolicyBundle) bool {
	for _, outcome := range event.RuleOutcomes {
		if outcome.RuleID != "R-EN-PII-001" {
			continue
		}
		for _, role := range bundle.Policies {
			if role.Name == bundle.AssignedRole && role.PIIPolicy == "block" {
				return true
			}
		}
	}
	return false
}

func smokeCanonicalPositiveInteger(raw string, maximum int64) (int64, bool) {
	if raw == "" || maximum < 1 {
		return 0, false
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || value < 1 || value > maximum || strconv.FormatInt(value, 10) != raw {
		return 0, false
	}
	return value, true
}

func smokeRPMDetectionMatches(detection, roleName string, rpm int) bool {
	if rpm < 1 {
		return false
	}
	requestSuffix := ""
	if rpm != 1 {
		requestSuffix = "s"
	}
	prefix := fmt.Sprintf("Role %q allows %d AI generation request%s per minute; retry in ", roleName, rpm, requestSuffix)
	if !strings.HasPrefix(detection, prefix) {
		return false
	}
	remainder := strings.TrimPrefix(detection, prefix)
	unit := ""
	switch {
	case strings.HasSuffix(remainder, " seconds"):
		unit = "seconds"
		remainder = strings.TrimSuffix(remainder, " seconds")
	case strings.HasSuffix(remainder, " second"):
		unit = "second"
		remainder = strings.TrimSuffix(remainder, " second")
	default:
		return false
	}
	maximumRetrySeconds := int64((60 + rpm - 1) / rpm)
	seconds, ok := smokeCanonicalPositiveInteger(remainder, maximumRetrySeconds)
	if !ok || (seconds == 1) != (unit == "second") {
		return false
	}
	return true
}

func smokeTokenBudgetDetectionMatches(detection, roleName string, remaining int) bool {
	if remaining < 1 {
		return false
	}
	tokenSuffix := "s"
	if remaining == 1 {
		tokenSuffix = ""
	}
	prefix := fmt.Sprintf(
		"Role %q has %d daily token%s remaining, but this request can use up to ",
		roleName, remaining, tokenSuffix,
	)
	const suffix = "; reduce the request token limit or wait until 00:00 UTC"
	if !strings.HasPrefix(detection, prefix) || !strings.HasSuffix(detection, suffix) {
		return false
	}
	rawRequested := strings.TrimSuffix(strings.TrimPrefix(detection, prefix), suffix)
	requested, ok := smokeCanonicalPositiveInteger(rawRequested, smokeMaxQuotaEvidenceTokens)
	return ok && requested > int64(remaining)
}

func smokeModelMatches(pattern, model string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	model = strings.ToLower(strings.TrimSpace(model))
	if pattern == "" || model == "" {
		return false
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(model, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == model
}

func smokeConversationPath(path string) bool {
	path = strings.ToLower(strings.TrimSpace(path))
	if cut := strings.IndexAny(path, "?#"); cut >= 0 {
		path = path[:cut]
	}
	path = strings.TrimSuffix(path, "/")
	for _, suffix := range []string{"/messages", "/chat/completions", "/completions", "/completion", "/responses", "/conversation", "/generate", ":generatecontent", ":streamgeneratecontent"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func (g *smokeGateway) findIssuedSmokeDesktopPolicyBundleByEvidence(
	appID, tenantID, deviceID, policyVersion, bundleVersion string,
	proof *smokeEvidenceProof,
) (smokePolicyBundle, bool) {
	if proof == nil {
		return smokePolicyBundle{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	issued := g.desktopIssuedBundles[smokeDesktopDeviceKey(appID, deviceID)]
	for index := len(issued) - 1; index >= 0; index-- {
		bundle := issued[index]
		if g.desktopDevices[smokeDesktopDeviceKey(appID, deviceID)] == tenantID &&
			bundle.PolicyVersion == policyVersion && bundle.BundleVersion == bundleVersion &&
			bundle.EvidenceProof != nil && *bundle.EvidenceProof == *proof {
			return bundle, true
		}
	}
	return smokePolicyBundle{}, false
}

func (g *smokeGateway) handleExtensionUsage(
	w http.ResponseWriter,
	r *http.Request,
	event smokeUsageEvent,
	tenantID string,
) {
	if !validSmokeDeviceID(event.DeviceID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_usage"})
		return
	}
	credential, ok := g.authenticatedExtensionCredential(r, event.AppID, event.DeviceID)
	if !ok || credential.TenantID != tenantID {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	payload, ok := findSmokeSensorBundleByEvidence(
		credential.AppID, credential.TenantID, credential.DeviceID,
		event.PolicyVersion, event.BundleVersion, event.EvidenceProof,
	)
	if !ok {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "code": "invalid_policy_evidence"})
		return
	}
	bundle := smokePolicyBundle{
		PolicyVersion: payload.PolicyVersion, BundleVersion: payload.BundleVersion,
		AssignedRole: payload.AssignedRole, ApplicationPolicy: payload.ApplicationPolicy,
		ManagedRulePackVersion: payload.ManagedRulePackVersion, ManagedRules: payload.ManagedRules,
		CustomRules: payload.CustomRules, EvidenceProof: payload.EvidenceProof,
	}
	if err := validateSmokeUsageEvidenceForSource(event, bundle, "", smokeExtensionUsageSource); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "code": "invalid_rule_evidence"})
		return
	}
	event = sanitizedSmokeUsageEvent(event)
	g.mu.Lock()
	current := g.extensionDevices[smokeExtensionDeviceKey(credential.AppID, credential.DeviceID)]
	if current == nil || current.AccessToken != credential.AccessToken {
		g.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	g.usageEvents = append(g.usageEvents, event)
	current.UsageEvents++
	g.extensionCounters.UsageEventsAccepted++
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "request_id": event.RequestID})
}

func sanitizedSmokeUsageEvent(event smokeUsageEvent) smokeUsageEvent {
	event.MatchedRules = append([]string(nil), event.MatchedRules...)
	event.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
	event.UserPrompt = ""
	event.AIResponse = ""
	event.RequestBody = ""
	event.ResponseBody = ""
	event.RedactionCategories = append([]string(nil), event.RedactionCategories...)
	if event.RoleBudget != nil {
		budget := *event.RoleBudget
		event.RoleBudget = &budget
	}
	if event.EvidenceProof != nil {
		proof := *event.EvidenceProof
		event.EvidenceProof = &proof
	}
	return event
}

func findSmokeSensorBundleByEvidence(
	appID, tenantID, deviceID, policyVersion, bundleVersion string,
	proof *smokeEvidenceProof,
) (smokeSensorBundlePayload, bool) {
	if proof == nil {
		return smokeSensorBundlePayload{}, false
	}
	for _, phase := range smokeSensorPolicyPhases {
		payload, _, _, err := newSmokeSensorBundle(appID, tenantID, deviceID, phase)
		if err == nil && payload.PolicyVersion == policyVersion && payload.BundleVersion == bundleVersion &&
			payload.EvidenceProof != nil && *payload.EvidenceProof == *proof {
			return payload, true
		}
	}
	return smokeSensorBundlePayload{}, false
}

func (g *smokeGateway) handleSensorEvents(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var request smokeSensorEventsRequest
	if err := decodeSmokeJSONReader(io.LimitReader(r.Body, (1<<20)+1), &request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_sensor_batch"})
		return
	}
	if request.SchemaVersion != smokeSensorEventSchemaVersion || len(request.Events) == 0 ||
		len(request.Events) > smokeMaxSensorEventBatch {
		g.rejectSmokeSensorBatch(w, len(request.Events))
		return
	}
	credential, ok := g.authenticatedExtensionCredential(r, "", "")
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}

	prepared := make([]smokeSensorEvent, len(request.Events))
	digests := make([][sha256.Size]byte, len(request.Events))
	seenIDs := make(map[string]bool, len(request.Events))
	for index, event := range request.Events {
		validated, err := validateSmokeSensorEvent(event, credential)
		if err != nil || seenIDs[validated.ID] {
			g.rejectSmokeSensorBatch(w, len(request.Events))
			return
		}
		seenIDs[validated.ID] = true
		prepared[index] = validated
		encoded, err := json.Marshal(validated)
		if err != nil {
			g.rejectSmokeSensorBatch(w, len(request.Events))
			return
		}
		digests[index] = sha256.Sum256(encoded)
	}

	g.mu.Lock()
	current := g.extensionDevices[smokeExtensionDeviceKey(credential.AppID, credential.DeviceID)]
	if current == nil || current.AccessToken != credential.AccessToken {
		g.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	for index, event := range prepared {
		if prior, exists := g.sensorEventDigests[event.ID]; exists && prior != digests[index] {
			g.extensionCounters.EventBatchesRejected++
			g.mu.Unlock()
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"schema_version": smokeSensorEventSchemaVersion,
				"accepted":       0, "rejected": len(request.Events),
			})
			return
		}
	}
	for index, event := range prepared {
		if _, exists := g.sensorEventDigests[event.ID]; exists {
			continue
		}
		g.sensorEventDigests[event.ID] = digests[index]
		g.sensorEvents = append(g.sensorEvents, event)
	}
	current.SensorBatches++
	current.SensorEvents += len(request.Events)
	g.extensionCounters.EventBatchesAccepted++
	g.extensionCounters.SensorEventsAccepted += len(request.Events)
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"schema_version": smokeSensorEventSchemaVersion,
		"accepted":       len(request.Events), "rejected": 0,
	})
}

func (g *smokeGateway) rejectSmokeSensorBatch(w http.ResponseWriter, eventCount int) {
	if eventCount < 0 {
		eventCount = 0
	}
	g.mu.Lock()
	g.extensionCounters.EventBatchesRejected++
	g.mu.Unlock()
	writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
		"schema_version": smokeSensorEventSchemaVersion,
		"accepted":       0, "rejected": eventCount,
	})
}

func validateSmokeSensorEvent(
	event smokeSensorEvent,
	credential smokeExtensionCredential,
) (smokeSensorEvent, error) {
	event.ID = strings.TrimSpace(event.ID)
	parsedID, err := uuid.Parse(event.ID)
	if err != nil || parsedID == uuid.Nil || parsedID.String() != event.ID {
		return smokeSensorEvent{}, errors.New("invalid sensor event id")
	}
	if event.Tenant != credential.TenantID || event.DeviceID != credential.DeviceID {
		return smokeSensorEvent{}, errors.New("sensor event identity mismatch")
	}
	normalizedDomain, err := applicationpolicy.NormalizeHost(event.Domain)
	if err != nil || normalizedDomain != event.Domain {
		return smokeSensorEvent{}, errors.New("invalid sensor event domain")
	}
	if len(event.Timestamp) == 0 || len(event.Timestamp) > 64 {
		return smokeSensorEvent{}, errors.New("invalid sensor timestamp")
	}
	parsedTimestamp, err := time.Parse(time.RFC3339Nano, event.Timestamp)
	if err != nil {
		return smokeSensorEvent{}, errors.New("invalid sensor timestamp")
	}
	event.Timestamp = parsedTimestamp.UTC().Format(time.RFC3339Nano)
	if len([]rune(event.Model)) > 128 || len([]rune(event.Role)) > 128 || len([]rune(event.UserEmail)) > 320 ||
		hasSmokeControl(event.Model) || hasSmokeControl(event.Role) || hasSmokeControl(event.UserEmail) {
		return smokeSensorEvent{}, errors.New("invalid sensor metadata")
	}
	if event.Role != "" && event.Role != "release-smoke" {
		return smokeSensorEvent{}, errors.New("invalid sensor role")
	}
	if len(event.RuleIDs) > 64 {
		return smokeSensorEvent{}, errors.New("too many sensor rule ids")
	}
	seenRuleIDs := make(map[string]bool, len(event.RuleIDs))
	for _, ruleID := range event.RuleIDs {
		if strings.TrimSpace(ruleID) != ruleID || ruleID == "" || len([]rune(ruleID)) > 128 ||
			hasSmokeControl(ruleID) || seenRuleIDs[ruleID] {
			return smokeSensorEvent{}, errors.New("invalid sensor rule ids")
		}
		seenRuleIDs[ruleID] = true
	}
	if err := validateSmokeSensorActivityContext(event); err != nil {
		return smokeSensorEvent{}, err
	}

	switch event.Type {
	case "discovery":
		if event.Verdict != "allow" || len(event.RuleIDs) != 0 || len(event.RuleOutcomes) != 0 ||
			smokeSensorEventHasEvidence(event) {
			return smokeSensorEvent{}, errors.New("invalid discovery event")
		}
	case "allow", "block":
		payload, ok := findSmokeSensorBundleByEvidence(
			credential.AppID, credential.TenantID, credential.DeviceID,
			event.PolicyVersion, event.BundleVersion, event.EvidenceProof,
		)
		if !ok {
			return smokeSensorEvent{}, errors.New("invalid sensor policy evidence")
		}
		if event.ApplicationPolicyVersion != payload.ApplicationPolicy.Version {
			return smokeSensorEvent{}, errors.New("invalid sensor application policy version")
		}
		decision, err := applicationpolicy.Evaluate(payload.ApplicationPolicy, event.Domain)
		if err != nil || event.ApplicationID != decision.ServiceID || event.ApplicationIntent != decision.Intent ||
			event.ApplicationDisposition != decision.Disposition || event.ApplicationReason != decision.ReasonCode {
			return smokeSensorEvent{}, errors.New("invalid sensor application evidence")
		}
		if err := validateSmokeSensorRuleEvidence(event.RuleIDs, event.RuleOutcomes, payload); err != nil {
			return smokeSensorEvent{}, err
		}
		expectedType := "allow"
		if decision.Disposition == applicationpolicy.DispositionBlock ||
			(len(event.RuleOutcomes) > 0 && event.RuleOutcomes[0].EffectiveAction == "block") {
			expectedType = "block"
		}
		if event.Type != expectedType || event.Verdict != expectedType {
			return smokeSensorEvent{}, errors.New("sensor verdict contradicts signed precedence")
		}
	default:
		return smokeSensorEvent{}, errors.New("invalid sensor event type")
	}
	event.RuleIDs = append([]string(nil), event.RuleIDs...)
	event.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
	event.UserEmail = ""
	if event.EvidenceProof != nil {
		proof := *event.EvidenceProof
		event.EvidenceProof = &proof
	}
	return event, nil
}

func validateSmokeSensorActivityContext(event smokeSensorEvent) error {
	hasContext := event.Host != "" || event.Path != "" || event.StatusCode != 0 || event.Version != ""
	if event.Type != "block" {
		if hasContext {
			return errors.New("sensor Activity context is only valid for blocked events")
		}
		return nil
	}
	if !hasContext {
		return errors.New("schema v2 blocked sensor event requires complete Activity context")
	}
	normalizedHost, err := applicationpolicy.NormalizeHost(event.Host)
	if err != nil || normalizedHost != event.Host || event.Host != event.Domain {
		return errors.New("sensor Activity host must be canonical and match the event domain")
	}
	if len(event.Path) == 0 || len(event.Path) > 2048 || !strings.HasPrefix(event.Path, "/") ||
		hasSmokeControl(event.Path) || strings.ContainsAny(event.Path, "?#") {
		return errors.New("invalid sensor Activity page path")
	}
	if event.StatusCode != http.StatusForbidden {
		return errors.New("blocked sensor Activity status must be 403")
	}
	if !validSmokeSensorExtensionVersion(event.Version) {
		return errors.New("invalid sensor Activity extension version")
	}
	return nil
}

func validSmokeSensorExtensionVersion(version string) bool {
	if version == "" || len(version) > 64 || hasSmokeControl(version) {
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

func smokeSensorEventHasEvidence(event smokeSensorEvent) bool {
	return event.PolicyVersion != "" || event.BundleVersion != "" || event.ApplicationPolicyVersion != "" ||
		event.ApplicationID != "" || event.ApplicationIntent != "" || event.ApplicationDisposition != "" ||
		event.ApplicationReason != "" || event.EvidenceProof != nil
}

func validateSmokeSensorRuleEvidence(
	ruleIDs []string,
	outcomes []smokeUsageRuleOutcome,
	payload smokeSensorBundlePayload,
) error {
	type expectedRule struct {
		version    string
		configured string
		effective  string
		priority   int
	}
	expected := make(map[string]expectedRule, len(payload.ManagedRules)+len(payload.CustomRules))
	for _, rule := range payload.ManagedRules {
		if rule.Status == "active" {
			expected[rule.ID] = expectedRule{
				rule.Version, rule.ConfiguredAction, rule.EffectiveAction, rule.Priority,
			}
		}
	}
	for _, rule := range payload.CustomRules {
		expected[rule.ID] = expectedRule{
			fmt.Sprintf("%d", rule.Version), rule.ConfiguredAction, rule.EffectiveAction, rule.Priority,
		}
	}
	if len(ruleIDs) != len(outcomes) {
		return errors.New("sensor rule ids and outcomes differ")
	}
	previousPriority := 0
	previousEffective := ""
	previousRuleID := ""
	for index, outcome := range outcomes {
		rule, ok := expected[outcome.RuleID]
		if !ok || ruleIDs[index] != outcome.RuleID || rule.priority <= 0 {
			return errors.New("sensor rule outcome identity is invalid")
		}
		if index > 0 && (rule.priority < previousPriority ||
			(rule.priority == previousPriority && rule.effective == "block" && previousEffective != "block") ||
			(rule.priority == previousPriority && rule.effective == previousEffective && outcome.RuleID < previousRuleID)) {
			return errors.New("sensor rule outcomes are not in signed precedence order")
		}
		if outcome.RuleVersion != rule.version || outcome.ConfiguredAction != rule.configured ||
			outcome.EffectiveAction != rule.effective || outcome.Outcome != rule.effective ||
			outcome.OverrideApplied != (rule.configured != rule.effective) {
			return errors.New("sensor rule outcome contradicts signed controls")
		}
		previousPriority = rule.priority
		previousEffective = rule.effective
		previousRuleID = outcome.RuleID
	}
	return nil
}

func hasSmokeControl(value string) bool {
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return true
		}
	}
	return false
}

func smokeDesktopUsageSource() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "linux", "windows":
		return runtime.GOOS
	default:
		return ""
	}
}

func (g *smokeGateway) handlePolicyBundle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("schema_version") != "2" {
		writeJSON(w, http.StatusNotAcceptable, map[string]any{
			"ok": false, "code": "unsupported_policy_bundle_schema",
			"supported_schema_versions": []int{policyBundleSchemaVersion},
		})
		return
	}
	capabilities, capabilityPresent := r.URL.Query()["capability"]
	priorityAdmin := false
	if capabilityPresent {
		priorityAdmin = len(capabilities) == 1 && capabilities[0] == policyCapabilityPriorityAdminV1
	}
	if capabilityPresent && !priorityAdmin {
		writeJSON(w, http.StatusNotAcceptable, map[string]any{
			"ok": false, "code": "unsupported_client_policy_capability",
			"supported_capabilities": []string{policyCapabilityPriorityAdminV1},
		})
		return
	}
	rawAppID := r.URL.Query().Get("app_id")
	appID := strings.TrimSpace(rawAppID)
	if appID != rawAppID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_app_id"})
		return
	}
	tenantID, ok := smokeScenarioTenant(appID)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "unknown_app_id"})
		return
	}
	rawDeviceID := r.URL.Query().Get("device_id")
	deviceID := strings.TrimSpace(rawDeviceID)
	if deviceID != rawDeviceID || !validSmokeDeviceID(deviceID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_device_id"})
		return
	}
	if !g.authenticatedDesktopCredential(r, appID, tenantID, deviceID) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	// A release upgrade deliberately restarts this stateless QA smoke gateway
	// while the installed client retains its enrollment. An authenticated bundle
	// sync re-establishes only that exact app/device in the new in-memory process.
	// Production enrollment state is persistent and does not use this mechanism.
	g.recordDesktopEnrollment(appID, tenantID, deviceID)

	phase := smokeDesktopDefaultPhase
	if priorityAdmin {
		g.mu.Lock()
		if configured := g.desktopPolicyPhases[smokeDesktopDeviceKey(appID, deviceID)]; configured != "" {
			phase = configured
		}
		g.mu.Unlock()
	}
	g.mu.Lock()
	windowsTrafficMode := g.windowsTrafficMode
	trafficExclusionStage := g.trafficExclusionStage
	macOSTrafficMode := g.macOSTrafficMode
	macOSExclusionStage := g.macOSExclusionStage
	g.mu.Unlock()
	bundle, err := newSmokePolicyBundlePhaseForClientWithDesktopTrafficRouting(
		tenantID, deviceID, priorityAdmin, phase, g.expectedVersion,
		windowsTrafficMode, trafficExclusionStage, macOSTrafficMode, macOSExclusionStage,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "code": "policy_bundle_failed"})
		return
	}
	g.recordIssuedSmokeDesktopPolicyBundle(appID, tenantID, deviceID, bundle)
	w.Header().Set("ETag", `"`+bundle.BundleVersion+`"`)
	writeJSON(w, http.StatusOK, bundle)
}

// recordIssuedSmokeDesktopPolicyBundle retains a bounded, per-device history of
// exact bundles that crossed the authenticated desktop policy endpoint. Usage
// can arrive asynchronously after a later phase activates, but evidence for a
// phase that was merely constructible (and never issued) must not be accepted.
func (g *smokeGateway) recordIssuedSmokeDesktopPolicyBundle(
	appID, tenantID, deviceID string,
	bundle smokePolicyBundle,
) {
	if bundle.EvidenceProof == nil {
		return
	}
	key := smokeDesktopDeviceKey(appID, deviceID)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.desktopDevices[key] != tenantID {
		return
	}
	issued := g.desktopIssuedBundles[key]
	for _, existing := range issued {
		if existing.PolicyVersion == bundle.PolicyVersion && existing.BundleVersion == bundle.BundleVersion &&
			existing.EvidenceProof != nil && *existing.EvidenceProof == *bundle.EvidenceProof {
			return
		}
	}
	proof := *bundle.EvidenceProof
	bundle.EvidenceProof = &proof
	issued = append(issued, bundle)
	if len(issued) > smokeMaxDesktopIssuedBundles {
		issued = append([]smokePolicyBundle(nil), issued[len(issued)-smokeMaxDesktopIssuedBundles:]...)
	}
	g.desktopIssuedBundles[key] = issued
}

func (g *smokeGateway) handleSensorBundle(w http.ResponseWriter, r *http.Request) {
	rawAppID := r.URL.Query().Get("app_id")
	appID := strings.TrimSpace(rawAppID)
	if appID != rawAppID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_app_id"})
		return
	}
	if _, ok := smokeScenarioTenant(appID); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "unknown_app_id"})
		return
	}
	credential, ok := g.authenticatedExtensionCredential(r, appID, "")
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	payload, envelope, etag, err := newSmokeSensorBundle(
		credential.AppID, credential.TenantID, credential.DeviceID, credential.PolicyPhase,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "code": "sensor_bundle_failed"})
		return
	}

	notModified := strings.TrimSpace(r.Header.Get("If-None-Match")) == etag
	g.mu.Lock()
	current := g.extensionDevices[smokeExtensionDeviceKey(credential.AppID, credential.DeviceID)]
	if current == nil || current.AccessToken != credential.AccessToken || current.PolicyPhase != credential.PolicyPhase {
		g.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	current.BundleRequests++
	g.extensionCounters.BundleRequests++
	if notModified {
		current.BundleNotModified++
		g.extensionCounters.BundleNotModified++
	}
	g.mu.Unlock()

	w.Header().Set("ETag", etag)
	if notModified {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_ = payload // retained here to make the signed identity explicit at the route boundary
	writeJSON(w, http.StatusOK, envelope)
}

func newSmokeSensorBundle(appID, tenantID, deviceID, phase string) (smokeSensorBundlePayload, smokeSignedSensorBundle, string, error) {
	payload, err := newSmokeSensorBundlePayload(appID, phase)
	if err != nil {
		return smokeSensorBundlePayload{}, smokeSignedSensorBundle{}, "", err
	}
	versionSeed, err := json.Marshal(payload)
	if err != nil {
		return smokeSensorBundlePayload{}, smokeSignedSensorBundle{}, "", err
	}
	versionHash := sha256.Sum256(versionSeed)
	payload.Version = hex.EncodeToString(versionHash[:])[:16]
	payload.BundleVersion = "sb_" + hex.EncodeToString(versionHash[:16])
	proofPayload, err := encodeSmokeEvidenceProofPayload(
		tenantID, deviceID, "sb", payload.PolicyVersion, payload.BundleVersion,
	)
	if err != nil {
		return smokeSensorBundlePayload{}, smokeSignedSensorBundle{}, "", err
	}
	payload.EvidenceProof = &smokeEvidenceProof{
		Version: "1", KeyID: smokePolicyKeyID,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(smokePolicySigningKey, proofPayload)),
	}
	signedPayload, err := json.Marshal(payload)
	if err != nil {
		return smokeSensorBundlePayload{}, smokeSignedSensorBundle{}, "", err
	}
	payloadHash := sha256.Sum256(signedPayload)
	etagSeed := append(append([]byte(smokePolicyKeyID), 0), payloadHash[:]...)
	etagHash := sha256.Sum256(etagSeed)
	etag := `"` + hex.EncodeToString(etagHash[:]) + `"`
	legacyRules := base64.StdEncoding.EncodeToString([]byte("rules:\n  - id: R-EN-PI-000\n    pattern: '.+'\n    severity: critical\n    action: block\n"))
	envelope := smokeSignedSensorBundle{
		AppID: payload.AppID, Version: payload.Version, KeyID: smokePolicyKeyID,
		SignedPayload: base64.StdEncoding.EncodeToString(signedPayload),
		Signature:     base64.StdEncoding.EncodeToString(ed25519.Sign(smokePolicySigningKey, payloadHash[:])),
		Rules:         legacyRules,
	}
	return payload, envelope, etag, nil
}

func newSmokeSensorBundlePayload(appID, phase string) (smokeSensorBundlePayload, error) {
	policyVersion, ok := smokeSensorPolicyVersion(phase)
	if !ok {
		return smokeSensorBundlePayload{}, errors.New("unsupported smoke sensor policy phase")
	}
	mode := applicationpolicy.ModeMonitor
	intent := applicationpolicy.IntentInherit
	switch phase {
	case "denylist":
		mode = applicationpolicy.ModeDenylist
		intent = applicationpolicy.IntentBlock
	case "allowlist":
		mode = applicationpolicy.ModeAllowlist
		intent = applicationpolicy.IntentAllow
	}
	services := []applicationpolicy.Service{{
		ID: "claude", Domain: "claude.ai", Intent: intent,
	}}
	serviceJSON, err := json.Marshal(services)
	if err != nil {
		return smokeSensorBundlePayload{}, err
	}
	serviceHash := sha256.Sum256(serviceJSON)
	applicationSnapshot, err := applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version: policyVersion + ".apps_" + hex.EncodeToString(serviceHash[:6]),
		Mode:    mode, Services: services,
	})
	if err != nil {
		return smokeSensorBundlePayload{}, err
	}

	ruleSet := builtin.MustLoad()
	compiled := smokeSensorCompiledRuleSet{
		Regex:  make([]smokeSensorRegexRule, 0, len(ruleSet.Rules)),
		Combos: make([]smokeSensorComboRule, 0, len(ruleSet.Combos)),
	}
	managed := make([]smokeManagedRule, 0, len(ruleSet.Rules)+len(ruleSet.Combos))
	appendManaged := func(id, pattern string, all []string, severity rules.Severity, failClosed bool) {
		action := "monitor"
		if failClosed || severity >= rules.SevHigh {
			action = "block"
		}
		control := smokeManagedRule{
			ID: id, Version: ruleSet.Version, Status: "active",
			ConfiguredAction: action, EffectiveAction: action,
			OverrideLocked: false, Priority: rules.DefaultPriority(severity),
		}
		if phase == "rule-controls" {
			switch id {
			case "R-EN-PI-001":
				control.Status = "disabled"
			case "R-EN-PI-002":
				control.ConfiguredAction = "monitor"
				control.EffectiveAction = "block"
				control.Priority = 12
			case "R-EN-PI-003":
				control.ConfiguredAction = "monitor"
				control.EffectiveAction = "monitor"
				control.Priority = 10
			}
		}
		managed = append(managed, control)
		if pattern != "" {
			compiled.Regex = append(compiled.Regex, smokeSensorRegexRule{
				ID: id, Pattern: pattern, Severity: smokeSensorSeverity(severity), Action: "flag",
			})
			return
		}
		compiled.Combos = append(compiled.Combos, smokeSensorComboRule{
			ID: id, All: append([]string(nil), all...), Severity: smokeSensorSeverity(severity), Action: "flag",
		})
	}
	for _, rule := range ruleSet.Rules {
		appendManaged(rule.ID, rule.Pattern, nil, rule.Severity, rule.FailClosed)
	}
	for _, combo := range ruleSet.Combos {
		appendManaged(combo.ID, "", combo.All, combo.Severity, combo.FailClosed)
	}

	confusables := make(map[string]string)
	for source, replacement := range normalizer.Confusables() {
		confusables[string(source)] = replacement
	}
	payload := smokeSensorBundlePayload{
		AppID: appID, PolicyVersion: policyVersion, AssignedRole: "release-smoke",
		Rules: base64.StdEncoding.EncodeToString(builtin.RawYAML()), CompiledRules: compiled,
		Roles:             []smokeSensorRole{{Name: "release-smoke", Sensitive: false}},
		Adapters:          smokeSensorAdapters{AIDomains: []string{"claude.ai"}},
		Normalizer:        smokeSensorNormalizer{Lowercase: true, Confusables: confusables},
		ApplicationPolicy: applicationSnapshot, ManagedRulePackVersion: ruleSet.Version,
		ManagedRules: managed, CustomRules: smokeSensorCustomRules(phase),
	}
	return payload, nil
}

func smokeSensorPolicyVersion(phase string) (string, bool) {
	for index, candidate := range smokeSensorPolicyPhases {
		if phase == candidate {
			digest := sha256.Sum256([]byte("WCF release smoke sensor policy phase v1\x00" + phase))
			return fmt.Sprintf("pv_%d_%s", index+1, hex.EncodeToString(digest[:8])), true
		}
	}
	return "", false
}

func smokeSensorSeverity(severity rules.Severity) string {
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

func smokeSensorCustomRules(phase string) []smokeCustomRule {
	conditions := func(applications, roles, dataTypes, keywords []string) smokeRuleConditions {
		if applications == nil {
			applications = []string{}
		}
		if roles == nil {
			roles = []string{}
		}
		if dataTypes == nil {
			dataTypes = []string{}
		}
		if keywords == nil {
			keywords = []string{}
		}
		return smokeRuleConditions{Applications: applications, Roles: roles, DataTypes: dataTypes, Keywords: keywords}
	}
	empty := conditions(nil, nil, nil, nil)
	blockPriority, monitorPriority := 10, 20
	if phase == "rule-controls" {
		monitorPriority = 5
	}
	return []smokeCustomRule{
		{
			ID: "release-smoke-block", Version: 1, Status: "active",
			ConfiguredAction: "block", EffectiveAction: "block", Priority: blockPriority,
			Conditions: conditions(nil, nil, nil, []string{"wcf-release-smoke-block"}), Exceptions: empty,
		},
		{
			ID: "release-smoke-monitor", Version: 1, Status: "active",
			ConfiguredAction: "monitor", EffectiveAction: "monitor", Priority: monitorPriority,
			Conditions: conditions(nil, nil, nil, []string{"wcf-release-smoke-monitor"}), Exceptions: empty,
		},
		{
			ID: "release-smoke-application", Version: 1, Status: "active",
			ConfiguredAction: "block", EffectiveAction: "block", Priority: 10,
			Conditions: conditions([]string{"claude"}, nil, nil, []string{"wcf-release-smoke-application"}), Exceptions: empty,
		},
		{
			ID: "release-smoke-role", Version: 1, Status: "active",
			ConfiguredAction: "block", EffectiveAction: "block", Priority: 10,
			Conditions: conditions(nil, []string{"release-smoke"}, nil, []string{"wcf-release-smoke-role"}), Exceptions: empty,
		},
		{
			ID: "release-smoke-data", Version: 1, Status: "active",
			ConfiguredAction: "block", EffectiveAction: "block", Priority: 10,
			Conditions: conditions(nil, nil, []string{"api_key"}, []string{"wcf-release-smoke-data"}), Exceptions: empty,
		},
		{
			ID: "release-smoke-exception", Version: 1, Status: "active",
			ConfiguredAction: "block", EffectiveAction: "block", Priority: 10,
			Conditions: conditions(nil, nil, nil, []string{"wcf-release-smoke-exception"}),
			Exceptions: conditions(nil, nil, nil, []string{"approved-smoke-exception"}),
		},
		{
			// The sensor uses the same compact local priority fixture as the
			// desktop smoke. Production v2 priority 5/20/50 remains a separate
			// evidence contract and is never inferred from this 5/10/20 probe.
			ID: "release-smoke-priority-override", Version: 2, Status: "active",
			ConfiguredAction: "monitor", EffectiveAction: "block", Priority: 5,
			Conditions: conditions(nil, nil, nil, []string{"wcf-release-smoke-priority-override"}),
			Exceptions: empty,
		},
	}
}

func (g *smokeGateway) handlePolicyPhase(w http.ResponseWriter, r *http.Request) {
	if !requestFromNumericLoopback(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "code": "loopback_required"})
		return
	}
	defer r.Body.Close()
	var request smokePolicyPhaseRequest
	if err := decodeSmokeJSONReader(io.LimitReader(r.Body, 16<<10), &request); err != nil ||
		!validSmokeDeviceID(request.DeviceID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_policy_phase"})
		return
	}
	if request.AppID != strings.TrimSpace(request.AppID) || request.Phase != strings.TrimSpace(request.Phase) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_policy_phase"})
		return
	}
	if _, ok := smokeSensorPolicyVersion(request.Phase); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_policy_phase"})
		return
	}
	credential, ok := g.authenticatedExtensionCredential(r, request.AppID, request.DeviceID)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	payload, _, _, err := newSmokeSensorBundle(credential.AppID, credential.TenantID, credential.DeviceID, request.Phase)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "code": "sensor_bundle_failed"})
		return
	}
	g.mu.Lock()
	current := g.extensionDevices[smokeExtensionDeviceKey(credential.AppID, credential.DeviceID)]
	if current == nil || current.AccessToken != credential.AccessToken {
		g.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	current.PolicyPhase = request.Phase
	g.extensionCounters.PolicyPhaseChanges++
	record := smokePolicyPhaseRecord{
		AppID: current.AppID, TenantID: current.TenantID, DeviceID: current.DeviceID,
		Phase: request.Phase, PolicyVersion: payload.PolicyVersion, BundleVersion: payload.BundleVersion,
	}
	g.extensionPolicyPhases = append(g.extensionPolicyPhases, record)
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "phase": request.Phase,
		"policy_version": payload.PolicyVersion, "bundle_version": payload.BundleVersion,
	})
}

func (g *smokeGateway) handleDesktopPolicyPhase(w http.ResponseWriter, r *http.Request) {
	if !requestFromNumericLoopback(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "code": "loopback_required"})
		return
	}
	defer r.Body.Close()
	var request smokePolicyPhaseRequest
	if err := decodeSmokeJSONReader(io.LimitReader(r.Body, 16<<10), &request); err != nil ||
		!validSmokeDeviceID(request.DeviceID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_policy_phase"})
		return
	}
	if request.AppID != strings.TrimSpace(request.AppID) || request.Phase != strings.TrimSpace(request.Phase) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_policy_phase"})
		return
	}
	if _, ok := smokeDesktopPolicyVersion(request.Phase); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_policy_phase"})
		return
	}
	tenantID, ok := smokeScenarioTenant(request.AppID)
	if !ok || !g.authenticatedDesktopCredential(r, request.AppID, tenantID, request.DeviceID) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	deviceKey := smokeDesktopDeviceKey(request.AppID, request.DeviceID)
	g.mu.Lock()
	enrolledTenant := g.desktopDevices[deviceKey]
	windowsTrafficMode := g.windowsTrafficMode
	trafficExclusionStage := g.trafficExclusionStage
	macOSTrafficMode := g.macOSTrafficMode
	macOSExclusionStage := g.macOSExclusionStage
	g.mu.Unlock()
	if enrolledTenant != tenantID {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	bundle, err := newSmokePolicyBundlePhaseForClientWithDesktopTrafficRouting(
		tenantID, request.DeviceID, true, request.Phase, "",
		windowsTrafficMode, trafficExclusionStage, macOSTrafficMode, macOSExclusionStage,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "code": "policy_bundle_failed"})
		return
	}
	g.mu.Lock()
	if g.desktopDevices[deviceKey] != tenantID {
		g.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "client_unauthorized"})
		return
	}
	g.desktopPolicyPhases[deviceKey] = request.Phase
	g.desktopPhaseRecords = append(g.desktopPhaseRecords, smokePolicyPhaseRecord{
		AppID: request.AppID, TenantID: tenantID, DeviceID: request.DeviceID,
		Phase: request.Phase, PolicyVersion: bundle.PolicyVersion, BundleVersion: bundle.BundleVersion,
	})
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "phase": request.Phase,
		"policy_version": bundle.PolicyVersion, "bundle_version": bundle.BundleVersion,
	})
}

func requestFromNumericLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (g *smokeGateway) writeJWKS(w http.ResponseWriter) {
	publicKey := smokePolicySigningKey.Public().(ed25519.PublicKey)
	writeJSON(w, http.StatusOK, smokeJWKSet{Keys: []smokeJWK{{
		KeyType: "OKP",
		Curve:   "Ed25519",
		Alg:     "EdDSA",
		Use:     "sig",
		KeyID:   smokePolicyKeyID,
		X:       base64.RawURLEncoding.EncodeToString(publicKey),
	}}})
}

func smokeScenarioTenant(appID string) (string, bool) {
	switch appID {
	case "smoke-new-app":
		return "tenant-new", true
	case "smoke-existing-app":
		return "tenant-existing", true
	case "smoke-retry-app":
		return "tenant-retry", true
	case "smoke-mismatch-app":
		return "tenant-mismatch-original", true
	default:
		return "", false
	}
}

func smokeDesktopDeviceKey(appID, deviceID string) string {
	return appID + "\x00" + deviceID
}

func newSmokePolicyBundle(tenantID, deviceID string) (smokePolicyBundle, error) {
	return newSmokePolicyBundleVariant(tenantID, deviceID, true)
}

func newSmokePolicyBundleVariant(tenantID, deviceID string, priorityAdmin bool) (smokePolicyBundle, error) {
	return newSmokePolicyBundlePhase(tenantID, deviceID, priorityAdmin, smokeDesktopDefaultPhase)
}

func newSmokePolicyBundlePhase(tenantID, deviceID string, priorityAdmin bool, phase string) (smokePolicyBundle, error) {
	return newSmokePolicyBundlePhaseForClient(tenantID, deviceID, priorityAdmin, phase, "")
}

// smokeClientUsesCurrentNoPriorityPack identifies the shipped clients that
// embed the current managed pack but predate explicit priority capability
// negotiation. Unknown no-capability clients deliberately retain the older
// frozen v1.0.14 response rather than guessing at a wire identity.
func smokeClientUsesCurrentNoPriorityPack(clientVersion string) bool {
	switch strings.TrimSpace(clientVersion) {
	case "1.0.15", "1.0.16", "1.0.17":
		return true
	default:
		return false
	}
}

func newSmokePolicyBundlePhaseForClient(
	tenantID, deviceID string,
	priorityAdmin bool,
	phase, clientVersion string,
) (smokePolicyBundle, error) {
	return newSmokePolicyBundlePhaseForClientWithWindowsTrafficExclusions(
		tenantID, deviceID, priorityAdmin, phase, clientVersion, "",
	)
}

func newSmokePolicyBundlePhaseForClientWithWindowsTrafficExclusions(
	tenantID, deviceID string,
	priorityAdmin bool,
	phase, clientVersion, trafficExclusionStage string,
) (smokePolicyBundle, error) {
	return newSmokePolicyBundlePhaseForClientWithWindowsTrafficRouting(
		tenantID, deviceID, priorityAdmin, phase, clientVersion,
		"all_plus_exclusions", trafficExclusionStage,
	)
}

func newSmokePolicyBundlePhaseForClientWithWindowsTrafficRouting(
	tenantID, deviceID string,
	priorityAdmin bool,
	phase, clientVersion, windowsTrafficMode, trafficExclusionStage string,
) (smokePolicyBundle, error) {
	return newSmokePolicyBundlePhaseForClientWithDesktopTrafficRouting(
		tenantID, deviceID, priorityAdmin, phase, clientVersion,
		windowsTrafficMode, trafficExclusionStage, "", "",
	)
}

func newSmokePolicyBundlePhaseForClientWithDesktopTrafficRouting(
	tenantID, deviceID string,
	priorityAdmin bool,
	phase, clientVersion, windowsTrafficMode, windowsExclusionStage,
	macOSTrafficMode, macOSExclusionStage string,
) (smokePolicyBundle, error) {
	policyVersion, ok := smokeDesktopPolicyVersion(phase)
	if !ok || (!priorityAdmin && phase != smokeDesktopDefaultPhase) {
		return smokePolicyBundle{}, errors.New("unsupported smoke desktop policy phase")
	}
	mode := applicationpolicy.ModeMonitor
	intent := applicationpolicy.IntentInherit
	switch phase {
	case "denylist":
		mode = applicationpolicy.ModeDenylist
		intent = applicationpolicy.IntentBlock
	case "allowlist":
		mode = applicationpolicy.ModeAllowlist
		intent = applicationpolicy.IntentAllow
	case "role-model-block", "role-model-monitor", "role-pii-block", "role-pii-monitor",
		"role-rpm", "role-token-budget", "routing-ai-only", "routing-all", "routing-all-plus-exclusions":
		// Role and routing controls must not inherit monitor-only's full-domain
		// PAC coverage. Denylist+inherit leaves the listed Claude fixture allowed
		// and unknown sites outside application-policy coverage, so traffic_modes
		// is the only variable widening the routing scope.
		mode = applicationpolicy.ModeDenylist
	}
	services := []applicationpolicy.Service{{
		ID: "claude", Domain: "claude.ai", Intent: intent,
	}}
	serviceJSON, err := json.Marshal(services)
	if err != nil {
		return smokePolicyBundle{}, err
	}
	serviceHash := sha256.Sum256(serviceJSON)
	applicationVersion := policyVersion + ".apps_" + hex.EncodeToString(serviceHash[:6])

	ruleSet := builtin.MustLoad()
	legacySafetyFloor := !priorityAdmin && !smokeClientUsesCurrentNoPriorityPack(clientVersion)
	if legacySafetyFloor {
		// No-capability requests are made by the shipped v1.0.14 binary,
		// which rejects any managed pack other than its exact embedded pack.
		ruleSet = legacyv1014.MustLoad()
	}
	managed := make([]smokeManagedRule, 0, len(ruleSet.Rules)+len(ruleSet.Combos))
	appendRule := func(id string, severity rules.Severity, failClosed bool) {
		action := "monitor"
		if failClosed || severity >= rules.SevHigh {
			action = "block"
		}
		priority := 0
		if priorityAdmin {
			priority = rules.DefaultPriority(severity)
		}
		control := smokeManagedRule{
			ID: id, Version: ruleSet.Version, Status: "active",
			ConfiguredAction: action, EffectiveAction: action,
			OverrideLocked: legacySafetyFloor && failClosed, Priority: priority,
		}
		// Governed PII outcomes take precedence over the legacy role PII flag.
		// The blocking phase must therefore sign an actual managed SSN block;
		// the monitoring phase retains the default managed Monitor outcome.
		if priorityAdmin && phase == "role-pii-block" && id == "R-EN-PII-001" {
			control.ConfiguredAction = "block"
			control.EffectiveAction = "block"
		}
		if priorityAdmin && phase == "rule-controls" {
			switch id {
			case "R-EN-PI-001":
				control.Status = "disabled"
			case "R-EN-PI-002":
				control.ConfiguredAction = "monitor"
				control.EffectiveAction = "block"
				control.Priority = 12
			case "R-EN-PI-003":
				control.ConfiguredAction = "monitor"
				control.EffectiveAction = "monitor"
				control.Priority = 10
			}
		}
		managed = append(managed, control)
	}
	for _, rule := range ruleSet.Rules {
		appendRule(rule.ID, rule.Severity, rule.FailClosed)
	}
	for _, combo := range ruleSet.Combos {
		appendRule(combo.ID, combo.Severity, combo.FailClosed)
	}

	priority := func(value int) int {
		if priorityAdmin {
			return value
		}
		return 0
	}
	customMonitorPriority := 20
	if phase == "rule-controls" {
		customMonitorPriority = 5
	}
	role := smokeClientRole{
		Name: "release-smoke", ToolsAllow: []string{}, ToolsDeny: []string{},
		ScopesAllow: []string{}, ScopesDeny: []string{}, TopicsDeny: []string{},
		// Empty model grants deny all conversation models. Keep ordinary rule,
		// PII, quota and routing probes independent of model denial; the two
		// dedicated model phases below replace this exact fixture-only grant.
		ModelsAllow: []string{"claude-wcf-linux-smoke", "claude-wcf-macos-smoke", "claude-wcf-linux-allowed", "claude-smoke", "gemini-2.5-flash"},
		PIIPolicy:   "log", Mode: "monitor",
	}
	var trafficModes map[string]string
	var trafficExclusions map[string][]smokeTrafficExclusion
	switch phase {
	case "role-model-block":
		role.ModelsAllow = []string{"claude-wcf-linux-allowed"}
		role.Mode = "block"
	case "role-model-monitor":
		role.ModelsAllow = []string{"claude-wcf-linux-allowed"}
	case "role-pii-block":
		role.PIIPolicy = "block"
		role.Mode = "block"
	case "role-pii-monitor":
		role.PIIPolicy = "block"
	case "role-rpm":
		role.RPM = 1
	case "role-token-budget":
		role.TokensDay = 16
	case "routing-ai-only":
		trafficModes = map[string]string{"linux": "ai_only"}
	case "routing-all":
		trafficModes = map[string]string{"linux": "all"}
	case "routing-all-plus-exclusions":
		trafficModes = map[string]string{"linux": "all_plus_exclusions"}
		trafficExclusions = map[string][]smokeTrafficExclusion{
			"linux": {{Type: "host", Value: "excluded-ai.test"}},
		}
	}
	applyDesktopTrafficRouting := func(platform, displayName, hostExclusion, mode, exclusionStage string) error {
		if mode == "" {
			return nil
		}
		if mode != "ai_only" && mode != "all" && mode != "all_plus_exclusions" {
			return fmt.Errorf("unsupported %s traffic mode %q", displayName, mode)
		}
		if trafficModes == nil {
			trafficModes = make(map[string]string)
		}
		trafficModes[platform] = mode
		if mode != "all_plus_exclusions" || exclusionStage == "" {
			return nil
		}
		if trafficExclusions == nil {
			trafficExclusions = make(map[string][]smokeTrafficExclusion)
		}
		switch exclusionStage {
		case "initial":
			trafficExclusions[platform] = []smokeTrafficExclusion{
				{Type: "host", Value: hostExclusion},
				{Type: "path", Value: "/internal"},
				{Type: "contains", Value: "direct-token"},
				{Type: "regex", Value: `^https://secure\.[^/]+/private`},
			}
		case "replacement":
			trafficExclusions[platform] = []smokeTrafficExclusion{{Type: "path", Value: "/replacement"}}
			if platform == "macos" {
				// CFNetwork sanitizes the URL before PAC evaluation. Exercise a
				// native host rotation separately from full-URL interpreter cases.
				trafficExclusions[platform] = append(trafficExclusions[platform],
					smokeTrafficExclusion{Type: "host", Value: "unlisted-ai.test"})
			}
		case "removed":
			// Keep the broad routing mode while removing every test carve-out so
			// the installed client must refresh its PAC without a process restart.
		default:
			return fmt.Errorf("unsupported %s traffic exclusion smoke stage %q", displayName, exclusionStage)
		}
		if platform == "macos" {
			// Preserve the operator's active OpenAI session during the long native
			// journey. These fixture-only exclusions remain across replacement and
			// removal of the four test carve-outs, and are asserted independently.
			trafficExclusions[platform] = append(
				trafficExclusions[platform], smokeMacOSOperatorSafetyExclusions...,
			)
		}
		return nil
	}
	if err := applyDesktopTrafficRouting("windows", "Windows", "example.com", windowsTrafficMode, windowsExclusionStage); err != nil {
		return smokePolicyBundle{}, err
	}
	if err := applyDesktopTrafficRouting("macos", "macOS", "excluded-ai.test", macOSTrafficMode, macOSExclusionStage); err != nil {
		return smokePolicyBundle{}, err
	}
	bundle := smokePolicyBundle{
		SchemaVersion: policyBundleSchemaVersion,
		PolicyVersion: policyVersion,
		AssignedRole:  "release-smoke",
		Policies:      []smokeClientRole{role},
		ApplicationPolicy: applicationpolicy.Snapshot{
			Version: applicationVersion, Mode: mode, Services: services,
		},
		ManagedRulePackVersion: ruleSet.Version,
		ManagedRules:           managed,
		TrafficModes:           trafficModes,
		TrafficExclusions:      trafficExclusions,
		CustomRules: []smokeCustomRule{
			{
				ID: "release-smoke-block", Version: 1, Status: "active",
				ConfiguredAction: "block", EffectiveAction: "block", Priority: priority(10),
				Conditions: smokeRuleConditions{Keywords: []string{"wcf-release-smoke-block"}},
			},
			{
				ID: "release-smoke-monitor", Version: 1, Status: "active",
				ConfiguredAction: "monitor", EffectiveAction: "monitor", Priority: priority(customMonitorPriority),
				Conditions: smokeRuleConditions{Keywords: []string{"wcf-release-smoke-monitor"}},
			},
			{
				ID: "release-smoke-application", Version: 1, Status: "active",
				ConfiguredAction: "block", EffectiveAction: "block", Priority: priority(10),
				Conditions: smokeRuleConditions{
					Applications: []string{"claude"}, Keywords: []string{"wcf-release-smoke-application"},
				},
			},
			{
				ID: "release-smoke-role", Version: 1, Status: "active",
				ConfiguredAction: "block", EffectiveAction: "block", Priority: priority(10),
				Conditions: smokeRuleConditions{
					Roles: []string{"release-smoke"}, Keywords: []string{"wcf-release-smoke-role"},
				},
			},
			{
				ID: "release-smoke-data", Version: 1, Status: "active",
				ConfiguredAction: "block", EffectiveAction: "block", Priority: priority(10),
				Conditions: smokeRuleConditions{
					DataTypes: []string{"api_key"}, Keywords: []string{"wcf-release-smoke-data"},
				},
			},
			{
				ID: "release-smoke-exception", Version: 1, Status: "active",
				ConfiguredAction: "block", EffectiveAction: "block", Priority: priority(10),
				Conditions: smokeRuleConditions{Keywords: []string{"wcf-release-smoke-exception"}},
				Exceptions: smokeRuleConditions{Keywords: []string{"approved-smoke-exception"}},
			},
			{
				// This native QA fixture deliberately uses the compact local 5/10/20
				// precedence vector. It does not replace the production v2 5/20/50
				// descriptor contract, which is qualified independently.
				ID: "release-smoke-priority-override", Version: 2, Status: "active",
				ConfiguredAction: "monitor", EffectiveAction: "block", Priority: priority(5),
				Conditions: smokeRuleConditions{Keywords: []string{"wcf-release-smoke-priority-override"}},
			},
		},
	}
	bundle.BundleVersion, err = computeSmokePolicyBundleVersion(bundle)
	if err != nil {
		return smokePolicyBundle{}, err
	}
	payload, err := encodeSmokeEvidenceProofPayload(tenantID, deviceID, "pb", bundle.PolicyVersion, bundle.BundleVersion)
	if err != nil {
		return smokePolicyBundle{}, err
	}
	bundle.EvidenceProof = &smokeEvidenceProof{
		Version: "1", KeyID: smokePolicyKeyID,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(smokePolicySigningKey, payload)),
	}
	return bundle, nil
}

func smokeDesktopPolicyVersion(phase string) (string, bool) {
	if phase == smokeDesktopDefaultPhase {
		return smokePolicyVersion, true
	}
	for _, candidate := range smokeDesktopPolicyPhases() {
		if phase == candidate {
			digest := sha256.Sum256([]byte("WCF release smoke desktop policy phase v1\x00" + phase))
			return smokePolicyVersion + "." + phase + "_" + hex.EncodeToString(digest[:8]), true
		}
	}
	return "", false
}

func computeSmokePolicyBundleVersion(bundle smokePolicyBundle) (string, error) {
	bundle.BundleVersion = ""
	bundle.EvidenceProof = nil
	raw, err := json.Marshal(bundle)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(raw)
	return "pb_" + hex.EncodeToString(hash[:16]), nil
}

func encodeSmokeEvidenceProofPayload(tenantID, deviceID, surface, policyVersion, bundleVersion string) ([]byte, error) {
	if tenantID == "" || deviceID == "" || (surface != "pb" && surface != "sb") ||
		policyVersion == "" || bundleVersion == "" {
		return nil, errors.New("policy proof tuple is incomplete")
	}
	values := []string{tenantID, deviceID, surface, policyVersion, bundleVersion}
	total := len(smokeEvidenceProofDomain)
	for _, value := range values {
		if len(value) > 1<<16 {
			return nil, errors.New("policy proof tuple field is too long")
		}
		total += 4 + len(value)
	}
	payload := make([]byte, 0, total)
	payload = append(payload, smokeEvidenceProofDomain...)
	var length [4]byte
	for _, value := range values {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	return payload, nil
}

func (g *smokeGateway) handleEnrollment(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	if err != nil || len(raw) == 0 || len(raw) > 64<<10 {
		correlationID := enrollmentCorrelationID(r)
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "invalid enrollment request", correlationID)
		return
	}
	var discriminator struct {
		SchemaVersion *int `json:"schema_version"`
	}
	if json.Unmarshal(raw, &discriminator) != nil {
		correlationID := enrollmentCorrelationID(r)
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "invalid enrollment request", correlationID)
		return
	}
	if discriminator.SchemaVersion == nil {
		g.handleExtensionEnrollment(w, r, raw)
		return
	}
	g.handleDesktopEnrollment(w, r, raw)
}

func enrollmentCorrelationID(r *http.Request) string {
	correlationID := strings.TrimSpace(r.Header.Get("X-Correlation-ID"))
	if parsed, err := uuid.Parse(correlationID); err == nil && parsed != uuid.Nil {
		return parsed.String()
	}
	return uuid.NewString()
}

func (g *smokeGateway) handleDesktopEnrollment(w http.ResponseWriter, r *http.Request, raw []byte) {
	correlationID := strings.TrimSpace(r.Header.Get("X-Correlation-ID"))
	if parsed, err := uuid.Parse(correlationID); err != nil || parsed == uuid.Nil {
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "a valid correlation ID is required", uuid.NewString())
		return
	}
	var request enrollmentRequest
	if err := decodeSmokeJSON(raw, &request); err != nil {
		writeEnrollmentError(w, http.StatusBadRequest, "invalid_request", "invalid enrollment request", correlationID)
		return
	}
	if request.SchemaVersion != enrollmentSchemaVersion || strings.TrimSpace(request.ClientVersion) == "" ||
		strings.TrimSpace(request.ClientBuild) == "" || strings.TrimSpace(request.DeviceID) == "" || len(request.Device) == 0 {
		writeEnrollmentError(w, http.StatusBadRequest, "unsupported_client_version", "unsupported enrollment schema or client build", correlationID)
		return
	}
	if g.expectedVersion != "" && request.ClientVersion != g.expectedVersion {
		writeEnrollmentError(w, http.StatusBadRequest, "unsupported_client_version", "unexpected client version", correlationID)
		return
	}
	if g.expectedBuild != "" && request.ClientBuild != g.expectedBuild {
		writeEnrollmentError(w, http.StatusBadRequest, "unsupported_client_version", "unexpected client build", correlationID)
		return
	}

	state := g.record(request)
	switch request.AppID {
	case "smoke-new-app":
		g.recordDesktopEnrollment(request.AppID, "tenant-new", request.DeviceID)
		g.writeDesktopEnrollmentSuccess(w, request.AppID, "tenant-new", request.DeviceID, correlationID)
	case "smoke-existing-app":
		g.recordDesktopEnrollment(request.AppID, "tenant-existing", request.DeviceID)
		g.writeDesktopEnrollmentSuccess(w, request.AppID, "tenant-existing", request.DeviceID, correlationID)
	case "smoke-retry-app":
		if state.Attempts == 1 {
			writeEnrollmentError(w, http.StatusServiceUnavailable, "enrollment_unavailable", "enrollment service unavailable", correlationID)
			return
		}
		g.recordDesktopEnrollment(request.AppID, "tenant-retry", request.DeviceID)
		g.writeDesktopEnrollmentSuccess(w, request.AppID, "tenant-retry", request.DeviceID, correlationID)
	case "smoke-expired-app":
		writeEnrollmentError(w, http.StatusGone, "expired_invitation", "enrollment credential has expired", correlationID)
	case "smoke-mismatch-app":
		if request.ExpectedTenant == "" {
			g.recordDesktopEnrollment(request.AppID, "tenant-mismatch-original", request.DeviceID)
			g.writeDesktopEnrollmentSuccess(w, request.AppID, "tenant-mismatch-original", request.DeviceID, correlationID)
			return
		}
		writeEnrollmentError(w, http.StatusConflict, "tenant_mismatch", "app_id belongs to a different tenant", correlationID)
	default:
		writeEnrollmentError(w, http.StatusUnauthorized, "unknown_app_id", "invalid app_id", correlationID)
	}
}

func (g *smokeGateway) recordDesktopEnrollment(appID, tenantID, deviceID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := smokeDesktopDeviceKey(appID, deviceID)
	g.desktopDevices[key] = tenantID
	credential := g.desktopCredentials[key]
	if credential == nil {
		credential = &smokeDesktopCredential{
			AppID: appID, TenantID: tenantID, DeviceID: deviceID, Generation: 1,
		}
		credential.AccessToken = smokeDesktopAccessToken(*credential)
		credential.RefreshToken = smokeDesktopRefreshToken(*credential)
		g.desktopCredentials[key] = credential
	}
	if _, exists := g.desktopPolicyPhases[key]; !exists {
		g.desktopPolicyPhases[key] = smokeDesktopDefaultPhase
	}
}

func (g *smokeGateway) handleExtensionEnrollment(w http.ResponseWriter, r *http.Request, raw []byte) {
	var request extensionEnrollmentRequest
	if err := decodeSmokeJSON(raw, &request); err != nil || !validSmokeDeviceID(request.DeviceID) || len(request.Device) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_request", "error": "invalid extension enrollment request"})
		return
	}
	var device extensionDeviceMetadata
	if err := decodeSmokeJSON(request.Device, &device); err != nil || device.Hostname != "browser-extension" ||
		device.Username != "browser@example.test" || strings.TrimSpace(device.OS) == "" ||
		len(device.OS) > 1024 || hasSmokeControl(device.OS) || strings.TrimSpace(device.OSVersion) == "" ||
		len(device.OSVersion) > 4096 || hasSmokeControl(device.OSVersion) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_device", "error": "invalid extension device metadata"})
		return
	}
	if request.AppID != strings.TrimSpace(request.AppID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_app_id", "error": "invalid app_id"})
		return
	}
	tenantID, ok := smokeScenarioTenant(request.AppID)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "unknown_app_id", "error": "invalid app_id"})
		return
	}

	g.mu.Lock()
	key := smokeExtensionDeviceKey(request.AppID, request.DeviceID)
	credential := g.extensionDevices[key]
	if credential == nil {
		credential = &smokeExtensionCredential{
			AppID: request.AppID, TenantID: tenantID, DeviceID: request.DeviceID,
			PolicyPhase: smokeSensorDefaultPhase,
		}
		g.extensionDevices[key] = credential
	}
	credential.Generation++
	credential.EnrollmentCount++
	credential.AccessToken = smokeExtensionAccessToken(*credential)
	credential.RefreshToken = smokeExtensionRefreshToken(*credential)
	g.extensionCounters.Enrollments++
	record := smokeExtensionLifecycleRecord{
		AppID: credential.AppID, TenantID: credential.TenantID,
		DeviceID: credential.DeviceID, Generation: credential.Generation,
	}
	g.extensionEnrollments = append(g.extensionEnrollments, record)
	accessToken := credential.AccessToken
	refreshToken := credential.RefreshToken
	g.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": tenantID, "auth_token": accessToken,
		"refresh_token": refreshToken, "email": "device:release-smoke-extension",
	})
}

func (g *smokeGateway) handleRefresh(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var request smokeRefreshRequest
	if err := decodeSmokeJSONReader(io.LimitReader(r.Body, 16<<10), &request); err != nil ||
		!validSmokeDeviceID(request.DeviceID) || strings.TrimSpace(request.RefreshToken) == "" || len(request.RefreshToken) > 512 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_refresh", "error": "invalid refresh request"})
		return
	}
	if request.AppID != strings.TrimSpace(request.AppID) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "code": "invalid_refresh", "error": "invalid refresh request"})
		return
	}
	g.mu.Lock()
	desktopCredential := g.desktopCredentials[smokeDesktopDeviceKey(request.AppID, request.DeviceID)]
	if desktopCredential != nil {
		if desktopCredential.RefreshToken != request.RefreshToken {
			g.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "invalid_refresh", "error": "invalid refresh token"})
			return
		}
		desktopCredential.Generation++
		desktopCredential.RefreshCount++
		desktopCredential.AccessExpired = false
		desktopCredential.AccessToken = smokeDesktopAccessToken(*desktopCredential)
		desktopCredential.RefreshToken = smokeDesktopRefreshToken(*desktopCredential)
		g.desktopRefreshes = append(g.desktopRefreshes, smokeDesktopLifecycleRecord{
			AppID: desktopCredential.AppID, TenantID: desktopCredential.TenantID,
			DeviceID: desktopCredential.DeviceID, Generation: desktopCredential.Generation,
		})
		accessToken := desktopCredential.AccessToken
		refreshToken := desktopCredential.RefreshToken
		g.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"auth_token": accessToken, "refresh_token": refreshToken,
			"email": "device:release-smoke",
		})
		return
	}
	credential := g.extensionDevices[smokeExtensionDeviceKey(request.AppID, request.DeviceID)]
	if credential == nil || credential.RefreshToken != request.RefreshToken {
		g.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "code": "invalid_refresh", "error": "invalid refresh token"})
		return
	}
	credential.Generation++
	credential.RefreshCount++
	credential.AccessToken = smokeExtensionAccessToken(*credential)
	credential.RefreshToken = smokeExtensionRefreshToken(*credential)
	g.extensionCounters.Refreshes++
	record := smokeExtensionLifecycleRecord{
		AppID: credential.AppID, TenantID: credential.TenantID,
		DeviceID: credential.DeviceID, Generation: credential.Generation,
	}
	g.extensionRefreshes = append(g.extensionRefreshes, record)
	accessToken := credential.AccessToken
	refreshToken := credential.RefreshToken
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_token": accessToken, "refresh_token": refreshToken,
		"email": "device:release-smoke-extension",
	})
}

func decodeSmokeJSON(raw []byte, value any) error {
	return decodeSmokeJSONReader(strings.NewReader(string(raw)), value)
}

func decodeSmokeJSONReader(reader io.Reader, value any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain exactly one JSON value")
	}
	return nil
}

func validSmokeDeviceID(deviceID string) bool {
	if deviceID != strings.TrimSpace(deviceID) || len(deviceID) < 8 || len(deviceID) > 128 {
		return false
	}
	for index, char := range deviceID {
		if (char >= 'A' && char <= 'Z') || (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') ||
			(index > 0 && strings.ContainsRune("._:-", char)) {
			continue
		}
		return false
	}
	return true
}

func smokeExtensionDeviceKey(appID, deviceID string) string {
	return appID + "\x00" + deviceID
}

func smokeDesktopAccessToken(credential smokeDesktopCredential) string {
	headerBytes, _ := json.Marshal(map[string]string{
		"alg": "EdDSA", "kid": smokePolicyKeyID, "typ": "JWT",
	})
	header := base64.RawURLEncoding.EncodeToString(headerBytes)
	policyFailOpen := false
	payload, _ := json.Marshal(map[string]any{
		"aud": "aifw://" + credential.TenantID, "device_id": credential.DeviceID,
		"generation": credential.Generation, "iss": "wcf-gateway",
		"policy_fail_open": policyFailOpen, "sub": "device:release-smoke", "token_use": "access",
	})
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	signed := header + "." + encodedPayload
	signature := ed25519.Sign(smokePolicySigningKey, []byte(signed))
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func smokeDesktopRefreshToken(credential smokeDesktopCredential) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf(
		"WCF release smoke desktop refresh v1\x00%s\x00%s\x00%s\x00%d",
		credential.TenantID, credential.AppID, credential.DeviceID, credential.Generation,
	)))
	return "smoke-desktop-refresh." + base64.RawURLEncoding.EncodeToString(digest[:])
}

func (g *smokeGateway) authenticatedDesktopCredential(
	r *http.Request,
	appID string,
	tenantID string,
	deviceID string,
) bool {
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	key := smokeDesktopDeviceKey(appID, deviceID)
	g.mu.Lock()
	defer g.mu.Unlock()
	credential := g.desktopCredentials[key]
	if credential == nil {
		// The native upgrade journey restarts this in-memory fixture while the
		// installed client retains its initial enrollment. Accept only the
		// deterministic generation-one token so the exact device can be
		// re-established by the policy handler; rotated credentials are stateful
		// and therefore cannot be silently reconstructed after a fixture restart.
		generationOne := smokeDesktopCredential{
			AppID: appID, TenantID: tenantID, DeviceID: deviceID, Generation: 1,
		}
		return authorization == "Bearer "+smokeDesktopAccessToken(generationOne) ||
			authorization == "Bearer "+smokeAccessToken(tenantID)
	}
	return credential.AppID == appID && credential.TenantID == tenantID && credential.DeviceID == deviceID &&
		!credential.AccessExpired && (authorization == "Bearer "+credential.AccessToken ||
		authorization == "Bearer "+smokeAccessToken(tenantID))
}

func smokeExtensionAccessToken(credential smokeExtensionCredential) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]any{
		"aud": "aifw://" + credential.TenantID, "device_id": credential.DeviceID,
		"generation": credential.Generation, "sub": "device:release-smoke-extension", "token_use": "access",
	})
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte("WCF release smoke extension access v1\x00" + credential.AppID + "\x00" + header + "." + encodedPayload))
	return header + "." + encodedPayload + "." + base64.RawURLEncoding.EncodeToString(digest[:])
}

func smokeExtensionRefreshToken(credential smokeExtensionCredential) string {
	digest := sha256.Sum256([]byte(fmt.Sprintf(
		"WCF release smoke extension refresh v1\x00%s\x00%s\x00%s\x00%d",
		credential.TenantID, credential.AppID, credential.DeviceID, credential.Generation,
	)))
	return "smoke-ext-refresh." + base64.RawURLEncoding.EncodeToString(digest[:])
}

func (g *smokeGateway) authenticatedExtensionCredential(r *http.Request, appID, deviceID string) (smokeExtensionCredential, bool) {
	authorization := strings.TrimSpace(r.Header.Get("Authorization"))
	g.mu.Lock()
	defer g.mu.Unlock()
	if deviceID != "" {
		credential := g.extensionDevices[smokeExtensionDeviceKey(appID, deviceID)]
		if credential == nil || authorization != "Bearer "+credential.AccessToken {
			return smokeExtensionCredential{}, false
		}
		return *credential, true
	}
	for _, credential := range g.extensionDevices {
		if (appID == "" || credential.AppID == appID) && authorization == "Bearer "+credential.AccessToken {
			return *credential, true
		}
	}
	return smokeExtensionCredential{}, false
}

func (g *smokeGateway) record(request enrollmentRequest) scenarioState {
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.scenarios[request.AppID]
	if state == nil {
		state = &scenarioState{UniqueDevices: make(map[string]bool)}
		g.scenarios[request.AppID] = state
	}
	state.Attempts++
	state.UniqueDevices[request.DeviceID] = true
	state.UniqueDeviceIDs = len(state.UniqueDevices)
	state.SchemaVersions = append(state.SchemaVersions, request.SchemaVersion)
	state.ClientVersions = append(state.ClientVersions, request.ClientVersion)
	state.ClientBuilds = append(state.ClientBuilds, request.ClientBuild)
	state.ExpectedTenants = append(state.ExpectedTenants, request.ExpectedTenant)
	return *state
}

func (g *smokeGateway) writeReport(w http.ResponseWriter) {
	g.mu.Lock()
	keys := make([]string, 0, len(g.scenarios))
	for key := range g.scenarios {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	report := make(map[string]scenarioState, len(keys))
	for _, key := range keys {
		state := *g.scenarios[key]
		state.SchemaVersions = append([]int(nil), state.SchemaVersions...)
		state.ClientVersions = append([]string(nil), state.ClientVersions...)
		state.ClientBuilds = append([]string(nil), state.ClientBuilds...)
		state.ExpectedTenants = append([]string(nil), state.ExpectedTenants...)
		report[key] = state
	}
	usageEvents := make([]smokeUsageEvent, len(g.usageEvents))
	for index := range usageEvents {
		usageEvents[index] = sanitizedSmokeUsageEvent(g.usageEvents[index])
	}
	desktopDeviceKeys := make([]string, 0, len(g.desktopCredentials))
	for key := range g.desktopCredentials {
		desktopDeviceKeys = append(desktopDeviceKeys, key)
	}
	sort.Strings(desktopDeviceKeys)
	desktopDevices := make([]smokeDesktopIdentityReport, 0, len(desktopDeviceKeys))
	for _, key := range desktopDeviceKeys {
		credential := g.desktopCredentials[key]
		desktopDevices = append(desktopDevices, smokeDesktopIdentityReport{
			AppID: credential.AppID, TenantID: credential.TenantID, DeviceID: credential.DeviceID,
			Generation: credential.Generation, AccessExpired: credential.AccessExpired,
			EnrollmentCount: credential.EnrollmentCount, RefreshCount: credential.RefreshCount,
		})
	}
	desktopRefreshes := append([]smokeDesktopLifecycleRecord(nil), g.desktopRefreshes...)
	deviceKeys := make([]string, 0, len(g.extensionDevices))
	for key := range g.extensionDevices {
		deviceKeys = append(deviceKeys, key)
	}
	sort.Strings(deviceKeys)
	extensionDevices := make([]smokeExtensionIdentityReport, 0, len(deviceKeys))
	for _, key := range deviceKeys {
		credential := g.extensionDevices[key]
		extensionDevices = append(extensionDevices, smokeExtensionIdentityReport{
			AppID: credential.AppID, TenantID: credential.TenantID, DeviceID: credential.DeviceID,
			PolicyPhase: credential.PolicyPhase, Generation: credential.Generation,
			EnrollmentCount: credential.EnrollmentCount, RefreshCount: credential.RefreshCount,
			BundleRequests: credential.BundleRequests, BundleNotModified: credential.BundleNotModified,
			SensorBatches: credential.SensorBatches, SensorEvents: credential.SensorEvents,
			UsageEvents: credential.UsageEvents,
		})
	}
	extensionEnrollments := append([]smokeExtensionLifecycleRecord(nil), g.extensionEnrollments...)
	extensionRefreshes := append([]smokeExtensionLifecycleRecord(nil), g.extensionRefreshes...)
	extensionPolicyPhases := append([]smokePolicyPhaseRecord(nil), g.extensionPolicyPhases...)
	desktopPolicyPhases := append([]smokePolicyPhaseRecord(nil), g.desktopPhaseRecords...)
	sensorEvents := make([]smokeSensorEvent, len(g.sensorEvents))
	for index, event := range g.sensorEvents {
		event.RuleIDs = append([]string(nil), event.RuleIDs...)
		event.RuleOutcomes = append([]smokeUsageRuleOutcome(nil), event.RuleOutcomes...)
		if event.EvidenceProof != nil {
			proof := *event.EvidenceProof
			event.EvidenceProof = &proof
		}
		event.UserEmail = ""
		sensorEvents[index] = event
	}
	extensionCounters := g.extensionCounters
	g.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"scenarios": report, "usage_events": usageEvents,
		"desktop_devices":         desktopDevices,
		"desktop_refreshes":       desktopRefreshes,
		"extension_devices":       extensionDevices,
		"extension_enrollments":   extensionEnrollments,
		"extension_refreshes":     extensionRefreshes,
		"extension_policy_phases": extensionPolicyPhases,
		"desktop_policy_phases":   desktopPolicyPhases,
		"sensor_events":           sensorEvents,
		"extension_counters":      extensionCounters,
	})
}

func (g *smokeGateway) writeDesktopEnrollmentSuccess(
	w http.ResponseWriter,
	appID string,
	tenantID string,
	deviceID string,
	correlationID string,
) {
	key := smokeDesktopDeviceKey(appID, deviceID)
	g.mu.Lock()
	credential := g.desktopCredentials[key]
	if credential == nil || credential.TenantID != tenantID {
		g.mu.Unlock()
		writeEnrollmentError(w, http.StatusInternalServerError, "enrollment_state_failed", "enrollment state was not recorded", correlationID)
		return
	}
	credential.EnrollmentCount++
	authToken := credential.AccessToken
	refreshToken := credential.RefreshToken
	g.mu.Unlock()
	w.Header().Set("X-Correlation-ID", correlationID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "schema_version": enrollmentSchemaVersion, "gateway_version": "release-smoke-gateway",
		"supported_schema_versions": []int{enrollmentSchemaVersion}, "correlation_id": correlationID,
		"project_id": tenantID, "auth_token": authToken, "refresh_token": refreshToken,
		"email": "device:release-smoke",
	})
}

func smokeAccessToken(tenantID string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]string{"aud": "aifw://" + tenantID, "sub": "device:release-smoke"})
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c21va2Utc2lnbmF0dXJl"
}

func writeEnrollmentError(w http.ResponseWriter, status int, code, message, correlationID string) {
	w.Header().Set("X-Correlation-ID", correlationID)
	writeJSON(w, status, map[string]any{
		"ok": false, "code": code, "message": message, "error": message, "correlation_id": correlationID,
		"schema_version": enrollmentSchemaVersion, "gateway_version": "release-smoke-gateway",
		"supported_schema_versions": []int{enrollmentSchemaVersion},
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
