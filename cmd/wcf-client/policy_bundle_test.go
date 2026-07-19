package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/rules"
)

func validDesktopPolicyBundle() clientPolicyBundleV2 {
	const version = "pv_test_1"
	bundle := clientPolicyBundleV2{
		SchemaVersion: clientPolicyBundleSchemaVersion,
		PolicyVersion: version,
		AssignedRole:  "analyst",
		Policies:      []ClientRole{{Name: "analyst", Mode: "monitor"}},
		ApplicationPolicy: applicationpolicy.Snapshot{
			Version: version + ".apps_0123456789ab",
			Mode:    applicationpolicy.ModeDenylist,
			Services: []applicationpolicy.Service{
				{ID: "root", Domain: "example.ai", Intent: applicationpolicy.IntentBlock},
				{
					ID: "child", Domain: "allowed.example.ai", Aliases: []string{"api.allowed.example.ai"},
					Dependencies: []applicationpolicy.Dependency{
						{
							Domain: "auth.allowed-vendor.example",
							Capabilities: []applicationpolicy.DependencyCapability{
								applicationpolicy.DependencyMainFrame, applicationpolicy.DependencyScript,
							},
						},
						{
							Domain: "static.allowed-vendor.example",
							Capabilities: []applicationpolicy.DependencyCapability{
								applicationpolicy.DependencyStylesheet, applicationpolicy.DependencyImage,
							},
						},
					},
					Intent: applicationpolicy.IntentInherit,
				},
			},
		},
		ManagedRulePackVersion: desktopManagedRuleSet.Version,
		ManagedRules:           []clientManagedRule{},
		CustomRules:            []clientCustomRule{},
	}
	appendManaged := func(id string, severity rules.Severity, failClosed bool) {
		action := clientRuleMonitor
		if failClosed || severity == rules.SevCritical {
			action = clientRuleBlock
		}
		bundle.ManagedRules = append(bundle.ManagedRules, clientManagedRule{
			ID: id, Version: desktopManagedRuleSet.Version, Status: "active",
			ConfiguredAction: action, EffectiveAction: action, OverrideLocked: failClosed,
		})
	}
	for _, rule := range desktopManagedRuleSet.Rules {
		appendManaged(rule.ID, rule.Severity, rule.FailClosed)
	}
	for _, combo := range desktopManagedRuleSet.Combos {
		appendManaged(combo.ID, combo.Severity, combo.FailClosed)
	}
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	return bundle
}

func TestDesktopPolicyEnforcesSignedApplicationDependencies(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeAllowlist
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	setDesktopServiceIntent(&bundle, "child", applicationpolicy.IntentAllow)
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(validated)

	if verdict := enforcer.EvaluateApplication("cdn.static.allowed-vendor.example"); verdict != nil {
		t.Fatalf("signed dependency should be allowed, got %+v", verdict)
	}
	if applicationID := enforcer.applicationID("cdn.static.allowed-vendor.example"); applicationID != "child" {
		t.Fatalf("dependency application identity = %q, want child", applicationID)
	}
	if verdict := enforcer.EvaluateApplication("api.anthropic.com"); verdict == nil || !verdict.Blocked ||
		verdict.ApplicationID != "" || verdict.ApplicationReason != "application_not_allowlisted" {
		t.Fatalf("unlisted service should remain blocked, got %+v", verdict)
	}

	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeDenylist
	setDesktopServiceIntent(&bundle, "child", applicationpolicy.IntentBlock)
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err = validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer.applyPolicyBundle(validated)
	if verdict := enforcer.EvaluateApplication("auth.allowed-vendor.example"); verdict != nil {
		t.Fatalf("dependency must retain denylist default allow semantics, got %+v", verdict)
	}
	if applicationID := enforcer.applicationID("auth.allowed-vendor.example"); applicationID != "" {
		t.Fatalf("denylist dependency must remain unattributed, got %q", applicationID)
	}
}

func TestDesktopPolicyAppliesClaudeBlockToDedicatedBridgeAlias(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.ApplicationPolicy.Services = append(bundle.ApplicationPolicy.Services, applicationpolicy.Service{
		ID: "claude", Domain: "claude.ai", Aliases: []string{"bridge.claudeusercontent.com"},
		Intent: applicationpolicy.IntentBlock,
	})
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(validated)

	verdict := enforcer.EvaluateApplication("bridge.claudeusercontent.com")
	if verdict == nil || !verdict.Blocked || verdict.ApplicationID != "claude" || verdict.ApplicationReason != "application_denylisted" {
		t.Fatalf("Claude bridge block verdict = %+v", verdict)
	}
	proxy := NewProxy(&Config{}, nil)
	proxy.SetEnforcer(enforcer)
	if !proxy.isAIHost("bridge.claudeusercontent.com") || proxy.providerForHost("bridge.claudeusercontent.com") != "Claude" {
		t.Fatal("Claude bridge was not routed and attributed to Claude")
	}

	setDesktopServiceIntent(&bundle, "claude", applicationpolicy.IntentInherit)
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err = validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	enforcer.applyPolicyBundle(validated)
	if verdict := enforcer.EvaluateApplication("bridge.claudeusercontent.com"); verdict != nil {
		t.Fatalf("Claude bridge remained blocked after Claude was allowed: %+v", verdict)
	}
}

func resealDesktopPolicyBundle(bundle *clientPolicyBundleV2) {
	bundle.ApplicationPolicy, _ = applicationpolicy.Validate(bundle.ApplicationPolicy)
	_ = validateClientRoles(bundle.Policies)
	for i := range bundle.CustomRules {
		_ = validateClientRuleConditions(&bundle.CustomRules[i].Conditions, false)
		_ = validateClientRuleConditions(&bundle.CustomRules[i].Exceptions, true)
	}
	bundle.BundleVersion, _ = computeClientPolicyBundleVersion(*bundle)
}

func setDesktopServiceIntent(bundle *clientPolicyBundleV2, id string, intent applicationpolicy.Intent) {
	for i := range bundle.ApplicationPolicy.Services {
		if bundle.ApplicationPolicy.Services[i].ID == id {
			bundle.ApplicationPolicy.Services[i].Intent = intent
			return
		}
	}
}

func TestLegacyPolicyDecoderAcceptsAssignedRoleAndRejectsUnknownFields(t *testing.T) {
	body, err := decodeLegacyClientPolicies([]byte(`{"policies":[{"name":"analyst","mode":"block"}],"assigned_role":"analyst"}`))
	if err != nil {
		t.Fatalf("assigned_role response rejected: %v", err)
	}
	if body.AssignedRole != "analyst" || len(body.Policies) != 1 {
		t.Fatalf("decoded legacy policy = %+v", body)
	}
	if _, err := decodeLegacyClientPolicies([]byte(`{"policies":[{"name":"analyst"}],"assigned_role":"analyst","unexpected":true}`)); err == nil {
		t.Fatal("unknown legacy policy field was accepted")
	}
}

func TestPolicyBundleTrafficModesRoundTripThroughStrictDecoder(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.TrafficModes = map[string]string{"windows": "all", "macos": "ai_only", "linux": "all_plus_exclusions"}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	// The enforcer decodes the bundle with DisallowUnknownFields; traffic_modes
	// must be a known field so a current client accepts it.
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var got clientPolicyBundleV2
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("strict decoder rejected traffic_modes: %v", err)
	}
	if m := got.trafficModeForOS("windows"); m != "all" {
		t.Fatalf("windows mode = %q, want all", m)
	}
	if m := got.trafficModeForOS("linux"); m != "all_plus_exclusions" {
		t.Fatalf("linux mode = %q, want all_plus_exclusions", m)
	}
	if m := got.trafficModeForOS("macos"); m != "ai_only" {
		t.Fatalf("macos mode = %q, want ai_only", m)
	}
	// Absent field and unknown OS fall back to the safe ai_only default.
	if m := (clientPolicyBundleV2{}).trafficModeForOS("windows"); m != "ai_only" {
		t.Fatalf("absent traffic_modes = %q, want ai_only", m)
	}
	if m := got.trafficModeForOS("bsd"); m != "ai_only" {
		t.Fatalf("unknown OS = %q, want ai_only", m)
	}
}

func TestPolicySyncPrefersV2BundleAndPublishesItAtomically(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/policy-bundle":
			if r.URL.Query().Get("schema_version") != "2" || r.URL.Query().Get("device_id") != "device-123" {
				t.Errorf("bundle query = %s", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(bundle)
		case "/api/org/jwks":
			writeDesktopTestJWKS(w)
		default:
			t.Fatalf("unexpected fallback request %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	cfg := testAuthConfig(t, srv.URL)
	pe := NewPolicyEnforcer(cfg)
	pe.syncOnce()

	status := pe.Status()
	if !status.Ready || status.SyncError != "" || status.PolicyVersion != bundle.PolicyVersion || status.BundleVersion != bundle.BundleVersion {
		t.Fatalf("policy sync status = %+v", status)
	}
	if verdict := pe.EvaluateApplication("tenant.example.ai"); verdict == nil || !verdict.Blocked || verdict.ApplicationID != "root" {
		t.Fatalf("denylist root verdict = %+v", verdict)
	}
	// The longest suffix wins: the child service's inherited denylist state is
	// allowed even though its parent domain carries a block intent.
	if verdict := pe.EvaluateApplication("v1.api.allowed.example.ai"); verdict != nil {
		t.Fatalf("longest-suffix child should be allowed, got %+v", verdict)
	}
}

func TestPolicySyncNeverDowngradesAfterV2Activation(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundleRequests := 0
	legacyRequests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/client/policy-bundle":
			bundleRequests++
			if bundleRequests == 1 {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(bundle)
				return
			}
			http.NotFound(w, r)
		case "/api/client/policies":
			legacyRequests++
			_, _ = w.Write([]byte(`{"policies":[]}`))
		case "/api/org/jwks":
			writeDesktopTestJWKS(w)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pe := NewPolicyEnforcer(testAuthConfig(t, srv.URL))
	pe.syncOnce()
	pe.syncOnce()

	if legacyRequests != 0 {
		t.Fatalf("legacy policy endpoint requests = %d, want 0", legacyRequests)
	}
	if verdict := pe.EvaluateApplication("example.ai"); verdict == nil || !verdict.Blocked {
		t.Fatalf("v2 last-known-good policy was replaced: %+v", verdict)
	}
	if status := pe.Status(); !status.Ready || status.SyncError == "" || status.BundleVersion != bundle.BundleVersion {
		t.Fatalf("sticky v2 status = %+v", status)
	}
}

func TestInvalidV2SyncDoesNotReplaceLastKnownGoodPolicyOrFallback(t *testing.T) {
	good := validDesktopPolicyBundle()
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/api/client/policy-bundle" {
			t.Fatalf("invalid v2 response must not fall back to %s", r.URL.Path)
		}
		bad := good
		bad.PolicyVersion = "pv_tampered"
		_ = json.NewEncoder(w).Encode(bad)
	}))
	defer srv.Close()

	cfg := testAuthConfig(t, srv.URL)
	pe := NewPolicyEnforcer(cfg)
	pe.applyPolicyBundle(good)
	pe.syncOnce()

	if requests != 1 {
		t.Fatalf("requests = %d, want one v2 attempt", requests)
	}
	if got := pe.Status(); !got.Ready || got.PolicyVersion != good.PolicyVersion || got.SyncError == "" {
		t.Fatalf("last-known-good status = %+v", got)
	}
	if verdict := pe.EvaluateApplication("tenant.example.ai"); verdict == nil || !verdict.Blocked {
		t.Fatalf("last-known-good policy was not retained: %+v", verdict)
	}
}

func TestMonitorOnlyApplicationPreservesPreparedIntentAndDynamicPAC(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeMonitor
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)

	verdict := pe.EvaluateApplication("sub.example.ai")
	if verdict == nil || verdict.Blocked || verdict.Mode != "monitor" || verdict.ApplicationIntent != "block" ||
		!strings.Contains(verdict.Label, "prepared intent: block") {
		t.Fatalf("monitor verdict = %+v", verdict)
	}
	var observedVerdict, observedDetection string
	var observedRules []string
	recordObservedPolicy(verdict, &observedVerdict, &observedDetection, &observedRules)
	if observedVerdict != "would_block" {
		t.Fatalf("prepared block telemetry verdict = %q", observedVerdict)
	}
	allowedMonitor := pe.EvaluateApplication("api.allowed.example.ai")
	observedVerdict, observedDetection, observedRules = "", "", nil
	recordObservedPolicy(allowedMonitor, &observedVerdict, &observedDetection, &observedRules)
	if observedVerdict != "observe" {
		t.Fatalf("prepared inherit telemetry verdict = %q", observedVerdict)
	}
	proxy := NewProxy(&Config{ProxyAddr: "127.0.0.1:0"}, nil)
	proxy.SetEnforcer(pe)
	if !proxy.RequiresFullApplicationCoverage() || !proxy.isAIHost("unlisted-ai.example") {
		t.Fatal("Monitor-only routing did not capture an unlisted destination for discovery")
	}
	unknownMonitor := pe.EvaluateApplication("unlisted-ai.example")
	if unknownMonitor == nil || unknownMonitor.Blocked || unknownMonitor.Mode != "monitor" ||
		unknownMonitor.ApplicationID != "" || unknownMonitor.ApplicationReason == "" {
		t.Fatalf("unlisted Monitor-only verdict = %+v", unknownMonitor)
	}
	pac := pacScriptForPolicy(
		"127.0.0.1:8400",
		proxy.PolicyDomains(),
		proxy.InfrastructureDomains(),
		proxy.RequiresFullApplicationCoverage(),
	)
	if !strings.Contains(pac, `host == "example.ai"`) || !strings.Contains(pac, `dnsDomainIs(host, ".example.ai")`) {
		t.Fatalf("dynamic policy domain missing from PAC:\n%s", pac)
	}
	if !strings.Contains(pac, `url.substring(0, 6) == "https:"`) || !strings.Contains(pac, `url.substring(0, 4) == "wss:"`) {
		t.Fatalf("Monitor-only PAC does not capture unknown web destinations:\n%s", pac)
	}
}

func TestRuntimeRulesApplyBlockOverMonitorAndRecordEffectiveActions(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	bundle.CustomRules = []clientCustomRule{
		{
			ID: "custom-monitor", Version: 3, Status: "active",
			ConfiguredAction: clientRuleMonitor, EffectiveAction: clientRuleMonitor,
			Conditions: clientRuleConditions{Applications: []string{"root"}, Roles: []string{"analyst"}, Keywords: []string{"board secret"}},
		},
		{
			ID: "custom-block", Version: 7, Status: "active",
			ConfiguredAction: clientRuleMonitor, EffectiveAction: clientRuleBlock,
			Conditions: clientRuleConditions{Applications: []string{"root"}, DataTypes: []string{"ssn"}},
		},
	}
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)

	verdicts := pe.EvaluateRuntimeRules("chat.example.ai", `{"prompt":"board secret 123-45-6789"}`)
	if len(verdicts) != 3 { // two custom rules plus the starter-pack SSN rule
		t.Fatalf("runtime verdicts = %+v", verdicts)
	}
	if !verdicts[0].Blocked || verdicts[0].Rule != "custom-block" || verdicts[0].ConfiguredAction != "monitor" || verdicts[0].EffectiveAction != "block" {
		t.Fatalf("block precedence/effective action = %+v", verdicts[0])
	}
	var localVerdict, detection, policyVersion string
	var matched []string
	var outcomes []PolicyRuleOutcome
	blocker := recordRuntimeRuleVerdicts(verdicts, &localVerdict, &detection, &matched, &outcomes, &policyVersion)
	if blocker == nil || len(outcomes) != len(verdicts) || policyVersion != bundle.PolicyVersion {
		t.Fatalf("runtime evidence blocker=%+v outcomes=%+v version=%q", blocker, outcomes, policyVersion)
	}
}

func TestApplicationOnlyCustomRuleEvaluatesRequestsWithoutBodies(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	bundle.CustomRules = []clientCustomRule{{
		ID: "application-only", Version: 2, Status: "active",
		ConfiguredAction: clientRuleBlock, EffectiveAction: clientRuleBlock,
		Conditions: clientRuleConditions{Applications: []string{"root"}},
	}}
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)
	verdicts := pe.EvaluateRuntimeRules("api.example.ai", "")
	if len(verdicts) != 1 || !verdicts[0].Blocked || verdicts[0].Rule != "application-only" {
		t.Fatalf("bodyless application-only verdicts = %+v", verdicts)
	}
}

func TestCustomRuleRoleScopeUsesOnlyAssignedDeviceRole(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.AssignedRole = ""
	bundle.Policies = append(bundle.Policies, ClientRole{Name: "finance", Mode: "block"})
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	bundle.CustomRules = []clientCustomRule{{
		ID: "finance-only", Version: 1, Status: "active",
		ConfiguredAction: clientRuleBlock, EffectiveAction: clientRuleBlock,
		Conditions: clientRuleConditions{Roles: []string{"finance"}},
	}}
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)
	if verdicts := pe.EvaluateRuntimeRules("api.example.ai", "ordinary request"); len(verdicts) != 0 {
		t.Fatalf("unassigned device inherited an unrelated role: %+v", verdicts)
	}

	bundle.AssignedRole = "finance"
	resealDesktopPolicyBundle(&bundle)
	validated, err = validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe.applyPolicyBundle(validated)
	if verdicts := pe.EvaluateRuntimeRules("api.example.ai", "ordinary request"); len(verdicts) != 1 || !verdicts[0].Blocked {
		t.Fatalf("assigned finance role did not apply scoped rule: %+v", verdicts)
	}
}

func TestBundleAcceptsWeakenedFormerlyFailClosedRule(t *testing.T) {
	// The tenant may now disable or weaken any managed rule, including former
	// fail-closed detectors (admins have full control). The client must accept
	// whatever active/disabled + monitor/block posture the gateway published.
	bundle := validDesktopPolicyBundle()
	var failClosedID string
	for _, rule := range desktopManagedRuleSet.Rules {
		if rule.FailClosed {
			failClosedID = rule.ID
			break
		}
	}
	for i := range bundle.ManagedRules {
		if bundle.ManagedRules[i].ID == failClosedID {
			bundle.ManagedRules[i].ConfiguredAction = clientRuleMonitor
			bundle.ManagedRules[i].EffectiveAction = clientRuleMonitor
			bundle.ManagedRules[i].OverrideLocked = false
		}
	}
	resealDesktopPolicyBundle(&bundle)
	if _, err := validateClientPolicyBundle(bundle); err != nil {
		t.Fatalf("weakened formerly-fail-closed rule should be accepted, got err = %v", err)
	}
}

func TestBundleRequiresIndependentBundleVersion(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.BundleVersion = ""
	if _, err := validateClientPolicyBundle(bundle); err == nil || !strings.Contains(err.Error(), "bundle_version") {
		t.Fatalf("missing bundle_version error = %v", err)
	}
}

func TestBundleRejectsIncompleteManagedRulePack(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	bundle.ManagedRules = bundle.ManagedRules[:len(bundle.ManagedRules)-1]
	resealDesktopPolicyBundle(&bundle)
	if _, err := validateClientPolicyBundle(bundle); err == nil || !strings.Contains(err.Error(), "expected") {
		t.Fatalf("incomplete managed pack error = %v", err)
	}
}

func TestApplicationBlockStopsHTTPAndCONNECTBeforeUpstream(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)
	proxy := NewProxy(&Config{ProxyAddr: "127.0.0.1:0"}, nil)
	proxy.SetEnforcer(pe)

	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(method, "http://blocked.example.ai/path", nil)
			request.Host = "blocked.example.ai:443"
			proxy.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusForbidden || recorder.Header().Get("X-WCF-Blocked") != "true" {
				t.Fatalf("application block status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
			}
		})
	}
	entries := proxy.RecentRequests(2)
	for _, entry := range entries {
		if entry.ApplicationDisposition != "block" || entry.PolicyVersion != bundle.PolicyVersion || entry.BundleVersion != bundle.BundleVersion || entry.ApplicationID != "root" {
			t.Fatalf("application block evidence = %+v", entry)
		}
	}
}

func TestAllowlistBlocksInventoryInheritHostsAndBoundsUnknownHostScope(t *testing.T) {
	t.Setenv("WCF_DOWNLOAD_BASE_URL", "https://updates.webcook.example/releases")
	bundle := validDesktopPolicyBundle()
	bundle.ApplicationPolicy.Mode = applicationpolicy.ModeAllowlist
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	setDesktopServiceIntent(&bundle, "child", applicationpolicy.IntentAllow)
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)
	proxy := NewProxy(&Config{
		ProxyAddr: "127.0.0.1:0", DashboardAddr: "127.0.0.1:8401",
		GatewayURL: "https://control.webcook.example", TenantURL: "https://policy.webcook.example",
	}, nil)
	proxy.SetEnforcer(pe)

	pac := pacScriptForPolicy(
		"127.0.0.1:8400",
		proxy.PolicyDomains(),
		proxy.InfrastructureDomains(),
		proxy.RequiresFullApplicationCoverage(),
	)
	if !strings.Contains(pac, `host == "example.ai"`) {
		t.Fatalf("inventory host is not captured by PAC:\n%s", pac)
	}
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(method, "http://inventory.example.ai/path", nil)
		request.Host = "inventory.example.ai:443"
		proxy.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("%s inventory inherit status = %d, want 403", method, recorder.Code)
		}
	}
	if verdict := pe.EvaluateApplication("v1.api.allowed.example.ai"); verdict != nil {
		t.Fatalf("explicitly allowlisted inventory service was blocked: %+v", verdict)
	}

	// Allowlist is closed-world: an arbitrary destination that is absent from
	// the tenant inventory must still enter enforcement scope and be blocked.
	const unknown = "zero-day-ai.example"
	if !proxy.isAIHost(unknown) || !strings.Contains(pac, `url.substring(0, 6) == "https:"`) {
		t.Fatalf("unknown host did not enter global Allowlist enforcement scope")
	}
	if verdict := pe.EvaluateApplication(unknown); verdict == nil || !verdict.Blocked {
		t.Fatalf("unknown host verdict = %+v, want block", verdict)
	}
	if !proxy.isAIHost("192.0.2.1") {
		t.Fatal("raw IP destination escaped global Allowlist enforcement scope")
	}
	ipRequest := httptest.NewRequest(http.MethodGet, "http://192.0.2.1/path", nil)
	ipRequest.Host = "192.0.2.1"
	ipResponse := httptest.NewRecorder()
	proxy.ServeHTTP(ipResponse, ipRequest)
	if ipResponse.Code != http.StatusServiceUnavailable || ipResponse.Header().Get("X-WCF-Blocked") != "true" {
		t.Fatalf("raw IP status=%d headers=%v body=%s", ipResponse.Code, ipResponse.Header(), ipResponse.Body.String())
	}
	if !strings.Contains(pac, `host == "localhost"`) {
		t.Fatalf("local dashboard/control-plane bypass is absent from PAC:\n%s", pac)
	}
	for _, infrastructure := range []string{
		"control.webcook.example", "policy.webcook.example", "updates.webcook.example",
	} {
		if !strings.Contains(pac, `host == "`+infrastructure+`"`) || proxy.isAIHost(infrastructure) {
			t.Fatalf("infrastructure host %q is not exempt from global Allowlist", infrastructure)
		}
	}
}

func TestApplicationDecisionRefreshesForLongLivedTunnel(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentAllow)
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)
	proxy := NewProxy(&Config{ProxyAddr: "127.0.0.1:0"}, nil)
	proxy.SetEnforcer(pe)

	if verdict, _ := proxy.currentApplicationDecision("example.ai", true); verdict != nil {
		t.Fatalf("initial decision = %+v, want allow", verdict)
	}
	bundle.PolicyVersion = "pv_2_0123456789abcdef"
	bundle.ApplicationPolicy.Version = bundle.PolicyVersion + ".apps_0123456789ab"
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentBlock)
	resealDesktopPolicyBundle(&bundle)
	validated, err = validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe.applyPolicyBundle(validated)

	verdict, bundleVersion := proxy.currentApplicationDecision("example.ai", true)
	if verdict == nil || !verdict.Blocked || verdict.PolicyVersion != bundle.PolicyVersion || bundleVersion != bundle.BundleVersion {
		t.Fatalf("refreshed decision = %+v bundle=%q", verdict, bundleVersion)
	}
}
