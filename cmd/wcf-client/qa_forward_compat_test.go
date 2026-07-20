package main

import (
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/normalizer"
)

// #4 WCF-POLICY-BUNDLE-STRICT-DECODE: a bundle carrying a field the client does
// not know must decode cleanly (forward-compat) instead of fail-closing the proxy.
func TestPolicyBundleDecodeToleratesUnknownFields(t *testing.T) {
	raw := []byte(`{"schema_version":2,"policy_version":"v1","assigned_role":"analyst",` +
		`"a_future_gateway_field":{"nested":true},"another_new_field":"x"}`)
	var bundle clientPolicyBundleV2
	if err := decodePolicyJSON(raw, &bundle); err != nil {
		t.Fatalf("forward-compat decode rejected an unknown field: %v", err)
	}
	if bundle.SchemaVersion != 2 || bundle.PolicyVersion != "v1" || bundle.AssignedRole != "analyst" {
		t.Fatalf("known fields lost: %+v", bundle)
	}
}

func boolPtr(b bool) *bool { return &b }

// #3 WCF-ENFORCE-NORMALIZE-BLOCKS-CLAUDE: a body larger than the 64 KiB
// normalizer cap must be inspected on its first 64 KiB, not hard-denied.
func TestLargeBodyIsInspectedNotBlocked(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)

	body := `{"prompt":"` + strings.Repeat("benign filler text ", 5000) + `"}` // > 64 KiB, valid UTF-8
	if len(body) <= normalizer.MaxInputBytes {
		t.Fatalf("test body must exceed the %d-byte cap; got %d", normalizer.MaxInputBytes, len(body))
	}
	for _, v := range pe.EvaluateRuntimeRules("chat.example.ai", body) {
		if v.Type == "rule_engine_unavailable" {
			t.Fatalf("large body triggered inspection-unavailable block: %+v", v)
		}
	}
}

// #3: when a body genuinely can't be normalized (invalid UTF-8), the tenant's
// posture decides — fail-open observes (does not block), fail-closed blocks.
func TestNormalizeFailureHonorsFailOpenPosture(t *testing.T) {
	badBody := string([]byte{0xff, 0xfe, 0xff, 0xfe}) // invalid UTF-8 → ErrInvalidUTF8

	run := func(failOpen *bool) *BlockVerdict {
		bundle := validDesktopPolicyBundle()
		setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
		bundle.FailOpen = failOpen
		resealDesktopPolicyBundle(&bundle)
		validated, err := validateClientPolicyBundle(bundle)
		if err != nil {
			t.Fatal(err)
		}
		pe := NewPolicyEnforcer(nil)
		pe.applyPolicyBundle(validated)
		for _, v := range pe.EvaluateRuntimeRules("chat.example.ai", badBody) {
			if v.Type == "rule_engine_unavailable" {
				return v
			}
		}
		return nil
	}

	// Fail open (absent field ⇒ true): observe, not blocked.
	if v := run(nil); v == nil || v.Blocked {
		t.Fatalf("fail-open normalize failure should observe, not block: %+v", v)
	}
	// Fail closed: blocked.
	if v := run(boolPtr(false)); v == nil || !v.Blocked {
		t.Fatalf("fail-closed normalize failure must block: %+v", v)
	}
}

func TestNormalizeFailureFailOpenDoesNotTriggerProxyBlock(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "root", applicationpolicy.IntentInherit)
	bundle.FailOpen = boolPtr(true)
	resealDesktopPolicyBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)

	verdicts := pe.EvaluateRuntimeRules("api.anthropic.com", string([]byte{0xff, 0xfe}))
	var verdict, detection, policyVersion string
	var matchedRules []string
	var outcomes []PolicyRuleOutcome
	blocker := recordRuntimeRuleVerdicts(
		verdicts, &verdict, &detection, &matchedRules, &outcomes, &policyVersion,
	)
	if blocker != nil {
		t.Fatalf("fail-open normalization error reached the proxy block path: %+v", blocker)
	}
	if verdict != "would_block" || detection != "Content inspection unavailable" {
		t.Fatalf("fail-open normalization evidence = verdict %q detection %q", verdict, detection)
	}
}
