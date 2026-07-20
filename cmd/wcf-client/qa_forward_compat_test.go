package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/normalizer"
)

// #4 WCF-POLICY-BUNDLE-STRICT-DECODE: a fully signed bundle carrying a field
// the client does not know must validate and activate its known policy instead
// of fail-closing the proxy. The unknown field remains covered by the gateway's
// bundle hash so forward compatibility does not weaken wire integrity.
func TestPolicyBundleDecodeToleratesUnknownFields(t *testing.T) {
	bundle := validDesktopPolicyBundle()
	setDesktopServiceIntent(&bundle, "child", applicationpolicy.IntentInherit)
	bundle.BundleVersion = ""
	bundle.EvidenceProof = nil
	knownPreimage, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	extension := []byte(`,"a_future_gateway_field":{"nested":true}`)
	preimage := append(append(append([]byte{}, knownPreimage[:len(knownPreimage)-1]...), extension...), '}')
	hash := sha256.Sum256(preimage)
	bundle.BundleVersion = "pb_" + hex.EncodeToString(hash[:16])
	signDesktopTestBundle(&bundle)
	wire, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	proofField := bytes.Index(wire, []byte(`,"evidence_proof":`))
	if proofField < 0 {
		t.Fatal("test bundle has no evidence proof")
	}
	wire = append(append(append([]byte{}, wire[:proofField]...), extension...), wire[proofField:]...)

	validated, err := decodeClientPolicyBundle(wire)
	if err != nil {
		t.Fatalf("forward-compatible signed bundle rejected: %v", err)
	}
	if validated.SchemaVersion != 2 || validated.AssignedRole != "analyst" {
		t.Fatalf("known fields lost: %+v", validated)
	}
	pe := NewPolicyEnforcer(nil)
	pe.applyPolicyBundle(validated)
	if verdict := pe.EvaluateApplication("allowed.example.ai"); verdict != nil {
		t.Fatalf("known policy was not activated: %+v", verdict)
	}

	tampered := bytes.Replace(wire, []byte(`"nested":true`), []byte(`"nested":false`), 1)
	if _, err := decodeClientPolicyBundle(tampered); err == nil || !strings.Contains(err.Error(), "bundle_version") {
		t.Fatalf("tampered unknown field was not rejected: %v", err)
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
