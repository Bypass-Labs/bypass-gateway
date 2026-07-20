package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/detection/normalizer"
	jwtv5 "github.com/golang-jwt/jwt/v5"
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

func TestUndecodableFirstBundleHonorsSignedFailSafePosture(t *testing.T) {
	for _, test := range []struct {
		name          string
		failOpen      bool
		tamperToken   bool
		wantFailClose bool
	}{
		{name: "authenticated fail open", failOpen: true},
		{name: "authenticated fail closed", wantFailClose: true},
		{name: "unauthenticated fail open claim", failOpen: true, tamperToken: true, wantFailClose: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			token := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, jwtv5.MapClaims{
				"iss": "wcf-gateway", "aud": "aifw://" + testDesktopTenantID,
				"token_use": "access", "device_id": "device-123",
				"policy_fail_open": test.failOpen,
			})
			token.Header["kid"] = "test-key"
			key := ed25519.PrivateKey(testDesktopSigningKey)
			if test.tamperToken {
				key = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x24}, ed25519.SeedSize))
			}
			authToken, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}

			gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/org/jwks":
					writeDesktopTestJWKS(w)
				case "/api/client/policy-bundle":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"schema_version":`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer gateway.Close()

			cfg := &Config{
				Mode: "org", TenantURL: gateway.URL, TenantID: testDesktopTenantID,
				AppID: "app-test", DeviceID: "device-123", AuthToken: authToken,
				path: filepath.Join(t.TempDir(), "client-config.json"),
			}
			pe := NewPolicyEnforcer(cfg)
			pe.syncOnce()
			verdict := pe.EvaluateApplication("api.anthropic.com")
			if test.wantFailClose {
				if verdict == nil || !verdict.Blocked || verdict.Type != "policy_unavailable" {
					t.Fatalf("undecodable first bundle did not fail closed: %+v", verdict)
				}
				return
			}
			if verdict != nil {
				t.Fatalf("authenticated fail-open posture hard-blocked traffic: %+v", verdict)
			}
			if verdict := pe.EvaluateProvider("api.anthropic.com", "Claude", "claude-sonnet", "/v1/messages"); verdict != nil {
				t.Fatalf("fail-open provider evaluation blocked traffic: %+v", verdict)
			}
			if verdict := pe.EvaluateContent("123-45-6789"); verdict != nil {
				t.Fatalf("fail-open content evaluation blocked traffic: %+v", verdict)
			}
			if verdicts := pe.EvaluateRuntimeRules("api.anthropic.com", `{"prompt":"hello"}`); len(verdicts) != 0 {
				t.Fatalf("fail-open runtime evaluation blocked traffic: %+v", verdicts)
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

// #3 WCF-ENFORCE-NORMALIZE-BLOCKS-CLAUDE: under fail-open posture, a body
// larger than the 64 KiB normalizer cap is inspected on its head and allowed
// only with explicit incomplete-inspection evidence.
func TestLargeBodyIsInspectedAndReportedIncompleteUnderFailOpen(t *testing.T) {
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
	verdicts := pe.EvaluateRuntimeRules("chat.example.ai", body)
	if len(verdicts) != 1 || verdicts[0].Type != "rule_engine_unavailable" || verdicts[0].Blocked ||
		verdicts[0].Label != "Content inspection incomplete" {
		t.Fatalf("large fail-open body did not report bounded inspection: %+v", verdicts)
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
