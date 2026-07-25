package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
)

func testPrivateKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("production evidence verifier test key"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func signedRequest(t *testing.T) request {
	t.Helper()
	private := testPrivateKey()
	public := private.Public().(ed25519.PublicKey)
	bundle := wireBundle{
		SchemaVersion:          2,
		BundleVersion:          "",
		PolicyVersion:          "policy-1",
		AssignedRole:           json.RawMessage(`"analyst"`),
		Policies:               json.RawMessage(`[{"id":"analyst"}]`),
		ApplicationPolicy:      applicationPolicy{Version: "policy-1.apps_0123456789ab"},
		ManagedRulePackVersion: "managed-test-v1",
		ManagedRules: []wireManagedRule{{
			ID: "managed-rule-1", Version: "1",
			ConfiguredAction: "monitor", EffectiveAction: "monitor",
		}},
		CustomRules: []wireCustomRule{{
			ID: "custom-rule-1", Version: 1,
			ConfiguredAction: "block", EffectiveAction: "block",
		}},
		TrafficModes: map[string]string{"macos": "all_plus_exclusions"},
		TrafficExclusions: map[string][]trafficExclusion{
			"macos": {{Type: "host", Value: "openai.com"}},
		},
	}
	unsigned, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundle.BundleVersion, err = computeWirePolicyBundleVersion(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := proofPayload("tenant-prod", "device-prod", "pb", bundle.PolicyVersion, bundle.BundleVersion)
	if err != nil {
		t.Fatal(err)
	}
	bundle.EvidenceProof = &evidenceProof{
		Version: "1", KeyID: "prod-key",
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, payload)),
	}
	wire, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return request{
		JWKS: jwks{Keys: []jwk{{
			KTY: "OKP", CRV: "Ed25519", Alg: "EdDSA", Use: "sig", KID: "prod-key",
			X: base64.RawURLEncoding.EncodeToString(public),
		}}},
		TenantID: "tenant-prod", DeviceID: "device-prod", Surface: "pb",
		BundleWires: []string{base64.RawURLEncoding.EncodeToString(wire)},
	}
}

func resignRawWire(t *testing.T, value *request, raw []byte) {
	t.Helper()
	version, err := computeWirePolicyBundleVersion(raw)
	if err != nil {
		t.Fatal(err)
	}
	var bundle wireBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(bundle.BundleVersion), []byte(version), 1)
	payload, err := proofPayload(value.TenantID, value.DeviceID, value.Surface, bundle.PolicyVersion, version)
	if err != nil {
		t.Fatal(err)
	}
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(testPrivateKey(), payload))
	raw = bytes.Replace(raw, []byte(bundle.EvidenceProof.Signature), []byte(signature), 1)
	value.BundleWires[0] = base64.RawURLEncoding.EncodeToString(raw)
}

func mutateDecodedWire(t *testing.T, value *request, mutate func(*wireBundle)) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value.BundleWires[0])
	if err != nil {
		t.Fatal(err)
	}
	var bundle wireBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatal(err)
	}
	mutate(&bundle)
	raw, err = json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	value.BundleWires[0] = base64.RawURLEncoding.EncodeToString(raw)
}

func mutateRawWire(t *testing.T, value *request, mutate func([]byte) []byte) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(value.BundleWires[0])
	if err != nil {
		t.Fatal(err)
	}
	value.BundleWires[0] = base64.RawURLEncoding.EncodeToString(mutate(raw))
}

func TestVerifyExactEvidenceProofAndWireHash(t *testing.T) {
	result, err := verify(signedRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Verified || len(result.Bundles) != 1 || result.Bundles[0].WireSHA256 == "" {
		t.Fatalf("verification response = %+v", result)
	}
}

func TestVerifyRejectsWrongTupleKeyAndSignature(t *testing.T) {
	mutations := map[string]func(*request){
		"tenant":  func(value *request) { value.TenantID = "other-tenant" },
		"device":  func(value *request) { value.DeviceID = "other-device" },
		"surface": func(value *request) { value.Surface = "sb" },
		"key": func(value *request) {
			mutateDecodedWire(t, value, func(bundle *wireBundle) {
				bundle.EvidenceProof.KeyID = "other-key"
			})
		},
		"signature": func(value *request) {
			mutateDecodedWire(t, value, func(bundle *wireBundle) {
				bundle.EvidenceProof.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
			})
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			value := signedRequest(t)
			mutate(&value)
			if _, err := verify(value); err == nil {
				t.Fatal("forged evidence proof was accepted")
			}
		})
	}
}

func TestVerifyRejectsAnyRawBundleContentTamper(t *testing.T) {
	mutations := map[string]func(*request){
		"traffic exclusion": func(value *request) {
			mutateDecodedWire(t, value, func(bundle *wireBundle) {
				bundle.TrafficExclusions["macos"][0].Value = "chatgpt.com"
			})
		},
		"traffic mode": func(value *request) {
			mutateDecodedWire(t, value, func(bundle *wireBundle) {
				bundle.TrafficModes["macos"] = "ai_only"
			})
		},
		"application policy": func(value *request) {
			mutateDecodedWire(t, value, func(bundle *wireBundle) {
				bundle.ApplicationPolicy.Version = "forged-application-version"
			})
		},
		"managed rule": func(value *request) {
			mutateDecodedWire(t, value, func(bundle *wireBundle) {
				bundle.ManagedRules[0].ID = "forged-rule"
			})
		},
		"top-level reorder": func(value *request) {
			mutateRawWire(t, value, func(raw []byte) []byte {
				var bundle wireBundle
				if err := json.Unmarshal(raw, &bundle); err != nil {
					t.Fatal(err)
				}
				from := []byte(fmt.Sprintf(`{"schema_version":2,"bundle_version":%q,`, bundle.BundleVersion))
				to := []byte(fmt.Sprintf(`{"bundle_version":%q,"schema_version":2,`, bundle.BundleVersion))
				return bytes.Replace(raw, from, to, 1)
			})
		},
		"duplicate field": func(value *request) {
			mutateRawWire(t, value, func(raw []byte) []byte {
				return bytes.Replace(raw, []byte(`{"schema_version":2,`), []byte(`{"schema_version":2,"schema_version":2,`), 1)
			})
		},
		"unknown field": func(value *request) {
			mutateRawWire(t, value, func(raw []byte) []byte {
				return bytes.Replace(raw, []byte(`{`), []byte(`{"unknown_policy_field":true,`), 1)
			})
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			value := signedRequest(t)
			mutate(&value)
			if _, err := verify(value); err == nil {
				t.Fatal("tampered raw policy bundle was accepted")
			}
		})
	}
}

func TestVerifyAuthenticatesForwardCompatibleUnknownField(t *testing.T) {
	value := signedRequest(t)
	raw, err := base64.RawURLEncoding.DecodeString(value.BundleWires[0])
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte(`,"evidence_proof":`)
	raw = bytes.Replace(
		raw,
		marker,
		append([]byte(`,"future_gateway_field":{"enabled":true}`), marker...),
		1,
	)
	resignRawWire(t, &value, raw)
	if _, err := verify(value); err != nil {
		t.Fatalf("authenticated unknown field rejected: %v", err)
	}
	mutateRawWire(t, &value, func(raw []byte) []byte {
		return bytes.Replace(raw, []byte(`"enabled":true`), []byte(`"enabled":false`), 1)
	})
	if _, err := verify(value); err == nil {
		t.Fatal("unsigned mutation of authenticated unknown field was accepted")
	}
}

func TestVerifyRejectsSignedUnsupportedTrafficOS(t *testing.T) {
	mutations := map[string]func([]byte) []byte{
		"mode": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"macos":"all_plus_exclusions"`), []byte(`"plan9":"all_plus_exclusions"`), 1)
		},
		"exclusions": func(raw []byte) []byte {
			return bytes.Replace(raw, []byte(`"traffic_exclusions":{"macos":`), []byte(`"traffic_exclusions":{"plan9":`), 1)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			value := signedRequest(t)
			raw, err := base64.RawURLEncoding.DecodeString(value.BundleWires[0])
			if err != nil {
				t.Fatal(err)
			}
			resignRawWire(t, &value, mutate(raw))
			if _, err := verify(value); err == nil {
				t.Fatal("signed unsupported traffic OS was accepted")
			}
		})
	}
}
