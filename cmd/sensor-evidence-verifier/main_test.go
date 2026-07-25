package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
)

func fixtureSigner() (ed25519.PrivateKey, jwkSet) {
	seed := sha256.Sum256([]byte("WCF sensor evidence verifier fixture key; never production"))
	private := ed25519.NewKeyFromSeed(seed[:])
	public := private.Public().(ed25519.PublicKey)
	return private, jwkSet{Keys: []jwk{{
		KTY: "OKP", CRV: "Ed25519", Alg: "EdDSA", Use: "sig", KID: "fixture-key",
		X: base64.RawURLEncoding.EncodeToString(public),
	}}}
}

func fixtureEnvelope(t *testing.T, private ed25519.PrivateKey, tenant, device, phase string) signedSensorEnvelope {
	t.Helper()
	phaseIndex := 0
	for index, candidate := range expectedPhases {
		if candidate == phase {
			phaseIndex = index + 1
		}
	}
	policy := fmt.Sprintf("pv_%d_%016x", phaseIndex, phaseIndex)
	application := policy + ".apps_0123456789ab"
	seed := fmt.Sprintf(
		`{"app_id":"fixture-app","version":"","bundle_version":"","policy_version":%q,"assigned_role":"default","rules":"cnVsZXM6IFtd","compiled_rules":{"regex":[],"combos":[]},"roles":[{"name":"default","sensitive":false}],"adapters":{"ai_domains":["qa.invalid"]},"normalizer":{"lowercase":true,"confusables":{"é":"e"}},"application_policy":{"version":%q,"mode":"monitor_only","services":[]},"managed_rule_pack_version":"fixture-pack","managed_rules":[],"custom_rules":[]}`,
		policy, application,
	)
	digest := sha256.Sum256([]byte(seed))
	version := hex.EncodeToString(digest[:])[:16]
	bundle := "sb_" + hex.EncodeToString(digest[:16])
	proofPayload, err := proofPreimage(tenant, device, policy, bundle)
	if err != nil {
		t.Fatal(err)
	}
	proof := evidenceProof{
		Version: "1", KeyID: "fixture-key",
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, proofPayload)),
	}
	proofJSON, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	final := seed[:len(seed)-1] + `,"evidence_proof":` + string(proofJSON) + `}`
	final = string([]byte(final))
	final = replaceFixtureVersion(final, version, bundle)
	finalDigest := sha256.Sum256([]byte(final))
	return signedSensorEnvelope{
		AppID: "fixture-app", Version: version, KeyID: "fixture-key",
		SignedPayload: base64.StdEncoding.EncodeToString([]byte(final)),
		Signature:     base64.StdEncoding.EncodeToString(ed25519.Sign(private, finalDigest[:])),
		LegacyRules:   "cnVsZXM6IFtd",
	}
}

func replaceFixtureVersion(raw, version, bundle string) string {
	result := raw
	result = stringReplaceOnce(result, `"version":""`, `"version":"`+version+`"`)
	result = stringReplaceOnce(result, `"bundle_version":""`, `"bundle_version":"`+bundle+`"`)
	return result
}

func stringReplaceOnce(value, old, replacement string) string {
	for index := 0; index+len(old) <= len(value); index++ {
		if value[index:index+len(old)] == old {
			return value[:index] + replacement + value[index+len(old):]
		}
	}
	return value
}

func fixtureRequest(t *testing.T) verificationRequest {
	t.Helper()
	private, keys := fixtureSigner()
	request := verificationRequest{
		JWKS: keys, AppID: "fixture-app", TenantID: "fixture-tenant",
	}
	for profile := 1; profile <= 2; profile++ {
		device := fmt.Sprintf("fixture-device-%d", profile)
		for _, phase := range expectedPhases {
			request.Bundles = append(request.Bundles, bundleRequest{
				ProfileIndex: profile, Phase: phase, DeviceID: device,
				Envelope: fixtureEnvelope(t, private, request.TenantID, device, phase),
			})
		}
	}
	return request
}

func TestVerifyExactSensorEnvelopeAndDeviceProof(t *testing.T) {
	response, err := verify(fixtureRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	if !response.Verified || len(response.Bundles) != expectedBundles {
		t.Fatalf("unexpected verification response: %+v", response)
	}
}

func TestVerifyRejectsEnvelopeAndProofForgery(t *testing.T) {
	tests := map[string]func(*verificationRequest){
		"wrong tenant": func(request *verificationRequest) { request.TenantID = "other-tenant" },
		"wrong device": func(request *verificationRequest) { request.Bundles[0].DeviceID = "other-device" },
		"unknown envelope key": func(request *verificationRequest) {
			request.Bundles[0].Envelope.KeyID = "other-key"
		},
		"forged envelope signature": func(request *verificationRequest) {
			request.Bundles[0].Envelope.Signature = base64.StdEncoding.EncodeToString(make([]byte, 64))
		},
		"tampered payload": func(request *verificationRequest) {
			raw, _ := base64.StdEncoding.DecodeString(request.Bundles[0].Envelope.SignedPayload)
			raw[len(raw)-2] ^= 1
			request.Bundles[0].Envelope.SignedPayload = base64.StdEncoding.EncodeToString(raw)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			request := fixtureRequest(t)
			mutate(&request)
			if _, err := verify(request); err == nil {
				t.Fatal("forged sensor evidence was accepted")
			}
		})
	}
}

func TestComputeSensorVersionRejectsRelabeledBundle(t *testing.T) {
	request := fixtureRequest(t)
	raw, err := base64.StdEncoding.DecodeString(request.Bundles[0].Envelope.SignedPayload)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	payload["bundle_version"] = "sb_00000000000000000000000000000000"
	relabeled, _ := json.Marshal(payload)
	if _, _, err := computeSensorVersion(relabeled); err != nil {
		t.Fatal(err)
	}
	request.Bundles[0].Envelope.SignedPayload = base64.StdEncoding.EncodeToString(relabeled)
	if _, err := verify(request); err == nil {
		t.Fatal("relabeled content version was accepted")
	}
}
