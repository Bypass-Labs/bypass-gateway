package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
)

const testDesktopTenantID = "tenant-test"

var testDesktopSigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))

func signDesktopTestBundle(bundle *clientPolicyBundleV2) {
	payload, err := encodeClientEvidenceProofPayload(
		testDesktopTenantID,
		"device-123",
		"pb",
		bundle.PolicyVersion,
		bundle.BundleVersion,
	)
	if err != nil {
		panic(err)
	}
	bundle.EvidenceProof = &clientEvidenceProof{
		Version:   "1",
		KeyID:     "test-key",
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(testDesktopSigningKey, payload)),
	}
}

func writeDesktopTestJWKS(w http.ResponseWriter) {
	publicKey := testDesktopSigningKey.Public().(ed25519.PublicKey)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(clientGatewayJWKSet{Keys: []clientGatewayJWK{{
		KeyType: "OKP",
		Curve:   "Ed25519",
		Alg:     "EdDSA",
		Use:     "sig",
		KeyID:   "test-key",
		X:       base64.RawURLEncoding.EncodeToString(publicKey),
	}}})
}
