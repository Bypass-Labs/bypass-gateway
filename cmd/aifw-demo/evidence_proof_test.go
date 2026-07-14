package main

import "testing"

func TestEvidenceProofBindsExactAuthenticatedRuntimeTuple(t *testing.T) {
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	proof, err := issueEvidenceProof(
		signer,
		"tenant-a",
		"device-a",
		evidenceSurfacePB,
		"pv_1_0123456789abcdef",
		"pb_0123456789abcdef0123456789abcdef",
	)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(tenant, device, surface, policy, bundle string) error {
		return verifyEvidenceProof(signer, &proof, tenant, device, surface, policy, bundle)
	}
	if err := verify("tenant-a", "device-a", evidenceSurfacePB, "pv_1_0123456789abcdef", "pb_0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatalf("valid proof: %v", err)
	}
	tests := []struct {
		name, tenant, device, surface, policy, bundle string
	}{
		{"tenant", "tenant-b", "device-a", evidenceSurfacePB, "pv_1_0123456789abcdef", "pb_0123456789abcdef0123456789abcdef"},
		{"device", "tenant-a", "device-b", evidenceSurfacePB, "pv_1_0123456789abcdef", "pb_0123456789abcdef0123456789abcdef"},
		{"surface", "tenant-a", "device-a", evidenceSurfaceSB, "pv_1_0123456789abcdef", "pb_0123456789abcdef0123456789abcdef"},
		{"policy", "tenant-a", "device-a", evidenceSurfacePB, "pv_2_0123456789abcdef", "pb_0123456789abcdef0123456789abcdef"},
		{"bundle", "tenant-a", "device-a", evidenceSurfacePB, "pv_1_0123456789abcdef", "pb_1123456789abcdef0123456789abcdef"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := verify(test.tenant, test.device, test.surface, test.policy, test.bundle); err == nil {
				t.Fatal("proof verified for a different tuple")
			}
		})
	}
	tampered := proof
	replacement := byte('A')
	if tampered.Signature[0] == replacement {
		replacement = 'B'
	}
	tampered.Signature = string(replacement) + tampered.Signature[1:]
	if err := verifyEvidenceProof(signer, &tampered, "tenant-a", "device-a", evidenceSurfacePB, "pv_1_0123456789abcdef", "pb_0123456789abcdef0123456789abcdef"); err == nil {
		t.Fatal("tampered proof verified")
	}
}
