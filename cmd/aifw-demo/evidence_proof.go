package main

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
)

const (
	evidenceProofVersion = "1"
	evidenceSurfacePB    = "pb"
	evidenceSurfaceSB    = "sb"
)

const evidenceProofDomain = "WCF_EVIDENCE_PROOF_V1"

// evidenceProof proves that the gateway issued one concrete runtime version
// tuple to one authenticated device. It intentionally carries no client-owned
// identity fields; verifiers reconstruct those from the authenticated request.
type evidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func issueEvidenceProof(
	signer *OrgTokenSigner,
	tenantID, deviceID, surface, policyVersion, bundleVersion string,
) (evidenceProof, error) {
	if signer == nil {
		return evidenceProof{}, errors.New("evidence signer unavailable")
	}
	payload, err := encodeEvidenceProofPayload(tenantID, deviceID, surface, policyVersion, bundleVersion)
	if err != nil {
		return evidenceProof{}, err
	}
	return evidenceProof{
		Version:   evidenceProofVersion,
		KeyID:     signer.KeyID(),
		Signature: base64.RawURLEncoding.EncodeToString(signer.SignPayload(payload)),
	}, nil
}

func verifyEvidenceProof(
	signer *OrgTokenSigner,
	proof *evidenceProof,
	tenantID, deviceID, surface, policyVersion, bundleVersion string,
) error {
	if signer == nil || proof == nil || proof.Version != evidenceProofVersion || proof.KeyID == "" {
		return errors.New("evidence proof is missing or unsupported")
	}
	payload, err := encodeEvidenceProofPayload(tenantID, deviceID, surface, policyVersion, bundleVersion)
	if err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof.Signature)
	if err != nil || base64.RawURLEncoding.EncodeToString(signature) != proof.Signature ||
		len(signature) != 64 || !signer.VerifyPayload(proof.KeyID, payload, signature) {
		return errors.New("evidence proof signature is invalid")
	}
	return nil
}

func encodeEvidenceProofPayload(tenantID, deviceID, surface, policyVersion, bundleVersion string) ([]byte, error) {
	if tenantID == "" || deviceID == "" || policyVersion == "" || bundleVersion == "" ||
		(surface != evidenceSurfacePB && surface != evidenceSurfaceSB) {
		return nil, errors.New("evidence proof tuple is incomplete")
	}
	values := []string{tenantID, deviceID, surface, policyVersion, bundleVersion}
	total := len(evidenceProofDomain)
	for _, value := range values {
		if len(value) > 1<<16 {
			return nil, errors.New("evidence proof tuple field is too long")
		}
		total += 4 + len(value)
	}
	payload := make([]byte, 0, total)
	payload = append(payload, evidenceProofDomain...)
	var length [4]byte
	for _, value := range values {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	return payload, nil
}
