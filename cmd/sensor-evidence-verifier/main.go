// sensor-evidence-verifier verifies captured production sensor bundles without
// accepting a credential or making a network request. It validates both the
// signed bundle envelope and the device-bound evidence proof embedded in the
// exact signed payload.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
)

const (
	proofDomain       = "WCF_EVIDENCE_PROOF_V1"
	proofSurface      = "sb"
	maxInputBytes     = 16 << 20
	maxSignedPayload  = 8 << 20
	expectedBundles   = 10
	expectedKeyLimit  = 16
	expectedProofSize = ed25519.SignatureSize
)

var expectedPhases = []string{"initial", "monitor", "denylist", "allowlist", "rule-controls"}

type verificationRequest struct {
	JWKS     jwkSet          `json:"jwks"`
	AppID    string          `json:"app_id"`
	TenantID string          `json:"tenant_id"`
	Bundles  []bundleRequest `json:"bundles"`
}

type bundleRequest struct {
	ProfileIndex int                  `json:"profile_index"`
	Phase        string               `json:"phase"`
	DeviceID     string               `json:"device_id"`
	Envelope     signedSensorEnvelope `json:"envelope"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	KTY string `json:"kty"`
	CRV string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	KID string `json:"kid"`
	X   string `json:"x"`
}

type signedSensorEnvelope struct {
	AppID         string `json:"app_id"`
	Version       string `json:"version"`
	KeyID         string `json:"key_id"`
	SignedPayload string `json:"signed_payload"`
	Signature     string `json:"signature"`
	LegacyRules   string `json:"rules"`
}

type evidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

// sensorBundlePayload is the exact current top-level sensor bundle wire
// contract. Nested policy values remain RawMessage: the outer Ed25519
// signature authenticates their exact bytes, while the importer separately
// correlates the fields needed for qualification.
type sensorBundlePayload struct {
	AppID                  string          `json:"app_id"`
	Version                string          `json:"version"`
	BundleVersion          string          `json:"bundle_version"`
	PolicyVersion          string          `json:"policy_version"`
	AssignedRole           json.RawMessage `json:"assigned_role"`
	Rules                  string          `json:"rules"`
	CompiledRules          json.RawMessage `json:"compiled_rules"`
	Roles                  json.RawMessage `json:"roles"`
	Adapters               json.RawMessage `json:"adapters"`
	Normalizer             json.RawMessage `json:"normalizer"`
	ApplicationPolicy      json.RawMessage `json:"application_policy"`
	ManagedRulePackVersion string          `json:"managed_rule_pack_version"`
	ManagedRules           json.RawMessage `json:"managed_rules"`
	CustomRules            json.RawMessage `json:"custom_rules"`
	EvidenceProof          *evidenceProof  `json:"evidence_proof"`
}

type applicationPolicyIdentity struct {
	Version string `json:"version"`
}

type verifiedBundle struct {
	ProfileIndex             int           `json:"profile_index"`
	Phase                    string        `json:"phase"`
	DeviceIDSHA256           string        `json:"device_id_sha256"`
	Version                  string        `json:"version"`
	PolicyVersion            string        `json:"policy_version"`
	BundleVersion            string        `json:"bundle_version"`
	ApplicationPolicyVersion string        `json:"application_policy_version"`
	PayloadSHA256            string        `json:"payload_sha256"`
	EnvelopeSHA256           string        `json:"envelope_sha256"`
	ManagedRulesSHA256       string        `json:"managed_rules_sha256"`
	CustomRulesSHA256        string        `json:"custom_rules_sha256"`
	ApplicationPolicySHA256  string        `json:"application_policy_sha256"`
	EvidenceProof            evidenceProof `json:"evidence_proof"`
	EvidenceProofSHA256      string        `json:"evidence_proof_sha256"`
}

type verificationResponse struct {
	Verified  bool             `json:"verified"`
	GoVersion string           `json:"go_version"`
	GoOS      string           `json:"goos"`
	GoArch    string           `json:"goarch"`
	Bundles   []verifiedBundle `json:"bundles"`
}

func decodeStrict(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func canonicalStdBase64(raw string, maximum int, label string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(decoded) == 0 || len(decoded) > maximum || base64.StdEncoding.EncodeToString(decoded) != raw {
		return nil, fmt.Errorf("%s is not canonical standard base64", label)
	}
	return decoded, nil
}

func canonicalRawURLBase64(raw string, size int, label string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(decoded) != size || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return nil, fmt.Errorf("%s is not canonical raw base64url", label)
	}
	return decoded, nil
}

func publicKeys(set jwkSet) (map[string]ed25519.PublicKey, error) {
	if len(set.Keys) == 0 || len(set.Keys) > expectedKeyLimit {
		return nil, errors.New("JWKS key count is invalid")
	}
	keys := make(map[string]ed25519.PublicKey, len(set.Keys))
	for _, key := range set.Keys {
		if key.KTY != "OKP" || key.CRV != "Ed25519" || key.Alg != "EdDSA" || key.Use != "sig" ||
			key.KID == "" || len(key.KID) > 128 {
			return nil, errors.New("JWKS contains an unsupported signing key")
		}
		raw, err := canonicalRawURLBase64(key.X, ed25519.PublicKeySize, "JWKS Ed25519 key")
		if err != nil {
			return nil, err
		}
		if _, duplicate := keys[key.KID]; duplicate {
			return nil, errors.New("JWKS repeats a key ID")
		}
		keys[key.KID] = ed25519.PublicKey(raw)
	}
	return keys, nil
}

func proofPreimage(tenantID, deviceID, policyVersion, bundleVersion string) ([]byte, error) {
	values := []string{tenantID, deviceID, proofSurface, policyVersion, bundleVersion}
	for _, value := range values {
		if value == "" || len(value) > 1<<16 {
			return nil, errors.New("evidence-proof tuple is incomplete or oversized")
		}
	}
	payload := make([]byte, 0, len(proofDomain)+256)
	payload = append(payload, proofDomain...)
	var length [4]byte
	for _, value := range values {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	return payload, nil
}

func canonicalRawJSON(raw json.RawMessage, kind byte, label string) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != kind {
		return nil, fmt.Errorf("signed payload %s has the wrong JSON kind", label)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, fmt.Errorf("signed payload %s is invalid JSON: %w", label, err)
	}
	return compact.Bytes(), nil
}

// computeSensorVersion reconstructs the exact server seed: the final signed
// payload's top-level field order and raw nested values are retained, version
// and bundle_version are emptied, and evidence_proof is omitted.
func computeSensorVersion(raw []byte) (string, string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return "", "", err
	}
	if delimiter, ok := token.(json.Delim); !ok || delimiter != '{' {
		return "", "", errors.New("signed sensor payload must be an object")
	}
	var seed bytes.Buffer
	seed.WriteByte('{')
	first := true
	seen := make(map[string]struct{})
	hasVersion, hasBundle, hasProof := false, false, false
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return "", "", err
		}
		key, ok := keyToken.(string)
		if !ok {
			return "", "", errors.New("signed sensor payload has a non-string field")
		}
		if _, duplicate := seen[key]; duplicate {
			return "", "", fmt.Errorf("signed sensor payload repeats field %q", key)
		}
		seen[key] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return "", "", err
		}
		if key == "evidence_proof" {
			hasProof = true
			continue
		}
		if !first {
			seed.WriteByte(',')
		}
		first = false
		encodedKey, _ := json.Marshal(key)
		seed.Write(encodedKey)
		seed.WriteByte(':')
		switch key {
		case "version":
			hasVersion = true
			seed.WriteString(`""`)
		case "bundle_version":
			hasBundle = true
			seed.WriteString(`""`)
		default:
			var compact bytes.Buffer
			if err := json.Compact(&compact, value); err != nil {
				return "", "", err
			}
			seed.Write(compact.Bytes())
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return "", "", err
	}
	if delimiter, ok := closing.(json.Delim); !ok || delimiter != '}' {
		return "", "", errors.New("signed sensor payload object is not closed")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", "", errors.New("signed sensor payload has trailing data")
	}
	if !hasVersion || !hasBundle || !hasProof {
		return "", "", errors.New("signed sensor payload lacks version/proof fields")
	}
	seed.WriteByte('}')
	digest := sha256.Sum256(seed.Bytes())
	hexDigest := hex.EncodeToString(digest[:])
	return hexDigest[:16], "sb_" + hexDigest[:32], nil
}

func lowerHex(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func validPolicyVersion(value string) bool {
	parts := strings.Split(value, "_")
	if len(parts) != 3 || parts[0] != "pv" || parts[1] == "" || parts[1][0] == '0' || len(parts[2]) != 16 || !lowerHex(parts[2]) {
		return false
	}
	for _, character := range parts[1] {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func verifyBundle(item bundleRequest, keys map[string]ed25519.PublicKey, appID, tenantID string) (verifiedBundle, error) {
	if item.ProfileIndex < 1 || item.ProfileIndex > 2 || item.DeviceID == "" || len(item.DeviceID) > 256 {
		return verifiedBundle{}, errors.New("bundle profile/device identity is invalid")
	}
	envelope := item.Envelope
	if envelope.AppID != appID || envelope.Version == "" || envelope.KeyID == "" || envelope.LegacyRules == "" {
		return verifiedBundle{}, errors.New("signed sensor envelope identity is invalid")
	}
	signedPayload, err := canonicalStdBase64(envelope.SignedPayload, maxSignedPayload, "signed_payload")
	if err != nil {
		return verifiedBundle{}, err
	}
	signature, err := canonicalStdBase64(envelope.Signature, ed25519.SignatureSize, "envelope signature")
	if err != nil || len(signature) != ed25519.SignatureSize {
		return verifiedBundle{}, errors.New("signed sensor envelope signature is invalid")
	}
	key, found := keys[envelope.KeyID]
	if !found {
		return verifiedBundle{}, errors.New("signed sensor envelope uses an unknown key")
	}
	payloadDigest := sha256.Sum256(signedPayload)
	if !ed25519.Verify(key, payloadDigest[:], signature) {
		return verifiedBundle{}, errors.New("signed sensor envelope signature verification failed")
	}

	var payload sensorBundlePayload
	if err := decodeStrict(signedPayload, &payload); err != nil {
		return verifiedBundle{}, fmt.Errorf("decode signed sensor payload: %w", err)
	}
	if payload.AppID != appID || payload.AppID != envelope.AppID || payload.Version != envelope.Version {
		return verifiedBundle{}, errors.New("signed sensor envelope differs from its payload")
	}
	expectedVersion, expectedBundleVersion, err := computeSensorVersion(signedPayload)
	if err != nil {
		return verifiedBundle{}, fmt.Errorf("compute sensor bundle version: %w", err)
	}
	if payload.Version != expectedVersion || payload.BundleVersion != expectedBundleVersion ||
		len(payload.BundleVersion) != 35 || !strings.HasPrefix(payload.BundleVersion, "sb_") ||
		!validPolicyVersion(payload.PolicyVersion) || payload.ManagedRulePackVersion == "" || payload.EvidenceProof == nil {
		return verifiedBundle{}, errors.New("signed sensor payload content/version identity is invalid")
	}

	assignedRole, err := canonicalRawJSON(payload.AssignedRole, '"', "assigned_role")
	if err != nil || len(assignedRole) == 0 {
		return verifiedBundle{}, errors.New("signed sensor payload assigned_role is invalid")
	}
	for _, field := range []struct {
		raw   json.RawMessage
		kind  byte
		label string
	}{
		{payload.CompiledRules, '{', "compiled_rules"},
		{payload.Roles, '[', "roles"},
		{payload.Adapters, '{', "adapters"},
		{payload.Normalizer, '{', "normalizer"},
		{payload.ApplicationPolicy, '{', "application_policy"},
		{payload.ManagedRules, '[', "managed_rules"},
		{payload.CustomRules, '[', "custom_rules"},
	} {
		if _, err := canonicalRawJSON(field.raw, field.kind, field.label); err != nil {
			return verifiedBundle{}, err
		}
	}
	var application applicationPolicyIdentity
	if err := json.Unmarshal(payload.ApplicationPolicy, &application); err != nil ||
		!strings.HasPrefix(application.Version, payload.PolicyVersion+".apps_") ||
		len(application.Version) != len(payload.PolicyVersion)+len(".apps_")+12 ||
		!lowerHex(strings.TrimPrefix(application.Version, payload.PolicyVersion+".apps_")) {
		return verifiedBundle{}, errors.New("signed sensor application policy identity is invalid")
	}

	proof := *payload.EvidenceProof
	proofKey, found := keys[proof.KeyID]
	if proof.Version != "1" || !found {
		return verifiedBundle{}, errors.New("sensor evidence proof uses an unknown key/version")
	}
	proofSignature, err := canonicalRawURLBase64(proof.Signature, expectedProofSize, "sensor evidence proof signature")
	if err != nil {
		return verifiedBundle{}, err
	}
	proofPayload, err := proofPreimage(tenantID, item.DeviceID, payload.PolicyVersion, payload.BundleVersion)
	if err != nil {
		return verifiedBundle{}, err
	}
	if !ed25519.Verify(proofKey, proofPayload, proofSignature) {
		return verifiedBundle{}, errors.New("sensor evidence proof signature verification failed")
	}

	deviceDigest := sha256.Sum256([]byte(item.DeviceID))
	envelopeBytes, _ := json.Marshal(envelope)
	envelopeDigest := sha256.Sum256(envelopeBytes)
	managedDigest := sha256.Sum256(bytes.TrimSpace(payload.ManagedRules))
	customDigest := sha256.Sum256(bytes.TrimSpace(payload.CustomRules))
	applicationDigest := sha256.Sum256(bytes.TrimSpace(payload.ApplicationPolicy))
	proofBytes, _ := json.Marshal(proof)
	proofDigest := sha256.Sum256(proofBytes)
	return verifiedBundle{
		ProfileIndex: item.ProfileIndex, Phase: item.Phase,
		DeviceIDSHA256: hex.EncodeToString(deviceDigest[:]), Version: payload.Version,
		PolicyVersion: payload.PolicyVersion, BundleVersion: payload.BundleVersion,
		ApplicationPolicyVersion: application.Version,
		PayloadSHA256:            hex.EncodeToString(payloadDigest[:]),
		EnvelopeSHA256:           hex.EncodeToString(envelopeDigest[:]),
		ManagedRulesSHA256:       hex.EncodeToString(managedDigest[:]),
		CustomRulesSHA256:        hex.EncodeToString(customDigest[:]),
		ApplicationPolicySHA256:  hex.EncodeToString(applicationDigest[:]),
		EvidenceProof:            proof, EvidenceProofSHA256: hex.EncodeToString(proofDigest[:]),
	}, nil
}

func verify(request verificationRequest) (verificationResponse, error) {
	if request.AppID == "" || len(request.AppID) > 256 || request.TenantID == "" || len(request.TenantID) > 256 {
		return verificationResponse{}, errors.New("app/tenant identity is invalid")
	}
	keys, err := publicKeys(request.JWKS)
	if err != nil {
		return verificationResponse{}, err
	}
	if len(request.Bundles) != expectedBundles {
		return verificationResponse{}, fmt.Errorf("bundle count is %d, expected %d", len(request.Bundles), expectedBundles)
	}
	seen := make(map[string]struct{}, expectedBundles)
	verified := make([]verifiedBundle, 0, expectedBundles)
	for _, item := range request.Bundles {
		key := fmt.Sprintf("%d\x00%s", item.ProfileIndex, item.Phase)
		if _, duplicate := seen[key]; duplicate {
			return verificationResponse{}, errors.New("bundle matrix repeats a profile/phase")
		}
		seen[key] = struct{}{}
		result, err := verifyBundle(item, keys, request.AppID, request.TenantID)
		if err != nil {
			return verificationResponse{}, fmt.Errorf("profile %d phase %s: %w", item.ProfileIndex, item.Phase, err)
		}
		verified = append(verified, result)
	}
	for profile := 1; profile <= 2; profile++ {
		for _, phase := range expectedPhases {
			if _, found := seen[fmt.Sprintf("%d\x00%s", profile, phase)]; !found {
				return verificationResponse{}, errors.New("bundle matrix is incomplete")
			}
		}
	}
	sort.Slice(verified, func(i, j int) bool {
		if verified[i].ProfileIndex != verified[j].ProfileIndex {
			return verified[i].ProfileIndex < verified[j].ProfileIndex
		}
		left, right := 0, 0
		for index, phase := range expectedPhases {
			if verified[i].Phase == phase {
				left = index
			}
			if verified[j].Phase == phase {
				right = index
			}
		}
		return left < right
	})
	return verificationResponse{
		Verified: true, GoVersion: runtime.Version(), GoOS: runtime.GOOS, GoArch: runtime.GOARCH,
		Bundles: verified,
	}, nil
}

func run() error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxInputBytes+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxInputBytes {
		return errors.New("verification input size is invalid")
	}
	var request verificationRequest
	if err := decodeStrict(raw, &request); err != nil {
		return fmt.Errorf("decode verification request: %w", err)
	}
	response, err := verify(request)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(response)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "sensor evidence verification failed:", err)
		os.Exit(1)
	}
}
