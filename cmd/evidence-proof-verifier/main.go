// evidence-proof-verifier verifies production policy-bundle evidence proofs
// against an exact captured Ed25519 JWKS. It intentionally accepts no secrets.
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
	"sort"
	"strconv"
	"strings"

	"github.com/aifw/aifw/internal/trafficrouting"
)

const (
	proofDomain = "WCF_EVIDENCE_PROOF_V1"
	maxInput    = 8 << 20
	maxWire     = 1 << 20
)

type request struct {
	JWKS        jwks     `json:"jwks"`
	TenantID    string   `json:"tenant_id"`
	DeviceID    string   `json:"device_id"`
	Surface     string   `json:"surface"`
	BundleWires []string `json:"bundle_wires"`
}

type jwks struct {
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

type evidenceProof struct {
	Version   string `json:"version"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

type applicationPolicy struct {
	Version string `json:"version"`
}

type wireManagedRule struct {
	ID               string `json:"id"`
	Version          string `json:"version"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
}

type wireCustomRule struct {
	ID               string `json:"id"`
	Version          int64  `json:"version"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
}

type trafficExclusion = trafficrouting.Exclusion

// wireBundle is the current client's known top-level bundle contract. The
// authoritative version preimage remains the exact wire; this decoded view is
// used only after the wire hash has matched, for proof and evidence correlation.
type wireBundle struct {
	SchemaVersion          int                           `json:"schema_version"`
	BundleVersion          string                        `json:"bundle_version"`
	PolicyVersion          string                        `json:"policy_version"`
	AssignedRole           json.RawMessage               `json:"assigned_role"`
	Policies               json.RawMessage               `json:"policies"`
	ApplicationPolicy      applicationPolicy             `json:"application_policy"`
	ManagedRulePackVersion string                        `json:"managed_rule_pack_version"`
	ManagedRules           []wireManagedRule             `json:"managed_rules"`
	CustomRules            []wireCustomRule              `json:"custom_rules"`
	FailOpen               *bool                         `json:"fail_open,omitempty"`
	TrafficModes           map[string]string             `json:"traffic_modes,omitempty"`
	TrafficExclusions      map[string][]trafficExclusion `json:"traffic_exclusions,omitempty"`
	EvidenceProof          *evidenceProof                `json:"evidence_proof,omitempty"`
}

type verifiedBundle struct {
	PolicyVersion            string             `json:"policy_version"`
	BundleVersion            string             `json:"bundle_version"`
	ApplicationPolicyVersion string             `json:"application_policy_version"`
	TrafficModeMacOS         string             `json:"traffic_mode_macos"`
	TrafficExclusionsMacOS   []trafficExclusion `json:"traffic_exclusions_macos"`
	EvidenceProof            evidenceProof      `json:"evidence_proof"`
	Rules                    []verifiedRule     `json:"rules"`
	WireSHA256               string             `json:"wire_sha256"`
}

type verifiedRule struct {
	RuleKind         string `json:"rule_kind"`
	RuleID           string `json:"rule_id"`
	RuleVersion      string `json:"rule_version"`
	ConfiguredAction string `json:"configured_action"`
	EffectiveAction  string `json:"effective_action"`
}

type response struct {
	Verified bool             `json:"verified"`
	Bundles  []verifiedBundle `json:"bundles"`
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

func decodeKnown(raw []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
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

func proofPayload(tenant, device, surface, policy, bundle string) ([]byte, error) {
	if tenant == "" || device == "" || policy == "" || bundle == "" || surface != "pb" {
		return nil, errors.New("incomplete evidence-proof tuple")
	}
	values := []string{tenant, device, surface, policy, bundle}
	payload := make([]byte, 0, len(proofDomain)+256)
	payload = append(payload, proofDomain...)
	var length [4]byte
	for _, value := range values {
		if len(value) > 1<<16 {
			return nil, errors.New("evidence-proof tuple field is too long")
		}
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	return payload, nil
}

// computeWirePolicyBundleVersion is byte-for-byte equivalent to the shipping
// client's algorithm. Top-level field order is significant; RawMessage values
// are compacted, bundle_version is replaced with "", and evidence_proof is
// omitted because the gateway attaches it after hashing.
func computeWirePolicyBundleVersion(raw []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return "", err
	}
	if delimiter, ok := token.(json.Delim); !ok || delimiter != '{' {
		return "", errors.New("policy bundle must be a JSON object")
	}
	var preimage bytes.Buffer
	preimage.WriteByte('{')
	first := true
	hasBundleVersion := false
	seen := make(map[string]struct{})
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return "", err
		}
		key, ok := keyToken.(string)
		if !ok {
			return "", errors.New("policy bundle contains a non-string field name")
		}
		if _, duplicate := seen[key]; duplicate {
			return "", fmt.Errorf("policy bundle contains duplicate field %q", key)
		}
		seen[key] = struct{}{}
		var rawValue json.RawMessage
		if err := decoder.Decode(&rawValue); err != nil {
			return "", err
		}
		if key == "evidence_proof" {
			continue
		}
		if !first {
			preimage.WriteByte(',')
		}
		first = false
		encodedKey, _ := json.Marshal(key)
		preimage.Write(encodedKey)
		preimage.WriteByte(':')
		if key == "bundle_version" {
			hasBundleVersion = true
			preimage.WriteString(`""`)
			continue
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, rawValue); err != nil {
			return "", err
		}
		preimage.Write(compact.Bytes())
	}
	closing, err := decoder.Token()
	if err != nil {
		return "", err
	}
	if delimiter, ok := closing.(json.Delim); !ok || delimiter != '}' {
		return "", errors.New("policy bundle JSON object is not closed")
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return "", errors.New("trailing policy data")
		}
		return "", fmt.Errorf("trailing policy data: %w", err)
	}
	if !hasBundleVersion {
		return "", errors.New("policy bundle has no bundle_version")
	}
	preimage.WriteByte('}')
	hash := sha256.Sum256(preimage.Bytes())
	return "pb_" + hex.EncodeToString(hash[:16]), nil
}

func requireJSONKind(raw json.RawMessage, kind byte, label string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != kind {
		return fmt.Errorf("policy bundle has an invalid %s", label)
	}
	return nil
}

func decodeVerifiedBundle(encoded string) (wireBundle, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || len(raw) > maxWire || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return wireBundle{}, "", errors.New("bundle wire encoding is invalid")
	}
	expectedVersion, err := computeWirePolicyBundleVersion(raw)
	if err != nil {
		return wireBundle{}, "", fmt.Errorf("compute bundle wire version: %w", err)
	}
	var bundle wireBundle
	// Match the shipping client: unknown top-level fields are forward-compatible
	// because computeWirePolicyBundleVersion authenticated their exact raw bytes.
	if err := decodeKnown(raw, &bundle); err != nil {
		return wireBundle{}, "", fmt.Errorf("decode bundle wire: %w", err)
	}
	if bundle.SchemaVersion != 2 || bundle.BundleVersion != expectedVersion ||
		!strings.HasPrefix(bundle.BundleVersion, "pb_") || len(bundle.BundleVersion) != 35 {
		return wireBundle{}, "", errors.New("policy bundle content does not match bundle_version")
	}
	if bundle.PolicyVersion == "" || len(bundle.PolicyVersion) > 128 ||
		bundle.ApplicationPolicy.Version == "" || len(bundle.ApplicationPolicy.Version) > 256 ||
		bundle.ManagedRulePackVersion == "" || bundle.EvidenceProof == nil {
		return wireBundle{}, "", errors.New("policy bundle is missing required known fields")
	}
	for _, required := range []struct {
		raw   json.RawMessage
		kind  byte
		label string
	}{
		{bundle.AssignedRole, '"', "assigned_role"},
		{bundle.Policies, '[', "policies"},
	} {
		if err := requireJSONKind(required.raw, required.kind, required.label); err != nil {
			return wireBundle{}, "", err
		}
	}
	validOS := map[string]bool{"windows": true, "macos": true, "linux": true}
	for operatingSystem, mode := range bundle.TrafficModes {
		if !validOS[operatingSystem] || (mode != "ai_only" && mode != "all" && mode != "all_plus_exclusions") {
			return wireBundle{}, "", errors.New("policy bundle traffic mode is invalid")
		}
	}
	for operatingSystem, exclusions := range bundle.TrafficExclusions {
		if !validOS[operatingSystem] {
			return wireBundle{}, "", errors.New("policy bundle traffic exclusions OS is invalid")
		}
		cleaned, err := trafficrouting.ValidateExclusions(exclusions)
		if err != nil {
			return wireBundle{}, "", fmt.Errorf("policy bundle traffic exclusions are invalid: %w", err)
		}
		bundle.TrafficExclusions[operatingSystem] = cleaned
	}
	if bundle.ManagedRules == nil || bundle.CustomRules == nil {
		return wireBundle{}, "", errors.New("policy bundle rule inventories are missing")
	}
	digest := sha256.Sum256(raw)
	return bundle, hex.EncodeToString(digest[:]), nil
}

func verifiedRules(bundle wireBundle) ([]verifiedRule, error) {
	rules := make([]verifiedRule, 0, len(bundle.ManagedRules)+len(bundle.CustomRules))
	seen := make(map[string]bool, cap(rules))
	appendRule := func(rule verifiedRule) error {
		if rule.RuleID == "" || rule.RuleVersion == "" || seen[rule.RuleID] ||
			(rule.ConfiguredAction != "monitor" && rule.ConfiguredAction != "block") ||
			(rule.EffectiveAction != "monitor" && rule.EffectiveAction != "block") {
			return errors.New("policy bundle rule inventory is invalid")
		}
		seen[rule.RuleID] = true
		rules = append(rules, rule)
		return nil
	}
	for _, rule := range bundle.ManagedRules {
		if err := appendRule(verifiedRule{
			RuleKind: "managed", RuleID: rule.ID, RuleVersion: rule.Version,
			ConfiguredAction: rule.ConfiguredAction, EffectiveAction: rule.EffectiveAction,
		}); err != nil {
			return nil, err
		}
	}
	for _, rule := range bundle.CustomRules {
		if rule.Version <= 0 {
			return nil, errors.New("policy bundle custom rule version is invalid")
		}
		if err := appendRule(verifiedRule{
			RuleKind: "custom", RuleID: rule.ID,
			RuleVersion:      strconv.FormatInt(rule.Version, 10),
			ConfiguredAction: rule.ConfiguredAction, EffectiveAction: rule.EffectiveAction,
		}); err != nil {
			return nil, err
		}
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].RuleKind != rules[j].RuleKind {
			return rules[i].RuleKind < rules[j].RuleKind
		}
		return rules[i].RuleID < rules[j].RuleID
	})
	return rules, nil
}

func verify(value request) (response, error) {
	if len(value.JWKS.Keys) == 0 || len(value.JWKS.Keys) > 16 {
		return response{}, errors.New("JWKS key count is invalid")
	}
	keys := make(map[string]ed25519.PublicKey, len(value.JWKS.Keys))
	for _, key := range value.JWKS.Keys {
		if key.KTY != "OKP" || key.CRV != "Ed25519" || key.Alg != "EdDSA" || key.Use != "sig" || key.KID == "" {
			return response{}, errors.New("JWKS contains an unsupported key")
		}
		raw, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil || len(raw) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(raw) != key.X {
			return response{}, errors.New("JWKS contains an invalid Ed25519 key")
		}
		if _, exists := keys[key.KID]; exists {
			return response{}, errors.New("JWKS repeats a key ID")
		}
		keys[key.KID] = ed25519.PublicKey(raw)
	}
	if len(value.BundleWires) == 0 || len(value.BundleWires) > 64 {
		return response{}, errors.New("bundle wire count is invalid")
	}
	seen := make(map[string]bool, len(value.BundleWires))
	verified := make([]verifiedBundle, 0, len(value.BundleWires))
	for _, encoded := range value.BundleWires {
		bundle, wireSHA256, err := decodeVerifiedBundle(encoded)
		if err != nil {
			return response{}, err
		}
		identity := bundle.PolicyVersion + "\x00" + bundle.BundleVersion
		if seen[identity] {
			return response{}, errors.New("evidence proof repeats a signed identity")
		}
		seen[identity] = true
		proof := *bundle.EvidenceProof
		key, ok := keys[proof.KeyID]
		if proof.Version != "1" || !ok {
			return response{}, errors.New("evidence proof uses an unknown key or version")
		}
		signature, err := base64.RawURLEncoding.DecodeString(proof.Signature)
		if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != proof.Signature {
			return response{}, errors.New("evidence proof signature encoding is invalid")
		}
		payload, err := proofPayload(value.TenantID, value.DeviceID, value.Surface, bundle.PolicyVersion, bundle.BundleVersion)
		if err != nil {
			return response{}, err
		}
		if !ed25519.Verify(key, payload, signature) {
			return response{}, errors.New("evidence proof signature is invalid")
		}
		rules, err := verifiedRules(bundle)
		if err != nil {
			return response{}, err
		}
		verified = append(verified, verifiedBundle{
			PolicyVersion: bundle.PolicyVersion, BundleVersion: bundle.BundleVersion,
			ApplicationPolicyVersion: bundle.ApplicationPolicy.Version,
			TrafficModeMacOS:         bundle.TrafficModes["macos"],
			TrafficExclusionsMacOS:   bundle.TrafficExclusions["macos"],
			EvidenceProof:            proof, Rules: rules, WireSHA256: wireSHA256,
		})
	}
	return response{Verified: true, Bundles: verified}, nil
}

func run() error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxInput {
		return errors.New("verification input size is invalid")
	}
	var value request
	if err := decodeStrict(raw, &value); err != nil {
		return fmt.Errorf("decode verification request: %w", err)
	}
	result, err := verify(value)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(result)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "evidence proof verification failed:", err)
		os.Exit(1)
	}
}
