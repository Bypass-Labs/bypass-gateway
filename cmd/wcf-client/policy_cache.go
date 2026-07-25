package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	persistedPolicyCacheSchema = 1
	maxPersistedPolicyBytes    = maxPolicyResponseBytes + 64*1024
	maxGatewayJWKSBytes        = 64 * 1024
	clientEvidenceProofDomain  = "WCF_EVIDENCE_PROOF_V1"
)

var errNoPersistedPolicyBundle = errors.New("no persisted v2 policy bundle")

type clientGatewayJWK struct {
	KeyType string `json:"kty"`
	Curve   string `json:"crv"`
	Alg     string `json:"alg,omitempty"`
	Use     string `json:"use,omitempty"`
	KeyID   string `json:"kid"`
	X       string `json:"x"`
}

type clientGatewayJWKSet struct {
	Keys []clientGatewayJWK `json:"keys"`
}

type persistedPolicyEnrollment struct {
	TenantURL string `json:"tenant_url"`
	TenantID  string `json:"tenant_id"`
	AppID     string `json:"app_id"`
	DeviceID  string `json:"device_id"`
}

type persistedPolicyBundle struct {
	SchemaVersion int                       `json:"schema_version"`
	Enrollment    persistedPolicyEnrollment `json:"enrollment"`
	SigningKey    clientGatewayJWK          `json:"signing_key"`
	Bundle        json.RawMessage           `json:"bundle"`
	SyncedAt      time.Time                 `json:"synced_at"`
}

func policyEnrollmentBinding(snapshot ConfigSnapshot) (persistedPolicyEnrollment, error) {
	return policyEnrollmentBindingWithTenant(snapshot, snapshot.TenantID)
}

func policyEnrollmentBindingWithTenant(snapshot ConfigSnapshot, rawTenantID string) (persistedPolicyEnrollment, error) {
	if snapshot.Mode != "org" || !snapshot.Enrolled() {
		return persistedPolicyEnrollment{}, errors.New("organization enrollment is incomplete")
	}
	tenantURL, err := normalizeRemoteGatewayURL(snapshot.TenantURL)
	if err != nil {
		return persistedPolicyEnrollment{}, fmt.Errorf("invalid organization gateway: %w", err)
	}
	tenantID := strings.TrimSpace(rawTenantID)
	appID := strings.TrimSpace(snapshot.AppID)
	deviceID := strings.TrimSpace(snapshot.DeviceID)
	if tenantID == "" || len(tenantID) > 128 || containsControl(tenantID) {
		return persistedPolicyEnrollment{}, errors.New("organization tenant identity is unavailable; re-enroll this device")
	}
	if appID == "" || len(appID) > 256 || containsControl(appID) ||
		deviceID == "" || len(deviceID) > 256 || containsControl(deviceID) {
		return persistedPolicyEnrollment{}, errors.New("organization enrollment binding is invalid")
	}
	return persistedPolicyEnrollment{
		TenantURL: tenantURL,
		TenantID:  tenantID,
		AppID:     appID,
		DeviceID:  deviceID,
	}, nil
}

// tokenAudienceTenant returns an untrusted tenant candidate from the current
// access token. It becomes trusted only after the gateway proof verifies the
// same tenant/device/bundle tuple. This supports upgrades from configurations
// written before tenant_id was persisted without weakening authentication.
func tokenAudienceTenant(rawToken string) (string, error) {
	parts := strings.Split(strings.TrimSpace(rawToken), ".")
	if len(parts) != 3 || len(parts[1]) > 16*1024 {
		return "", errors.New("organization tenant identity is unavailable; re-enroll this device")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payload) > 12*1024 {
		return "", errors.New("organization tenant identity is unavailable; re-enroll this device")
	}
	var claims struct {
		Audience any `json:"aud"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", errors.New("organization tenant identity is unavailable; re-enroll this device")
	}
	audience, ok := claims.Audience.(string)
	if !ok || !strings.HasPrefix(audience, "aifw://") {
		return "", errors.New("organization tenant identity is unavailable; re-enroll this device")
	}
	tenantID := strings.TrimSpace(strings.TrimPrefix(audience, "aifw://"))
	if tenantID == "" || len(tenantID) > 128 || containsControl(tenantID) {
		return "", errors.New("organization tenant identity is unavailable; re-enroll this device")
	}
	return tenantID, nil
}

func fetchClientGatewaySigningKey(ctx context.Context, gatewayURL, keyID string) (clientGatewayJWK, error) {
	endpoint, err := remoteGatewayEndpoint(gatewayURL, "/api/org/jwks")
	if err != nil {
		return clientGatewayJWK{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return clientGatewayJWK{}, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := remoteGatewayHTTPClient(10 * time.Second).Do(req)
	if err != nil {
		return clientGatewayJWK{}, fmt.Errorf("fetch gateway signing keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return clientGatewayJWK{}, fmt.Errorf("gateway signing keys returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGatewayJWKSBytes+1))
	if err != nil {
		return clientGatewayJWK{}, fmt.Errorf("read gateway signing keys: %w", err)
	}
	if len(raw) > maxGatewayJWKSBytes {
		return clientGatewayJWK{}, errors.New("gateway signing keys response is too large")
	}
	var set clientGatewayJWKSet
	if err := json.Unmarshal(raw, &set); err != nil || len(set.Keys) == 0 || len(set.Keys) > 32 {
		return clientGatewayJWK{}, errors.New("gateway signing keys response is invalid")
	}
	var match *clientGatewayJWK
	for i := range set.Keys {
		if set.Keys[i].KeyID != keyID {
			continue
		}
		if match != nil {
			return clientGatewayJWK{}, errors.New("gateway policy signing key is ambiguous")
		}
		candidate := set.Keys[i]
		match = &candidate
	}
	if match == nil {
		return clientGatewayJWK{}, errors.New("gateway policy signing key was not found")
	}
	if _, err := clientGatewayPublicKey(*match); err != nil {
		return clientGatewayJWK{}, err
	}
	return *match, nil
}

func clientGatewayPublicKey(jwk clientGatewayJWK) (ed25519.PublicKey, error) {
	if jwk.KeyType != "OKP" || jwk.Curve != "Ed25519" || jwk.KeyID == "" ||
		(jwk.Alg != "" && jwk.Alg != "EdDSA") || (jwk.Use != "" && jwk.Use != "sig") {
		return nil, errors.New("gateway policy signing key is not a valid Ed25519 signing key")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != jwk.X || len(decoded) != ed25519.PublicKeySize {
		return nil, errors.New("gateway policy signing key is invalid")
	}
	return ed25519.PublicKey(decoded), nil
}

func verifyClientPolicyBundleProof(
	bundle clientPolicyBundleV2,
	enrollment persistedPolicyEnrollment,
	signingKey clientGatewayJWK,
) error {
	proof := bundle.EvidenceProof
	if proof == nil || proof.KeyID != signingKey.KeyID {
		return errors.New("policy bundle proof does not match the gateway signing key")
	}
	publicKey, err := clientGatewayPublicKey(signingKey)
	if err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof.Signature)
	if err != nil || base64.RawURLEncoding.EncodeToString(signature) != proof.Signature || len(signature) != ed25519.SignatureSize {
		return errors.New("policy bundle proof signature is invalid")
	}
	payload, err := encodeClientEvidenceProofPayload(
		enrollment.TenantID,
		enrollment.DeviceID,
		"pb",
		bundle.PolicyVersion,
		bundle.BundleVersion,
	)
	if err != nil || !ed25519.Verify(publicKey, payload, signature) {
		return errors.New("policy bundle proof signature is invalid")
	}
	return nil
}

func encodeClientEvidenceProofPayload(tenantID, deviceID, surface, policyVersion, bundleVersion string) ([]byte, error) {
	if tenantID == "" || deviceID == "" || policyVersion == "" || bundleVersion == "" ||
		(surface != "pb" && surface != "sb") {
		return nil, errors.New("policy proof tuple is incomplete")
	}
	values := []string{tenantID, deviceID, surface, policyVersion, bundleVersion}
	total := len(clientEvidenceProofDomain)
	for _, value := range values {
		if len(value) > 1<<16 {
			return nil, errors.New("policy proof tuple field is too long")
		}
		total += 4 + len(value)
	}
	payload := make([]byte, 0, total)
	payload = append(payload, clientEvidenceProofDomain...)
	var length [4]byte
	for _, value := range values {
		binary.BigEndian.PutUint32(length[:], uint32(len(value)))
		payload = append(payload, length[:]...)
		payload = append(payload, value...)
	}
	return payload, nil
}

func persistClientPolicyBundle(
	cfg *Config,
	enrollment persistedPolicyEnrollment,
	rawBundle []byte,
	signingKey clientGatewayJWK,
	syncedAt time.Time,
) error {
	if cfg == nil {
		return errors.New("policy cache configuration is unavailable")
	}
	record := persistedPolicyBundle{
		SchemaVersion: persistedPolicyCacheSchema,
		Enrollment:    enrollment,
		SigningKey:    signingKey,
		Bundle:        append(json.RawMessage(nil), rawBundle...),
		SyncedAt:      syncedAt.UTC(),
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode policy cache: %w", err)
	}
	if len(encoded) > maxPersistedPolicyBytes {
		return errors.New("policy cache exceeds the supported size")
	}
	path := cfg.policyCachePath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy cache directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".policy-v2-lkg-*")
	if err != nil {
		return fmt.Errorf("create policy cache: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secure policy cache: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		return fmt.Errorf("write policy cache: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("flush policy cache: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close policy cache: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish policy cache: %w", err)
	}
	return nil
}

func loadClientPolicyBundle(cfg *Config, snapshot ConfigSnapshot) (clientPolicyBundleV2, time.Time, error) {
	if cfg == nil {
		return clientPolicyBundleV2{}, time.Time{}, errNoPersistedPolicyBundle
	}
	path := cfg.policyCachePath()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return clientPolicyBundleV2{}, time.Time{}, errNoPersistedPolicyBundle
	}
	if err != nil {
		return clientPolicyBundleV2{}, time.Time{}, fmt.Errorf("inspect policy cache: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxPersistedPolicyBytes {
		return clientPolicyBundleV2{}, time.Time{}, errors.New("policy cache is not a valid regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return clientPolicyBundleV2{}, time.Time{}, fmt.Errorf("read policy cache: %w", err)
	}
	var record persistedPolicyBundle
	// Forward-compatible: the cached bundle is gateway-authored data; do not
	// reject unknown fields (an upgraded gateway/client must not brick the cache).
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&record); err != nil {
		return clientPolicyBundleV2{}, time.Time{}, fmt.Errorf("decode policy cache: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return clientPolicyBundleV2{}, time.Time{}, errors.New("policy cache contains trailing data")
	}
	tenantID := snapshot.TenantID
	if strings.TrimSpace(tenantID) == "" {
		tenantID = record.Enrollment.TenantID
	}
	expected, err := policyEnrollmentBindingWithTenant(snapshot, tenantID)
	if err != nil {
		return clientPolicyBundleV2{}, time.Time{}, err
	}
	if record.SchemaVersion != persistedPolicyCacheSchema || record.Enrollment != expected || record.SyncedAt.IsZero() {
		return clientPolicyBundleV2{}, time.Time{}, errors.New("policy cache does not match the active enrollment")
	}
	// The live endpoint requires the negotiated priority contract. Only this
	// authenticated LKG path accepts the priority-free current-pack wire written
	// by v1.0.15-v1.0.17 clients during an in-place upgrade.
	bundle, err := decodePersistedClientPolicyBundle(record.Bundle)
	if err != nil {
		return clientPolicyBundleV2{}, time.Time{}, fmt.Errorf("validate cached policy bundle: %w", err)
	}
	if err := verifyClientPolicyBundleProof(bundle, expected, record.SigningKey); err != nil {
		return clientPolicyBundleV2{}, time.Time{}, fmt.Errorf("authenticate cached policy bundle: %w", err)
	}
	return bundle, record.SyncedAt.UTC(), nil
}

func removeClientPolicyBundle(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	path := cfg.policyCachePath()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove policy cache: %w", err)
	}
	return nil
}
