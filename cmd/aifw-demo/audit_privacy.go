package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
)

const (
	demoAuditHMACKeyEnv     = "AIFW_DEMO_AUDIT_HMAC_KEY"
	demoAuditHMACKeyFileEnv = "AIFW_DEMO_AUDIT_HMAC_KEY_FILE"
	demoBudgetHMACKeyDomain = "wcf/gateway-role-budget-identity/v1"
)

func demoAuditPseudonym(key []byte, tenantID, field, value string) []byte {
	if len(key) != sha256.Size {
		return nil
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(tenantID))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(field))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

// deriveDemoBudgetHMACKey gives durable budget identities their own
// cryptographic domain without persisting another operator-managed secret.
func deriveDemoBudgetHMACKey(master []byte) ([]byte, error) {
	if len(master) != sha256.Size {
		return nil, errors.New("budget HMAC master key must be exactly 32 bytes")
	}
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(demoBudgetHMACKeyDomain))
	return mac.Sum(nil), nil
}

// loadDemoAuditHMACKey loads the stable pseudonym key used by durable audit
// records. A database-backed runtime must provide a persistent key; otherwise
// retries after restart could conflict and the same identity would acquire a
// different pseudonym on every process start.
func loadDemoAuditHMACKey(requirePersistent bool) ([]byte, error) {
	rawKey := strings.TrimSpace(os.Getenv(demoAuditHMACKeyEnv))
	keyFile := strings.TrimSpace(os.Getenv(demoAuditHMACKeyFileEnv))
	if rawKey != "" && keyFile != "" {
		return nil, fmt.Errorf("set only one of %s or %s", demoAuditHMACKeyEnv, demoAuditHMACKeyFileEnv)
	}
	if keyFile != "" {
		info, err := os.Stat(keyFile)
		if err != nil {
			return nil, fmt.Errorf("stat audit HMAC key file: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() > 4096 {
			return nil, errors.New("audit HMAC key file must be a small regular file")
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return nil, errors.New("audit HMAC key file must not be accessible by group or other users")
		}
		data, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read audit HMAC key file: %w", err)
		}
		rawKey = strings.TrimSpace(string(data))
	}
	if rawKey == "" {
		if requirePersistent {
			return nil, fmt.Errorf("%s or %s is required with AIFW_DEMO_DATABASE_URL", demoAuditHMACKeyEnv, demoAuditHMACKeyFileEnv)
		}
		key := make([]byte, sha256.Size)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate ephemeral audit HMAC key: %w", err)
		}
		return key, nil
	}
	key, err := decodeDemoAuditHMACKey(rawKey)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func decodeDemoAuditHMACKey(raw string) ([]byte, error) {
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == sha256.Size {
		return decoded, nil
	}
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if decoded, err := encoding.DecodeString(raw); err == nil && len(decoded) == sha256.Size {
			return decoded, nil
		}
	}
	return nil, errors.New("audit HMAC key must encode exactly 32 bytes as hex or base64")
}
