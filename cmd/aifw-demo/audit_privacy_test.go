package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDemoAuditPseudonymSeparatesTenantsAndFields(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	base := demoAuditPseudonym(key, "tenant-a", "identity", "alice@example.com")
	if len(base) != 32 {
		t.Fatalf("pseudonym length = %d", len(base))
	}
	if bytes.Equal(base, demoAuditPseudonym(key, "tenant-b", "identity", "alice@example.com")) {
		t.Fatal("same identity correlated across tenants")
	}
	if bytes.Equal(base, demoAuditPseudonym(key, "tenant-a", "source_ip", "alice@example.com")) {
		t.Fatal("identity and source IP domains were not separated")
	}
	if got := demoAuditPseudonym([]byte("short"), "tenant-a", "identity", "alice"); got != nil {
		t.Fatal("invalid HMAC key length was accepted")
	}
}

func TestDeriveDemoBudgetHMACKeyIsStableAndDomainSeparated(t *testing.T) {
	master := bytes.Repeat([]byte{0x51}, 32)
	first, err := deriveDemoBudgetHMACKey(master)
	if err != nil {
		t.Fatal(err)
	}
	second, err := deriveDemoBudgetHMACKey(append([]byte(nil), master...))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("the same persistent master key produced a different budget key")
	}
	if len(first) != 32 || bytes.Equal(first, master) {
		t.Fatal("budget key was not domain-separated from the master key")
	}
	other, err := deriveDemoBudgetHMACKey(bytes.Repeat([]byte{0x52}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, other) {
		t.Fatal("different master keys produced the same budget key")
	}
	if _, err := deriveDemoBudgetHMACKey([]byte("short")); err == nil {
		t.Fatal("invalid master key length was accepted")
	}
}

func TestLoadDemoAuditHMACKeyRequiresStableDurableConfiguration(t *testing.T) {
	t.Setenv(demoAuditHMACKeyEnv, "")
	t.Setenv(demoAuditHMACKeyFileEnv, "")
	if _, err := loadDemoAuditHMACKey(true); err == nil {
		t.Fatal("database-backed runtime accepted an ephemeral audit key")
	}
	if key, err := loadDemoAuditHMACKey(false); err != nil || len(key) != 32 {
		t.Fatalf("ephemeral no-database key = %x, err=%v", key, err)
	}

	want := bytes.Repeat([]byte{0x7c}, 32)
	t.Setenv(demoAuditHMACKeyEnv, hex.EncodeToString(want))
	if got, err := loadDemoAuditHMACKey(true); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("hex key = %x, err=%v", got, err)
	}
	t.Setenv(demoAuditHMACKeyEnv, base64.StdEncoding.EncodeToString(want))
	if got, err := loadDemoAuditHMACKey(true); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("base64 key = %x, err=%v", got, err)
	}
	t.Setenv(demoAuditHMACKeyEnv, "short")
	if _, err := loadDemoAuditHMACKey(true); err == nil {
		t.Fatal("short audit key was accepted")
	}
}

func TestLoadDemoAuditHMACKeyFileRequiresPrivatePermissions(t *testing.T) {
	t.Setenv(demoAuditHMACKeyEnv, "")
	want := bytes.Repeat([]byte{0x2d}, 32)
	path := filepath.Join(t.TempDir(), "audit-hmac-key")
	if err := os.WriteFile(path, []byte(hex.EncodeToString(want)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(demoAuditHMACKeyFileEnv, path)
	if got, err := loadDemoAuditHMACKey(true); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("file key = %x, err=%v", got, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDemoAuditHMACKey(true); err == nil {
		t.Fatal("group/world-readable audit key file was accepted")
	}
}
