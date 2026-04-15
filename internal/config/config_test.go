package config

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTmp(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad_Happy(t *testing.T) {
	p := writeTmp(t, "c.yaml", `
listen_addr: :8080
tenants_path: /etc/aifw/tenants
shared_store:
  type: memory
identity:
  max_token_age: 1h
  max_clock_skew: 30s
`)
	c, err := Load(context.Background(), p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.ListenAddr != ":8080" || c.TenantsPath != "/etc/aifw/tenants" {
		t.Errorf("unexpected decode: %+v", c)
	}
	if c.Identity.MaxTokenAge != time.Hour || c.Identity.MaxClockSkew != 30*time.Second {
		t.Errorf("identity defaults wrong: %+v", c.Identity)
	}
}

func TestLoad_Defaults(t *testing.T) {
	p := writeTmp(t, "c.yaml", `
listen_addr: :1
tenants_path: /t
`)
	c, err := Load(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if c.SharedStore.Type != "memory" {
		t.Errorf("want memory, got %q", c.SharedStore.Type)
	}
	if c.Identity.MaxTokenAge != time.Hour {
		t.Errorf("want 1h default, got %v", c.Identity.MaxTokenAge)
	}
	if c.Identity.MaxClockSkew != 60*time.Second {
		t.Errorf("want 60s default, got %v", c.Identity.MaxClockSkew)
	}
}

func TestLoad_UnknownFieldsRejected(t *testing.T) {
	p := writeTmp(t, "c.yaml", `
listen_addr: :1
tenants_path: /t
bogus_field: true
`)
	_, err := Load(context.Background(), p)
	if err == nil {
		t.Fatal("expected unknown-field error")
	}
	if !strings.Contains(err.Error(), "bogus_field") {
		t.Errorf("error should mention unknown field: %v", err)
	}
}

func TestLoad_ByteCapEnforced(t *testing.T) {
	big := strings.Repeat("# padding\n", (1<<20)/10+5)
	body := "listen_addr: :1\ntenants_path: /t\n" + big
	p := writeTmp(t, "c.yaml", body)
	_, err := Load(context.Background(), p)
	if err == nil {
		t.Fatal("expected byte-cap error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("expected exceeds error, got %v", err)
	}
}

func TestLoad_MissingListenAddr(t *testing.T) {
	p := writeTmp(t, "c.yaml", `tenants_path: /t`)
	_, err := Load(context.Background(), p)
	if !errors.Is(err, ErrMissingListenAddr) {
		t.Errorf("want ErrMissingListenAddr, got %v", err)
	}
}

func TestLoad_MissingTenantsPath(t *testing.T) {
	p := writeTmp(t, "c.yaml", `listen_addr: :1`)
	_, err := Load(context.Background(), p)
	if !errors.Is(err, ErrMissingTenantsPath) {
		t.Errorf("want ErrMissingTenantsPath, got %v", err)
	}
}

func TestLoad_UnknownSharedStoreType(t *testing.T) {
	p := writeTmp(t, "c.yaml", `
listen_addr: :1
tenants_path: /t
shared_store:
  type: etcd
`)
	_, err := Load(context.Background(), p)
	if !errors.Is(err, ErrUnknownSharedStoreType) {
		t.Errorf("want ErrUnknownSharedStoreType, got %v", err)
	}
}

func TestValidate_SharedStoreAddrRequiredForRedis(t *testing.T) {
	p := writeTmp(t, "c.yaml", `
listen_addr: :1
tenants_path: /t
shared_store:
  type: redis
`)
	_, err := Load(context.Background(), p)
	if !errors.Is(err, ErrSharedStoreAddrMissing) {
		t.Errorf("want ErrSharedStoreAddrMissing, got %v", err)
	}

	p2 := writeTmp(t, "c2.yaml", `
listen_addr: :1
tenants_path: /t
shared_store:
  type: redis
  addr: 127.0.0.1:6379
`)
	if _, err := Load(context.Background(), p2); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidate_MaxTokenAgeBounds(t *testing.T) {
	cases := map[string]bool{
		`max_token_age: 30s`: true,  // too low
		`max_token_age: 48h`: true,  // too high
		`max_token_age: 60s`: false, // ok min
		`max_token_age: 24h`: false, // ok max
	}
	for clause, wantErr := range cases {
		body := "listen_addr: :1\ntenants_path: /t\nidentity:\n  " + clause + "\n"
		p := writeTmp(t, "c.yaml", body)
		_, err := Load(context.Background(), p)
		if wantErr && !errors.Is(err, ErrInvalidMaxTokenAge) {
			t.Errorf("%s: want ErrInvalidMaxTokenAge, got %v", clause, err)
		}
		if !wantErr && err != nil {
			t.Errorf("%s: unexpected err %v", clause, err)
		}
	}
}

func TestValidate_MaxClockSkewBounds(t *testing.T) {
	cases := map[string]bool{
		`max_clock_skew: -1s`:  true,
		`max_clock_skew: 120s`: true,
		`max_clock_skew: 0s`:   false, // default-fills to 60s
		`max_clock_skew: 60s`:  false,
	}
	for clause, wantErr := range cases {
		body := "listen_addr: :1\ntenants_path: /t\nidentity:\n  " + clause + "\n"
		p := writeTmp(t, "c.yaml", body)
		_, err := Load(context.Background(), p)
		if wantErr && !errors.Is(err, ErrInvalidMaxClockSkew) {
			t.Errorf("%s: want ErrInvalidMaxClockSkew, got %v", clause, err)
		}
		if !wantErr && err != nil {
			t.Errorf("%s: unexpected err %v", clause, err)
		}
	}
}

func TestLoad_FileMissing(t *testing.T) {
	_, err := Load(context.Background(), filepath.Join(t.TempDir(), "nope.yaml"))
	if err == nil {
		t.Fatal("expected read error")
	}
}

func TestLoad_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Load(ctx, "anything.yaml")
	if !errors.Is(err, context.Canceled) {
		t.Errorf("want context.Canceled, got %v", err)
	}
}

func FuzzConfigLoad(f *testing.F) {
	seeds := []string{
		"listen_addr: :1\ntenants_path: /t\n",
		"",
		"&a 1\n&b 2\n<< : *a\n", // merge-key canary
		"foo: &x [*x]\n",        // self-reference attempt
		"listen_addr: :1\ntenants_path: /t\nshared_store:\n  type: redis\n  addr: x\n",
		"listen_addr: :1\ntenants_path: /t\nidentity:\n  max_token_age: 1h\n",
		"listen_addr: :1\ntenants_path: /t\nunknown: true\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p := filepath.Join(t.TempDir(), "f.yaml")
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Skip()
		}
		// All we ask of the fuzzer: Load must not panic.
		_, _ = Load(context.Background(), p)
	})
}
