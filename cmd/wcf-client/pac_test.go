package main

import (
	"strings"
	"testing"
)

// TestPACScript_RoutesOnlyAIHosts proves the PAC sends every known AI host to
// the proxy and everything else DIRECT — the selective routing that keeps a
// dead proxy from killing all internet (only AI hosts depend on it).
func TestPACScript_RoutesOnlyAIHosts(t *testing.T) {
	const addr = "localhost:8400"
	pac := pacScript(addr)

	if !strings.Contains(pac, "function FindProxyForURL(url, host)") {
		t.Fatalf("PAC missing FindProxyForURL entry point:\n%s", pac)
	}
	// Everything not matched must fall through to DIRECT.
	if !strings.Contains(pac, `return "DIRECT";`) {
		t.Errorf("PAC has no DIRECT default — non-AI traffic would not fail open")
	}
	// AI hosts must be routed to the proxy, fail-closed (no "; DIRECT").
	if !strings.Contains(pac, `return "PROXY `+addr+`";`) {
		t.Errorf("PAC does not route AI hosts to proxy %q:\n%s", addr, pac)
	}
	if strings.Contains(pac, `PROXY `+addr+`; DIRECT`) {
		t.Errorf("AI hosts should be fail-closed (no DIRECT fallback), got fail-open")
	}

	// Every host the proxy actually intercepts must be in the PAC, or that
	// host's traffic would silently bypass inspection.
	for host := range aiHosts {
		if !strings.Contains(pac, `host == "`+host+`"`) {
			t.Errorf("PAC missing AI host %q", host)
		}
	}

	// A non-AI host must NOT be named in the PAC (it relies on the DIRECT default).
	if strings.Contains(pac, "example.com") {
		t.Errorf("PAC unexpectedly references a non-AI host")
	}
}

// TestPACScript_HonorsProxyAddr verifies a custom proxy address is reflected.
func TestPACScript_HonorsProxyAddr(t *testing.T) {
	pac := pacScript("127.0.0.1:9999")
	if !strings.Contains(pac, `return "PROXY 127.0.0.1:9999";`) {
		t.Errorf("PAC did not honor custom proxy address:\n%s", pac)
	}
}
