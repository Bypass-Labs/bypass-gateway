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
	assertPACStructure(t, pac)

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

func TestPACScriptFullCoverageIncludesWebSocketsAndEmptyInventoryIsValid(t *testing.T) {
	pac := pacScriptForPolicy("127.0.0.1:8400", nil, []string{"localhost"}, true)
	assertPACStructure(t, pac)
	if strings.Contains(pac, "if ()") {
		t.Fatalf("empty inventory produced invalid PAC syntax:\n%s", pac)
	}
	for _, scheme := range []string{`"http:"`, `"https:"`, `"ws:"`, `"wss:"`} {
		if !strings.Contains(pac, scheme) {
			t.Fatalf("full coverage PAC is missing %s:\n%s", scheme, pac)
		}
	}
	if !strings.Contains(pac, `host == "localhost"`) {
		t.Fatalf("infrastructure bypass missing from full coverage PAC:\n%s", pac)
	}
}

func TestPACScriptFullCoverageKeepsProductionRecoveryDirect(t *testing.T) {
	pac := pacScriptForPolicy(
		"127.0.0.1:8400",
		[]string{"api.openai.com"},
		append([]string{"localhost"}, productionControlPlaneHosts...),
		true,
	)
	assertPACStructure(t, pac)

	for _, host := range []string{"gateway.webcook.app", "gateway.bypasslabs.ai"} {
		bypass := strings.Index(pac, `host == "`+host+`"`)
		fullCoverage := strings.Index(pac, `url.substring(0, 6) == "https:"`)
		if bypass < 0 || fullCoverage < 0 || bypass > fullCoverage {
			t.Fatalf("control-plane bypass for %s must precede fail-closed capture:\n%s", host, pac)
		}
	}
	if !strings.Contains(pac, `return "PROXY 127.0.0.1:8400";`) {
		t.Fatalf("provider traffic no longer routes through the fail-closed proxy:\n%s", pac)
	}
}

func assertPACStructure(t *testing.T, pac string) {
	t.Helper()
	direct := strings.LastIndex(pac, `return "DIRECT";`)
	if direct < 0 {
		t.Fatalf("PAC is missing its DIRECT fallback:\n%s", pac)
	}

	depth := 0
	directDepth := -1
	for index, char := range pac {
		if index == direct {
			directDepth = depth
		}
		switch char {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				t.Fatalf("PAC closes a block before it is opened:\n%s", pac)
			}
		}
	}
	if depth != 0 {
		t.Fatalf("PAC has unbalanced braces (depth %d):\n%s", depth, pac)
	}
	if directDepth != 1 {
		t.Fatalf("PAC DIRECT fallback is outside FindProxyForURL (depth %d):\n%s", directDepth, pac)
	}
}
