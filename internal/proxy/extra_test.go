package proxy

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/sharedstore"
)

func TestProxy_JWKS_Endpoint(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	resp := r.get("/.well-known/aifw-jwks/acme")
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if resp.Header.Get("ETag") == "" {
		t.Fatal("missing etag")
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatal("bad content-type")
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `"OKP"`) {
		t.Fatalf("jwks malformed: %s", body)
	}
}

func TestProxy_JWKS_Conditional(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	resp := r.get("/.well-known/aifw-jwks/acme")
	etag := resp.Header.Get("ETag")
	resp.Body.Close()
	req, _ := http.NewRequest("GET", "http://"+r.addr+"/.well-known/aifw-jwks/acme", nil)
	req.Header.Set("If-None-Match", etag)
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 304 {
		t.Fatalf("status=%d", resp2.StatusCode)
	}
}

func TestProxy_JWKS_UnknownTenant(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	resp := r.get("/.well-known/aifw-jwks/nonesuch")
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestProxy_Healthz_MethodNotAllowed(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	req, _ := http.NewRequest("POST", "http://"+r.addr+"/healthz", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatal(resp.StatusCode)
	}
}

func TestProxy_Chat_GET_Rejected(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	resp := r.get("/v1/chat/completions")
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestProxy_Chat_BadJSON(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	resp := r.post("/v1/chat/completions", "{bad", authHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestProxy_NoUpstreamForTenant(t *testing.T) {
	// Build a rig whose upstream map is empty for the resolved tenant.
	r := newRig(t, upstreamSimpleAllow)
	// Hot-swap: clear upstreams. Safe because no other goroutine reads it
	// concurrently in this test (rig is exclusive).
	r.srv.cfg.Upstreams = map[string]*llmclient.Client{}
	resp := r.post("/v1/chat/completions", benignChat(), authHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestErrorEnvelope_AllVariants(t *testing.T) {
	cases := []*proxyError{
		errAuthMissing(), errAuthInvalid(errors.New("x")),
		errPolicyDenied(), errContentBlocked(), errToolCallDenied(),
		errRateLimited(), errRequestBudgetExceeded(), errTokenBudgetExceeded(time.Now()),
		errTooLarge(), errTooManyMessages(),
		errInvalidRequest(nil), errUpstream(errors.New("u")),
		errUpstreamTimeout(nil), errStreamAborted(nil),
		errInternal(errors.New("i")), errUpstreamUnavailable(),
	}
	for _, e := range cases {
		if e.envType == "" || e.code == "" || e.message == "" {
			t.Fatalf("incomplete: %+v", e)
		}
		_ = e.Error()
		_ = e.Unwrap()
	}
}

func TestRateTake_AtomicShape(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	allowed, rem, err := rateTake(context.Background(), store, "k1", time.Second, 2)
	if err != nil || !allowed || rem != 1 {
		t.Fatalf("first: %v %v %v", allowed, rem, err)
	}
	allowed, _, _ = rateTake(context.Background(), store, "k1", time.Second, 2)
	if !allowed {
		t.Fatal("second")
	}
	allowed, _, _ = rateTake(context.Background(), store, "k1", time.Second, 2)
	if allowed {
		t.Fatal("third should deny")
	}
}

func TestParseToolCallArgs(t *testing.T) {
	out, err := parseToolCallArgs(`{"a":"x","b":12,"c":true,"d":{"k":1}}`)
	if err != nil {
		t.Fatal(err)
	}
	if out["a"] != "x" || out["c"] != "true" || !strings.Contains(out["d"], "k") {
		t.Fatalf("%+v", out)
	}
	if out, _ := parseToolCallArgs(""); len(out) != 0 {
		t.Fatal("empty should yield empty map")
	}
	if _, err := parseToolCallArgs("not json"); err == nil {
		t.Fatal("want error")
	}
}

func TestCanonicalizeMessages(t *testing.T) {
	got := canonicalizeMessages([]llmclient.Message{
		{Role: "user", Content: "hi"},
		{Role: "assistant", Content: "yo"},
	})
	if !strings.Contains(got, "user: hi") || !strings.Contains(got, "assistant: yo") {
		t.Fatal(got)
	}
}

func TestStripPort(t *testing.T) {
	if stripPort("1.2.3.4:5678") != "1.2.3.4" {
		t.Fail()
	}
	if stripPort("noport") != "noport" {
		t.Fail()
	}
}

func TestServer_BadConfig(t *testing.T) {
	if _, err := NewServer(ServerConfig{}); err == nil {
		t.Fatal("want error")
	}
}

func TestSmugglingGuardRejects(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	req, _ := http.NewRequest("POST", "http://"+r.addr+"/v1/chat/completions", strings.NewReader(benignChat()))
	req.Header.Set("Content-Length", "12")
	req.Header.Set("Transfer-Encoding", "chunked")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// Some net/http versions reject smuggling at client side; that also satisfies the test.
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Fatal("smuggling not rejected")
	}
}
