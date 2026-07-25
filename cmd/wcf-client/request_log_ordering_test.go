package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

type responseCommitObserver struct {
	header    http.Header
	body      bytes.Buffer
	status    int
	committed bool
	onCommit  func()
}

func (w *responseCommitObserver) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *responseCommitObserver) WriteHeader(status int) {
	if w.committed {
		return
	}
	w.committed = true
	w.status = status
	if w.onCommit != nil {
		w.onCommit()
	}
}

func (w *responseCommitObserver) Write(body []byte) (int, error) {
	if !w.committed {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(body)
}

type connectionWriteObserver struct {
	net.Conn
	wrote   bool
	onWrite func()
}

func (c *connectionWriteObserver) Write(body []byte) (int, error) {
	if !c.wrote {
		c.wrote = true
		if c.onWrite != nil {
			c.onWrite()
		}
	}
	return len(body), nil
}

func newRequestLogOrderingProxy(t *testing.T) *Proxy {
	t.Helper()
	cfg := &Config{path: filepath.Join(t.TempDir(), "client-config.json")}
	return NewProxy(cfg, nil)
}

func assertBlockedRequestLogged(t *testing.T, proxy *Proxy) {
	t.Helper()
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 || entries[0].Action != "blocked" || entries[0].Verdict != "block" {
		t.Fatalf("blocked response committed before its request log entry: %+v", entries)
	}
}

func TestPolicyBlocksAreLoggedBeforeResponseCommit(t *testing.T) {
	t.Run("plain application", func(t *testing.T) {
		proxy := newRequestLogOrderingProxy(t)
		request := httptest.NewRequest(http.MethodGet, "http://claude.ai/", nil)
		writer := &responseCommitObserver{onCommit: func() { assertBlockedRequestLogged(t, proxy) }}
		proxy.blockDestinationPolicy(writer, request, "claude.ai", "Claude", &BlockVerdict{
			Blocked: true, Rule: "application-policy", Reason: "Application blocked", Type: "application_block", Label: "Claude",
		})
		if writer.status != http.StatusForbidden {
			t.Fatalf("status = %d, want %d", writer.status, http.StatusForbidden)
		}
	})

	t.Run("plain unavailable inspection", func(t *testing.T) {
		proxy := newRequestLogOrderingProxy(t)
		request := httptest.NewRequest(http.MethodConnect, "http://claude.ai:443", nil)
		writer := &responseCommitObserver{onCommit: func() { assertBlockedRequestLogged(t, proxy) }}
		proxy.blockUnavailableInspection(writer, request, "claude.ai", "Claude", nil, "", "bundle-1", nil)
		if writer.status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want %d", writer.status, http.StatusServiceUnavailable)
		}
	})

	plainCases := []struct {
		name       string
		body       string
		wantStatus int
		enforcer   func(t *testing.T) *PolicyEnforcer
	}{
		{
			name:       "provider",
			body:       `{"model":"blocked-model","messages":[{"role":"user","content":"hello"}]}`,
			wantStatus: http.StatusForbidden,
			enforcer: func(t *testing.T) *PolicyEnforcer {
				return &PolicyEnforcer{
					roles:        []ClientRole{{Name: "it", Mode: "block", ModelsAllow: []string{"allowed-model"}}},
					assignedRole: "it",
				}
			},
		},
		{
			name:       "runtime rule",
			body:       `{"model":"allowed-model","messages":[{"role":"user","content":"board secret"}]}`,
			wantStatus: http.StatusForbidden,
			enforcer: func(t *testing.T) *PolicyEnforcer {
				bundle := validDesktopPolicyBundle()
				bundle.CustomRules = []clientCustomRule{{
					ID: "block-board-secret", Version: 1, Status: "active",
					ConfiguredAction: clientRuleBlock, EffectiveAction: clientRuleBlock, Priority: 10,
					Conditions: clientRuleConditions{Keywords: []string{"board secret"}},
				}}
				resealDesktopPolicyBundle(&bundle)
				validated, err := validateClientPolicyBundle(bundle)
				if err != nil {
					t.Fatal(err)
				}
				enforcer := NewPolicyEnforcer(nil)
				enforcer.applyPolicyBundle(validated)
				return enforcer
			},
		},
		{
			name:       "content",
			body:       `{"model":"allowed-model","messages":[{"role":"user","content":"sk-012345678901234567890123"}]}`,
			wantStatus: http.StatusForbidden,
			enforcer: func(t *testing.T) *PolicyEnforcer {
				return &PolicyEnforcer{
					roles:        []ClientRole{{Name: "it", Mode: "block", PIIPolicy: "block"}},
					assignedRole: "it",
				}
			},
		},
		{
			name:       "quota",
			body:       `{"model":"allowed-model","messages":[{"role":"user","content":"hello"}]}`,
			wantStatus: http.StatusTooManyRequests,
			enforcer: func(t *testing.T) *PolicyEnforcer {
				return &PolicyEnforcer{
					roles:        []ClientRole{{Name: "it", Mode: "monitor", TokensDay: 1}},
					assignedRole: "it",
				}
			},
		},
	}
	for _, test := range plainCases {
		t.Run("plain "+test.name, func(t *testing.T) {
			proxy := newRequestLogOrderingProxy(t)
			proxy.SetEnforcer(test.enforcer(t))
			request := httptest.NewRequest(http.MethodPost, "http://api.openai.com/v1/chat/completions", strings.NewReader(test.body))
			writer := &responseCommitObserver{onCommit: func() { assertBlockedRequestLogged(t, proxy) }}
			proxy.ServeHTTP(writer, request)
			if writer.status != test.wantStatus {
				t.Fatalf("status = %d, want %d", writer.status, test.wantStatus)
			}
		})
	}

	t.Run("mitm application", func(t *testing.T) {
		proxy := newRequestLogOrderingProxy(t)
		request := httptest.NewRequest(http.MethodPost, "https://claude.ai/api/chat", nil)
		conn := &connectionWriteObserver{onWrite: func() { assertBlockedRequestLogged(t, proxy) }}
		proxy.blockMITMDestinationPolicy(conn, request, "claude.ai", "Claude", &BlockVerdict{
			Blocked: true, Rule: "application-policy", Reason: "Application blocked", Type: "application_block", Label: "Claude",
		})
		if !conn.wrote {
			t.Fatal("MITM block response was not written")
		}
	})
}
