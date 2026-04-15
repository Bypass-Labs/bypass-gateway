package identity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aifw/aifw/internal/tenant"
)

func TestHeaders_StripsOnUntrustedListener(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		for _, h := range forwardedHeaders {
			if v := r.Header.Get(h); v != "" {
				t.Errorf("%s not stripped: %q", h, v)
			}
		}
	})
	mw := StripUntrustedHeaders(next)
	r := httptest.NewRequest("GET", "/", nil)
	for _, h := range forwardedHeaders {
		r.Header.Set(h, "leaked")
	}
	w := httptest.NewRecorder()
	mw.ServeHTTP(w, r)
	if !called {
		t.Error("next not called")
	}
}

func TestHeaders_StripSkippedOnTrustedContext(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Header.Get("X-Forwarded-User") != "alice" {
			t.Error("trusted listener header not preserved")
		}
	})
	mw := StripUntrustedHeaders(next)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-User", "alice")
	r = r.WithContext(markTrustedListener(context.Background()))
	mw.ServeHTTP(httptest.NewRecorder(), r)
	if !called {
		t.Error("next not called")
	}
}

func TestHeaders_AcceptedOnlyOnMTLSPinnedListener(t *testing.T) {
	tn := baseTenant()
	tn.HeaderMode.Enabled = true
	ts, _ := tenant.NewMemoryStore([]*tenant.Tenant{tn})
	hr := NewHeaderResolver(ts)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-Forwarded-User", "alice")
	r.Header.Set("X-Forwarded-Tenant", "acme")
	// Untrusted context.
	_, err := hr.Resolve(context.Background(), r)
	if !errors.Is(err, ErrUntrustedListener) {
		t.Errorf("untrusted: want ErrUntrustedListener, got %v", err)
	}
	// Trusted context.
	id, err := hr.Resolve(markTrustedListener(context.Background()), r)
	if err != nil {
		t.Fatalf("trusted: %v", err)
	}
	if id.Sub != "alice" || id.Tenant != "acme" {
		t.Errorf("bad id: %+v", id)
	}
}

func TestHeaders_NoCredentialsWhenNoHeaders(t *testing.T) {
	tn := baseTenant()
	ts, _ := tenant.NewMemoryStore([]*tenant.Tenant{tn})
	hr := NewHeaderResolver(ts)
	r := httptest.NewRequest("GET", "/", nil)
	_, err := hr.Resolve(context.Background(), r)
	if !errors.Is(err, ErrNoCredentials) {
		t.Errorf("want ErrNoCredentials, got %v", err)
	}
}
