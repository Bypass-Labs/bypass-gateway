package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/aifw/aifw/internal/controlplane"
)

func testOperatorAuthLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func clearOperatorAuthEnv(t *testing.T) {
	t.Helper()
	t.Setenv(defaultOperatorTokenEnv, "")
	t.Setenv(defaultOperatorTokenSHA256Env, "")
}

func TestOperatorAuthenticator_RequiresConfiguredToken(t *testing.T) {
	clearOperatorAuthEnv(t)

	_, err := newOperatorAuthenticator(operatorAuthConfig{}, testOperatorAuthLogger())
	if err == nil {
		t.Fatal("newOperatorAuthenticator succeeded without a configured token")
	}
	if !strings.Contains(err.Error(), "operator_auth") {
		t.Fatalf("error = %q, want operator_auth guidance", err.Error())
	}
}

func TestOperatorAuthenticator_RejectsShortConfiguredToken(t *testing.T) {
	clearOperatorAuthEnv(t)

	_, err := newOperatorAuthenticator(operatorAuthConfig{BearerToken: "short"}, testOperatorAuthLogger())
	if err == nil {
		t.Fatal("newOperatorAuthenticator accepted a short bearer token")
	}
	if !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("error = %q, want minimum token length guidance", err.Error())
	}
}

func TestOperatorAuthenticator_BearerToken(t *testing.T) {
	clearOperatorAuthEnv(t)
	token := strings.Repeat("a", minOperatorTokenBytes)
	auth, err := newOperatorAuthenticator(operatorAuthConfig{BearerToken: token}, testOperatorAuthLogger())
	if err != nil {
		t.Fatalf("newOperatorAuthenticator: %v", err)
	}

	handler := auth.wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	tests := []struct {
		name   string
		header string
		want   int
	}{
		{name: "missing", want: http.StatusUnauthorized},
		{name: "wrong", header: "Bearer " + strings.Repeat("b", minOperatorTokenBytes), want: http.StatusUnauthorized},
		{name: "correct", header: "Bearer " + token, want: http.StatusNoContent},
		{name: "case insensitive scheme", header: "bearer " + token, want: http.StatusNoContent},
		{name: "extra token data", header: "Bearer " + token + " suffix", want: http.StatusUnauthorized},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
			if tt.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") == "" {
				t.Fatal("unauthorized response missing WWW-Authenticate header")
			}
		})
	}
}

func TestOperatorAuthenticator_SHA256Env(t *testing.T) {
	clearOperatorAuthEnv(t)
	token := strings.Repeat("z", minOperatorTokenBytes+8)
	sum := sha256.Sum256([]byte(token))
	t.Setenv(defaultOperatorTokenSHA256Env, hex.EncodeToString(sum[:]))

	auth, err := newOperatorAuthenticator(operatorAuthConfig{}, testOperatorAuthLogger())
	if err != nil {
		t.Fatalf("newOperatorAuthenticator: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/stats", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if !auth.authorized(req) {
		t.Fatal("hash configured via environment did not authorize matching bearer token")
	}
}

func TestProtectedExtraRoutes_ProtectsDashboardPrefix(t *testing.T) {
	clearOperatorAuthEnv(t)
	token := strings.Repeat("d", minOperatorTokenBytes)

	extraRoutes, err := protectedExtraRoutes(
		operatorAuthConfig{BearerToken: token},
		testOperatorAuthLogger(),
		func(mux *http.ServeMux) {
			mux.HandleFunc("/api/dashboard/stats", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
		},
		"/api/dashboard/",
	)
	if err != nil {
		t.Fatalf("protectedExtraRoutes: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	extraRoutes(mux)

	tests := []struct {
		name   string
		path   string
		header string
		want   int
	}{
		{name: "dashboard missing auth", path: "/api/dashboard/stats", want: http.StatusUnauthorized},
		{name: "dashboard wrong auth", path: "/api/dashboard/stats", header: "Bearer " + strings.Repeat("x", minOperatorTokenBytes), want: http.StatusUnauthorized},
		{name: "dashboard correct auth", path: "/api/dashboard/stats", header: "Bearer " + token, want: http.StatusNoContent},
		{name: "proxy route unaffected", path: "/v1/chat/completions", want: http.StatusAccepted},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestProtectedExtraRoutes_ProtectsEmbeddedStaticUI(t *testing.T) {
	clearOperatorAuthEnv(t)
	viewerToken := strings.Repeat("v", minOperatorTokenBytes)
	setupToken := strings.Repeat("s", minOperatorTokenBytes)

	extraRoutes, err := protectedExtraRoutes(
		operatorAuthConfig{Tokens: []operatorTokenConfig{
			{Name: "viewer", BearerToken: viewerToken, Roles: []string{"viewer"}, Tenants: []string{"acme"}},
			{Name: "setup", BearerToken: setupToken, Roles: []string{"setup"}, Tenants: []string{"acme"}},
		}},
		testOperatorAuthLogger(),
		func(mux *http.ServeMux) {
			files := http.FS(fstest.MapFS{"index.html": {Data: []byte("ok")}})
			registerEmbeddedUI(mux, "/dashboard", files)
			registerEmbeddedUI(mux, "/setup", files)
		},
		"/dashboard", "/dashboard/", "/setup", "/setup/",
	)
	if err != nil {
		t.Fatalf("protectedExtraRoutes: %v", err)
	}

	mux := http.NewServeMux()
	extraRoutes(mux)

	tests := []struct {
		name  string
		path  string
		token string
		want  int
		body  string
	}{
		{name: "dashboard missing auth", path: "/dashboard/", want: http.StatusUnauthorized},
		{name: "dashboard viewer static", path: "/dashboard/", token: viewerToken, want: http.StatusOK, body: "ok"},
		{name: "dashboard redirects to slash", path: "/dashboard", token: viewerToken, want: http.StatusTemporaryRedirect},
		{name: "setup rejects viewer", path: "/setup/", token: viewerToken, want: http.StatusForbidden},
		{name: "setup static", path: "/setup/", token: setupToken, want: http.StatusOK, body: "ok"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			if tt.token != "" {
				req.Header.Set("Authorization", "Bearer "+tt.token)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tt.want, rec.Body.String())
			}
			if tt.body != "" && !strings.Contains(rec.Body.String(), tt.body) {
				t.Fatalf("body = %q, want contains %q", rec.Body.String(), tt.body)
			}
		})
	}
}

func TestProtectedExtraRoutes_ProtectsMethodQualifiedSetupPrefix(t *testing.T) {
	clearOperatorAuthEnv(t)
	token := strings.Repeat("s", minOperatorTokenBytes)

	extraRoutes, err := protectedExtraRoutes(
		operatorAuthConfig{BearerToken: token},
		testOperatorAuthLogger(),
		func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/setup/start", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
		},
		"/api/setup/",
	)
	if err != nil {
		t.Fatalf("protectedExtraRoutes: %v", err)
	}

	mux := http.NewServeMux()
	extraRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/api/setup/start", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/setup/start", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("authorized status = %d, want %d", rec.Code, http.StatusNoContent)
	}
}

func TestProtectedExtraRoutes_EnforcesScopedTenantQuery(t *testing.T) {
	clearOperatorAuthEnv(t)
	token := strings.Repeat("v", minOperatorTokenBytes)

	extraRoutes, err := protectedExtraRoutes(
		operatorAuthConfig{Tokens: []operatorTokenConfig{{
			Name:        "acme-viewer",
			BearerToken: token,
			Roles:       []string{"viewer"},
			Tenants:     []string{"acme"},
		}}},
		testOperatorAuthLogger(),
		func(mux *http.ServeMux) {
			mux.HandleFunc("/api/dashboard/stats", func(w http.ResponseWriter, r *http.Request) {
				p, ok := controlplane.PrincipalFromContext(r.Context())
				if !ok || p.Subject != "acme-viewer" {
					t.Fatalf("principal missing or wrong: %#v ok=%v", p, ok)
				}
				w.WriteHeader(http.StatusNoContent)
			})
		},
		"/api/dashboard/",
	)
	if err != nil {
		t.Fatalf("protectedExtraRoutes: %v", err)
	}

	mux := http.NewServeMux()
	extraRoutes(mux)

	tests := []struct {
		name string
		path string
		want int
	}{
		{name: "allowed tenant", path: "/api/dashboard/stats?tenant=acme", want: http.StatusNoContent},
		{name: "forbidden tenant", path: "/api/dashboard/stats?tenant=globex", want: http.StatusForbidden},
		{name: "feed requires tenant", path: "/api/dashboard/feed", want: http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}

func TestProtectedExtraRoutes_EnforcesRouteRoles(t *testing.T) {
	clearOperatorAuthEnv(t)
	viewerToken := strings.Repeat("r", minOperatorTokenBytes)
	setupToken := strings.Repeat("u", minOperatorTokenBytes)

	extraRoutes, err := protectedExtraRoutes(
		operatorAuthConfig{Tokens: []operatorTokenConfig{
			{Name: "viewer", BearerToken: viewerToken, Roles: []string{"viewer"}, Tenants: []string{"*"}},
			{Name: "setup", BearerToken: setupToken, Roles: []string{"setup"}, Tenants: []string{"acme"}},
		}},
		testOperatorAuthLogger(),
		func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/setup/start", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			mux.HandleFunc("/api/dashboard/export", func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
		},
		"/api/setup/",
		"/api/dashboard/",
	)
	if err != nil {
		t.Fatalf("protectedExtraRoutes: %v", err)
	}

	mux := http.NewServeMux()
	extraRoutes(mux)

	tests := []struct {
		name   string
		method string
		path   string
		token  string
		want   int
	}{
		{name: "viewer cannot setup", method: http.MethodPost, path: "/api/setup/start", token: viewerToken, want: http.StatusForbidden},
		{name: "setup can setup", method: http.MethodPost, path: "/api/setup/start", token: setupToken, want: http.StatusNoContent},
		{name: "viewer cannot export training data", method: http.MethodPost, path: "/api/dashboard/export", token: viewerToken, want: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			req.Header.Set("Authorization", "Bearer "+tt.token)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.want, rec.Body.String())
			}
		})
	}
}
