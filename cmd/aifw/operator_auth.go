package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/aifw/aifw/internal/controlplane"
)

const (
	defaultOperatorTokenEnv       = "AIFW_OPERATOR_TOKEN"
	defaultOperatorTokenSHA256Env = "AIFW_OPERATOR_TOKEN_SHA256"
	minOperatorTokenBytes         = 32
)

type operatorAuthenticator struct {
	credentials []operatorCredential
	logger      *slog.Logger
}

type operatorCredential struct {
	hash      []byte
	principal controlplane.Principal
}

func newOperatorAuthenticator(cfg operatorAuthConfig, logger *slog.Logger) (*operatorAuthenticator, error) {
	if logger == nil {
		logger = slog.Default()
	}
	envName := strings.TrimSpace(cfg.BearerTokenEnv)
	if envName == "" {
		envName = defaultOperatorTokenEnv
	}

	var credentials []operatorCredential
	topPrincipal := newOperatorPrincipal("", cfg.Tenants, cfg.Roles, true)
	addCredential := func(hash []byte, principal controlplane.Principal) {
		if strings.TrimSpace(principal.Subject) == "" {
			principal.Subject = operatorCredentialSubject(hash)
		}
		credentials = append(credentials, operatorCredential{hash: hash, principal: principal})
	}

	if token := strings.TrimSpace(cfg.BearerToken); token != "" {
		h, err := hashOperatorToken(token)
		if err != nil {
			return nil, err
		}
		addCredential(h, topPrincipal)
	}
	if envName != "" {
		if token := strings.TrimSpace(os.Getenv(envName)); token != "" {
			h, err := hashOperatorToken(token)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", envName, err)
			}
			p := topPrincipal
			if p.Subject == "" {
				p.Subject = envName
			}
			addCredential(h, p)
		}
	}

	if cfg.BearerTokenSHA256 != "" {
		h, err := decodeOperatorTokenHash(cfg.BearerTokenSHA256)
		if err != nil {
			return nil, err
		}
		addCredential(h, topPrincipal)
	}
	if envHash := strings.TrimSpace(os.Getenv(defaultOperatorTokenSHA256Env)); envHash != "" {
		h, err := decodeOperatorTokenHash(envHash)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", defaultOperatorTokenSHA256Env, err)
		}
		p := topPrincipal
		if p.Subject == "" {
			p.Subject = defaultOperatorTokenSHA256Env
		}
		addCredential(h, p)
	}

	for i, tc := range cfg.Tokens {
		p := newOperatorPrincipal(tc.Name, tc.Tenants, tc.Roles, false)
		tokenEnv := strings.TrimSpace(tc.BearerTokenEnv)
		if tokenEnv == "" {
			tokenEnv = fmt.Sprintf("operator_auth.tokens[%d]", i)
		}
		if token := strings.TrimSpace(tc.BearerToken); token != "" {
			h, err := hashOperatorToken(token)
			if err != nil {
				return nil, err
			}
			addCredential(h, p)
		}
		if strings.TrimSpace(tc.BearerTokenEnv) != "" {
			if token := strings.TrimSpace(os.Getenv(strings.TrimSpace(tc.BearerTokenEnv))); token != "" {
				h, err := hashOperatorToken(token)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", strings.TrimSpace(tc.BearerTokenEnv), err)
				}
				p2 := p
				if p2.Subject == "" {
					p2.Subject = strings.TrimSpace(tc.BearerTokenEnv)
				}
				addCredential(h, p2)
			}
		}
		if tc.BearerTokenSHA256 != "" {
			h, err := decodeOperatorTokenHash(tc.BearerTokenSHA256)
			if err != nil {
				return nil, fmt.Errorf("%s bearer_token_sha256: %w", tokenEnv, err)
			}
			addCredential(h, p)
		}
	}

	if len(credentials) == 0 {
		return nil, fmt.Errorf("operator_auth: set bearer_token, bearer_token_sha256, %s, or %s before enabling dashboard/GDPR/setup routes",
			defaultOperatorTokenEnv, defaultOperatorTokenSHA256Env)
	}
	return &operatorAuthenticator{credentials: credentials, logger: logger}, nil
}

func hashOperatorToken(token string) ([]byte, error) {
	if len(token) < minOperatorTokenBytes {
		return nil, fmt.Errorf("operator bearer token must be at least %d bytes", minOperatorTokenBytes)
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:], nil
}

func decodeOperatorTokenHash(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("operator bearer_token_sha256 must be 64 hex chars: %w", err)
	}
	if len(b) != sha256.Size {
		return nil, fmt.Errorf("operator bearer_token_sha256 must decode to %d bytes", sha256.Size)
	}
	return b, nil
}

func (a *operatorAuthenticator) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := a.authenticate(r)
		if !ok {
			a.logger.Warn("operator_auth_rejected", "path", r.URL.Path)
			writeOperatorAuthError(w)
			return
		}
		if !operatorRouteAllowed(principal, r) {
			a.logger.Warn("operator_auth_forbidden", "path", r.URL.Path, "operator", principal.Subject)
			writeOperatorForbidden(w)
			return
		}
		if status, message, ok := operatorRouteTenantAllowed(principal, r); !ok {
			a.logger.Warn("operator_auth_tenant_forbidden", "path", r.URL.Path, "operator", principal.Subject)
			writeOperatorDenied(w, status, message)
			return
		}
		next.ServeHTTP(w, r.WithContext(controlplane.WithPrincipal(r.Context(), principal)))
	})
}

func (a *operatorAuthenticator) authorized(r *http.Request) bool {
	_, ok := a.authenticate(r)
	return ok
}

func (a *operatorAuthenticator) authenticate(r *http.Request) (controlplane.Principal, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return controlplane.Principal{}, false
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return controlplane.Principal{}, false
	}
	sum := sha256.Sum256([]byte(token))
	for _, c := range a.credentials {
		if subtle.ConstantTimeCompare(sum[:], c.hash) == 1 {
			return c.principal, true
		}
	}
	return controlplane.Principal{}, false
}

func writeOperatorAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="aifw-operator"`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": "operator authentication required",
	})
}

func writeOperatorForbidden(w http.ResponseWriter) {
	writeOperatorDenied(w, http.StatusForbidden, "operator token is not permitted for this route")
}

func writeOperatorDenied(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": message,
	})
}

func newOperatorPrincipal(subject string, tenants, roles []string, legacyAllTenants bool) controlplane.Principal {
	p := controlplane.Principal{Subject: strings.TrimSpace(subject)}
	for _, role := range roles {
		role = strings.ToLower(strings.TrimSpace(role))
		if role != "" {
			p.Roles = append(p.Roles, role)
		}
	}
	if len(p.Roles) == 0 {
		if legacyAllTenants {
			p.Roles = []string{"admin"}
		} else {
			p.Roles = []string{"viewer"}
		}
	}
	for _, tenant := range tenants {
		tenant = strings.TrimSpace(tenant)
		if tenant == "" {
			continue
		}
		if tenant == "*" {
			p.AllTenants = true
			continue
		}
		p.Tenants = append(p.Tenants, tenant)
	}
	if legacyAllTenants && len(p.Tenants) == 0 {
		p.AllTenants = true
	}
	return p
}

func operatorCredentialSubject(hash []byte) string {
	fp := hex.EncodeToString(hash)
	if len(fp) > 16 {
		fp = fp[:16]
	}
	return "operator:" + fp
}

func operatorRouteAllowed(p controlplane.Principal, r *http.Request) bool {
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/api/setup/"):
		return p.HasAnyRole("setup")
	case path == "/setup" || strings.HasPrefix(path, "/setup/"):
		return p.HasAnyRole("setup")
	case path == "/api/dashboard/gdpr/erase":
		return p.HasAnyRole("gdpr")
	case path == "/api/dashboard/gdpr/certificates":
		return p.HasAnyRole("gdpr")
	case path == "/api/dashboard/export":
		return p.HasAnyRole("trainer")
	case path == "/api/dashboard/distill" && r.Method != http.MethodGet:
		return p.HasAnyRole("trainer")
	case strings.HasPrefix(path, "/api/dashboard/"):
		return p.HasAnyRole("viewer", "dashboard", "gdpr", "trainer")
	case path == "/dashboard" || strings.HasPrefix(path, "/dashboard/"):
		return p.HasAnyRole("viewer", "dashboard", "gdpr", "trainer")
	default:
		return p.HasAnyRole("admin")
	}
}

func operatorRouteTenantAllowed(p controlplane.Principal, r *http.Request) (int, string, bool) {
	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		tenant = r.URL.Query().Get("tenant_id")
	}
	if r.URL.Path == "/api/dashboard/feed" && tenant == "" {
		return http.StatusBadRequest, "tenant required", false
	}
	if tenant != "" && !p.AllowsTenant(tenant) {
		return http.StatusForbidden, "tenant forbidden", false
	}
	return http.StatusOK, "", true
}

func protectedExtraRoutes(cfg operatorAuthConfig, logger *slog.Logger, register func(*http.ServeMux), prefixes ...string) (func(*http.ServeMux), error) {
	if register == nil || len(prefixes) == 0 {
		return nil, nil
	}
	auth, err := newOperatorAuthenticator(cfg, logger)
	if err != nil {
		return nil, err
	}
	return func(mux *http.ServeMux) {
		protected := http.NewServeMux()
		register(protected)
		h := auth.wrap(protected)
		for _, prefix := range prefixes {
			mux.Handle(prefix, h)
		}
	}, nil
}
