// client_auth.go — bearer-token authorization for the client-facing and
// org-provisioning endpoints. Tokens are gateway-signed (Ed25519) JWTs whose
// audience ("aifw://<tenant>") scopes them to a tenant and whose "roles" claim
// carries operator roles.
package main

import (
	"errors"
	"net/http"
	"strings"
)

// requestBearer returns the Bearer token from the Authorization header, or "".
func requestBearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
}

// authClientTenant verifies the request's Bearer token is a valid identity
// token scoped to rec's tenant (signature + audience). The returned error is
// mapped to 401 by callers; it is intentionally not surfaced to the client.
func (s *demoServer) authClientTenant(r *http.Request, rec *OrgRecord) error {
	token := requestBearer(r)
	if token == "" {
		return errors.New("missing bearer token")
	}
	_, err := s.verifyClientIdentityToken(r.Context(), rec, token)
	return err
}

// authOrgAdmin verifies the request carries a gateway-signed token bearing the
// "admin" role. Used to gate tenant provisioning.
func (s *demoServer) authOrgAdmin(r *http.Request) error {
	token := requestBearer(r)
	if token == "" {
		return errors.New("missing bearer token")
	}
	claims, err := s.rt.orgSigner.VerifyJWT(token)
	if err != nil {
		return err
	}
	if !claimRolesContains(claims["roles"], "admin") {
		return errors.New("admin role required")
	}
	return nil
}

// authOnboardingUser authorizes SELF-SERVICE org provisioning: the caller must
// be an authenticated user by any supported login — the built-in admin's
// gateway-signed token, or a Google/Firebase ID token from the Gmail login. It
// must NOT require a pre-existing admin token for a specific org, because the
// org doesn't exist yet (chicken-and-egg); whoever provisions becomes its admin.
func (s *demoServer) authOnboardingUser(r *http.Request) error {
	token := requestBearer(r)
	if token == "" {
		return errors.New("login required")
	}
	// Built-in admin login (handleAuthLogin) issues a gateway-signed token.
	if _, err := s.rt.orgSigner.VerifyJWT(token); err == nil {
		return nil
	}
	// Gmail / Google login issues a Firebase ID token.
	if _, err := verifyFirebaseToken(r.Context(), token); err == nil {
		return nil
	}
	return errors.New("invalid or unrecognized login token")
}

// claimRolesContains reports whether a JWT "roles" claim (string array, decoded
// as []string or []any) contains want.
func claimRolesContains(roles any, want string) bool {
	switch v := roles.(type) {
	case []string:
		for _, s := range v {
			if s == want {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}
