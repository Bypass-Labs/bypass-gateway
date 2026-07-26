// client_auth.go -- bearer-token authorization for client, onboarding, and
// demo control-plane endpoints.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/controlplane"
	jwtv5 "github.com/golang-jwt/jwt/v5"
)

type verifiedIdentity struct {
	Email      string
	TenantID   string
	Roles      []string
	AuthSource string
	Gateway    bool
	IssuedAt   time.Time
}

var (
	errClientAuthUnavailable   = errors.New("client authentication unavailable")
	errControlPlaneUnavailable = errors.New("control-plane authentication unavailable")
)

// requestBearer returns a single Bearer credential. It rejects token suffixes,
// embedded whitespace, and malformed schemes instead of passing ambiguous
// credentials to a verifier.
func requestBearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	parts := strings.Fields(strings.TrimSpace(values[0]))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return parts[1]
}

// authClientDevice verifies a normal client access token and binds the request
// to the stable device_id carried in its signed claims.
func (s *demoServer) authClientDevice(r *http.Request, rec *OrgRecord, deviceID string) error {
	if !validDeviceID.MatchString(deviceID) {
		return errors.New("invalid device scope")
	}
	if s == nil || s.rt == nil || rec == nil || s.rt.orgSigner == nil || s.rt.fleetStore == nil {
		return errClientAuthUnavailable
	}
	token := requestBearer(r)
	if token == "" {
		return errors.New("missing bearer token")
	}
	claims, err := s.verifyClientIdentityToken(r.Context(), rec, token)
	if err != nil {
		return err
	}
	claimDeviceID, _ := claims["device_id"].(string)
	if claimDeviceID == "" || claimDeviceID != deviceID {
		return errors.New("device scope mismatch")
	}
	active, lookupErr := s.deviceCredentialAuthorized(r.Context(), rec.TenantID, deviceID, claims[deviceCredentialClaim])
	if lookupErr != nil {
		return fmt.Errorf("%w: %v", errClientAuthUnavailable, lookupErr)
	}
	if !active {
		return errors.New("device is not active")
	}
	return nil
}

// deviceCredentialAuthorized binds a device JWT to the current enrollment
// generation. Only migrated legacy rows accept a missing claim; recovery rows
// accept no token until enrollment replaces the marker with a fresh UUID.
func (s *demoServer) deviceCredentialAuthorized(ctx context.Context, tenantID, deviceID string, claim any) (bool, error) {
	if s == nil || s.rt == nil || s.rt.fleetStore == nil {
		return false, errClientAuthUnavailable
	}
	stored, active, err := s.rt.fleetStore.DeviceCredentialContext(ctx, tenantID, deviceID)
	if err != nil || !active {
		return false, err
	}
	if stored == legacyDeviceCredentialID {
		return claim == nil, nil
	}
	if stored == recoveryDeviceCredentialID || !isIssuedDeviceCredentialID(stored) {
		return false, nil
	}
	credentialID, ok := claim.(string)
	return ok && credentialID == stored, nil
}

// authOnboardingUser verifies the login token and returns the identity that was
// actually signed by the gateway or Firebase. Callers must bind user-supplied
// email fields to Email rather than trusting the request body/query string.
func (s *demoServer) authOnboardingUser(r *http.Request) (verifiedIdentity, error) {
	token := requestBearer(r)
	if token == "" {
		return verifiedIdentity{}, errors.New("login required")
	}

	if s.rt != nil && s.rt.orgSigner != nil {
		if claims, err := s.rt.orgSigner.VerifyJWT(token); err == nil {
			if use, _ := claims["token_use"].(string); use != "" && use != tokenUseAccess {
				return verifiedIdentity{}, errors.New("gateway token scope is not valid for onboarding")
			}
			if deviceID, _ := claims["device_id"].(string); deviceID != "" {
				return verifiedIdentity{}, errors.New("device token is not valid for onboarding")
			}
			authSource, err := webAuthSourceClaim(claims["auth_source"])
			if err != nil {
				return verifiedIdentity{}, err
			}
			email := normalizeIdentityEmail(extractEmail(claims))
			if email == "" {
				return verifiedIdentity{}, errors.New("gateway token missing email")
			}
			tenantID, err := claimTenantID(claims["aud"])
			if err != nil {
				return verifiedIdentity{}, err
			}
			issuedAt, err := loginTokenIssuedAt(claims)
			if err != nil {
				return verifiedIdentity{}, err
			}
			identity := verifiedIdentity{
				Email: email, TenantID: tenantID, Roles: claimRoles(claims["roles"]),
				AuthSource: authSource, Gateway: true, IssuedAt: issuedAt,
			}
			if err := s.validateIdentityLifecycle(r.Context(), identity); err != nil {
				return verifiedIdentity{}, err
			}
			return identity, nil
		}
	}

	claims, err := verifyFirebaseToken(r.Context(), token)
	if err != nil {
		if errors.Is(err, errIDPKeyServiceUnavailable) {
			return verifiedIdentity{}, fmt.Errorf("%w: %w", errControlPlaneUnavailable, err)
		}
		return verifiedIdentity{}, errors.New("invalid or unrecognized login token")
	}
	if verified, ok := claims["email_verified"].(bool); !ok || !verified {
		return verifiedIdentity{}, errors.New("login email is not verified")
	}
	email := normalizeIdentityEmail(extractEmail(claims))
	if email == "" {
		return verifiedIdentity{}, errors.New("login token missing email")
	}
	issuedAt, err := loginTokenIssuedAt(claims)
	if err != nil {
		return verifiedIdentity{}, err
	}
	return verifiedIdentity{Email: email, AuthSource: authSourceFirebase, IssuedAt: issuedAt}, nil
}

func loginTokenIssuedAt(claims jwtv5.MapClaims) (time.Time, error) {
	issuedAt, err := claims.GetIssuedAt()
	if err != nil || issuedAt == nil || issuedAt.Time.IsZero() {
		return time.Time{}, errors.New("login token missing valid issued-at time")
	}
	return issuedAt.Time.UTC(), nil
}

func (s *demoServer) validateIdentityLifecycle(ctx context.Context, identity verifiedIdentity) error {
	if !identity.Gateway || s == nil || s.rt == nil || s.rt.orgRegistry == nil {
		return nil
	}
	rec, err := s.rt.orgRegistry.LookupByTenantIncludingDeleted(ctx, identity.TenantID)
	if errors.Is(err, ErrOrgNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errControlPlaneUnavailable, err)
	}
	return validateResolvedOrgLifecycle(rec, identity.IssuedAt)
}

func validateResolvedOrgLifecycle(rec *OrgRecord, issuedAt time.Time) error {
	if rec == nil || rec.LifecycleState != orgLifecycleActive {
		return ErrOrgDeletionPending
	}
	if issuedAt.IsZero() || issuedAt.Before(rec.SessionValidAfter.UTC()) {
		return errors.New("login session predates the organization lifecycle")
	}
	return nil
}

func webAuthSourceClaim(value any) (string, error) {
	source, _ := value.(string)
	switch source {
	case authSourceBuiltin, authSourceFirebase, authSourceNative:
		return source, nil
	default:
		return "", errors.New("gateway token has no recognized authentication source")
	}
}

// adminAuthSourceMatches keeps identities from one authentication provider
// from inheriting administrator authority established by another merely
// because both tokens contain the same email address. Legacy rows predate the
// binding and remain available to verified Firebase and trusted built-in
// sessions, but never to unverified native credentials.
func adminAuthSourceMatches(rec *OrgRecord, source string) bool {
	if rec == nil {
		return false
	}
	switch rec.AdminAuthSource {
	case authSourceLegacy:
		return source == authSourceFirebase || source == authSourceBuiltin
	case authSourceBuiltin, authSourceFirebase, authSourceNative:
		return rec.AdminAuthSource == source
	default:
		return false
	}
}

func normalizeIdentityEmail(email string) string {
	email = strings.ToLower(strings.TrimSpace(email))
	if len(email) > 320 {
		return ""
	}
	at := strings.LastIndexByte(email, '@')
	if at <= 0 || at > 64 || at == len(email)-1 || len(email)-at-1 > 255 || strings.Contains(email[:at], "@") {
		return ""
	}
	for _, char := range email {
		if char <= 0x20 || char == 0x7f {
			return ""
		}
	}
	return email
}

func claimTenantID(aud any) (string, error) {
	var audiences []string
	switch v := aud.(type) {
	case string:
		audiences = []string{v}
	case []string:
		audiences = v
	case []any:
		for _, item := range v {
			if value, ok := item.(string); ok {
				audiences = append(audiences, value)
			}
		}
	}

	var tenantID string
	for _, audience := range audiences {
		if !strings.HasPrefix(audience, "aifw://") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(audience, "aifw://"))
		if candidate == "" || strings.ContainsAny(candidate, "/?#") {
			return "", errors.New("invalid gateway token audience")
		}
		if tenantID != "" && !strings.EqualFold(tenantID, candidate) {
			return "", errors.New("ambiguous gateway token audience")
		}
		tenantID = candidate
	}
	if tenantID == "" {
		return "", errors.New("gateway token missing tenant audience")
	}
	return tenantID, nil
}

func claimRoles(roles any) []string {
	var out []string
	switch v := roles.(type) {
	case []string:
		out = append(out, v...)
	case []any:
		for _, item := range v {
			if role, ok := item.(string); ok {
				out = append(out, role)
			}
		}
	}
	return out
}

// authenticateControlPlane converts a verified login into the shared
// controlplane.Principal used by dashboard handlers for defense-in-depth tenant
// checks. Gateway identities take their scope from aud; Firebase identities are
// mapped only through an org record whose admin email matches the token.
func (s *demoServer) authenticateControlPlane(r *http.Request) (controlplane.Principal, error) {
	id, err := s.authOnboardingUser(r)
	if err != nil {
		return controlplane.Principal{}, err
	}

	if id.Gateway {
		tenantID := id.TenantID
		// Tokens issued by older demo builds used aifw://admin. Bind those to
		// the registered org when possible and otherwise to the Meridian demo.
		if strings.EqualFold(tenantID, "admin") {
			tenantID = "meridian"
			if s.rt.orgRegistry != nil {
				rec, lookupErr := s.rt.orgRegistry.LookupByEmailIncludingDeleted(r.Context(), id.Email)
				switch {
				case lookupErr == nil:
					if lifecycleErr := validateResolvedOrgLifecycle(rec, id.IssuedAt); lifecycleErr != nil {
						return controlplane.Principal{}, lifecycleErr
					}
					tenantID = rec.TenantID
				case errors.Is(lookupErr, ErrOrgNotFound):
					// Legacy unregistered admin tokens remain Meridian-scoped.
				default:
					return controlplane.Principal{}, fmt.Errorf("%w: %v", errControlPlaneUnavailable, lookupErr)
				}
			}
		}
		roles := id.Roles
		if claimRolesContains(roles, "admin") {
			rec, registered := (*OrgRecord)(nil), false
			if s.rt.orgRegistry != nil {
				var lookupErr error
				rec, lookupErr = s.rt.orgRegistry.LookupByTenant(r.Context(), tenantID)
				switch {
				case lookupErr == nil:
					registered = true
				case errors.Is(lookupErr, ErrOrgNotFound):
					// Handled as an unregistered tenant below.
				default:
					return controlplane.Principal{}, fmt.Errorf("%w: %v", errControlPlaneUnavailable, lookupErr)
				}
			}
			if (!registered && (!strings.EqualFold(tenantID, "meridian") || id.AuthSource != authSourceBuiltin)) ||
				(registered && (!strings.EqualFold(normalizeIdentityEmail(rec.AdminEmail), id.Email) ||
					!adminAuthSourceMatches(rec, id.AuthSource))) {
				// An IdP/client role named "admin" is not enough to become the
				// org control-plane administrator. Bind that privilege to the
				// verified email recorded at provisioning time.
				roles = nil
			}
		}
		return controlplane.Principal{
			Subject: id.Email,
			Roles:   roles,
			Tenants: []string{tenantID},
		}, nil
	}

	if s.rt == nil || s.rt.orgRegistry == nil {
		return controlplane.Principal{}, errors.New("organization registry unavailable")
	}
	rec, lookupErr := s.rt.orgRegistry.LookupByEmailIncludingDeleted(r.Context(), id.Email)
	if lookupErr != nil {
		if errors.Is(lookupErr, ErrOrgNotFound) {
			return controlplane.Principal{}, errors.New("authenticated user is not an organization admin")
		}
		return controlplane.Principal{}, fmt.Errorf("%w: %v", errControlPlaneUnavailable, lookupErr)
	}
	if !strings.EqualFold(normalizeIdentityEmail(rec.AdminEmail), id.Email) {
		return controlplane.Principal{}, errors.New("authenticated user is not an organization admin")
	}
	if !adminAuthSourceMatches(rec, id.AuthSource) {
		return controlplane.Principal{}, errors.New("authenticated provider is not linked to the organization administrator")
	}
	if err := validateResolvedOrgLifecycle(rec, id.IssuedAt); err != nil {
		return controlplane.Principal{}, err
	}
	return controlplane.Principal{
		Subject: id.Email,
		Roles:   []string{"admin"},
		Tenants: []string{rec.TenantID},
	}, nil
}

func (s *demoServer) withControlPlaneAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requiresControlPlaneAuth(r) {
			next.ServeHTTP(w, r)
			return
		}

		principal, err := s.authenticateControlPlane(r)
		if err != nil {
			if errors.Is(err, errControlPlaneUnavailable) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication service unavailable"})
				return
			}
			if !isPublicMeridianControlRead(r) {
				writeDemoAuthError(w)
				return
			}
			// No-account "View demo": serve read-only admin state for the
			// built-in Meridian sample tenant as a viewer. GET-only — every
			// mutation still requires a real authenticated administrator.
			principal = controlplane.Principal{Subject: "public-demo", Roles: []string{"viewer"}, Tenants: []string{"meridian"}}
		}
		if !principal.HasAnyRole(controlPlaneRolesForRequest(r)...) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient role for this operation"})
			return
		}
		for _, tenantID := range s.controlPlaneRequestTenants(r) {
			if !principal.AllowsTenant(tenantID) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
				return
			}
		}

		ctx := controlplane.WithPrincipal(r.Context(), principal)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Policy readers can inspect effective state and immutable history without
// receiving mutation authority. Viewers may read (GET) any admin state for
// their tenant; every control-plane mutation remains administrator-only.
func controlPlaneRolesForRequest(r *http.Request) []string {
	if r.URL.Path == "/api/admin/policy" || strings.HasPrefix(r.URL.Path, "/api/admin/policy/") {
		if r.Method == http.MethodGet {
			return []string{"admin", "policy_admin", "viewer"}
		}
		return []string{"admin", "policy_admin"}
	}
	if strings.HasPrefix(r.URL.Path, "/api/admin/") && r.Method == http.MethodGet {
		return []string{"admin", "viewer"}
	}
	return []string{"admin"}
}

// isPublicMeridianControlRead reports whether an unauthenticated request may be
// served as a read-only view of the built-in Meridian demo tenant. Only GET
// reads under /api/admin/ qualify, only when every tenant the request names is
// the demo tenant, and never for the endpoints that expose enrollment secrets,
// invitations, or server internals.
func isPublicMeridianControlRead(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/admin/") {
		return false
	}
	switch path {
	case "/api/admin/enrollment-credentials", "/api/admin/invitations", "/api/admin/operational-metrics":
		return false
	}
	for _, key := range []string{"tenant", "tenant_id"} {
		for _, value := range r.URL.Query()[key] {
			if !strings.EqualFold(strings.TrimSpace(value), "meridian") {
				return false
			}
		}
	}
	return true
}

func writeDemoAuthError(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="aifw-demo-control-plane"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
}

func requiresControlPlaneAuth(r *http.Request) bool {
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, "/api/admin/"):
		return true
	case strings.HasPrefix(path, "/api/setup/"):
		return true
	case path == "/api/validate-token":
		return true
	case path == "/api/upstream-mode" && r.Method == http.MethodPost:
		return true
	case strings.HasPrefix(path, "/api/dashboard/"):
		return !isPublicMeridianDashboardRead(r)
	default:
		return false
	}
}

// These are the only dashboard API reads intentionally exposed to /demo.
// Reports, distillation state, exports, and every GDPR route remain protected.
func isPublicMeridianDashboardRead(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	path := r.URL.Path
	allowedPath := path == "/api/dashboard/stats" ||
		path == "/api/dashboard/decisions" ||
		path == "/api/dashboard/chain/status" ||
		path == "/api/dashboard/personas" ||
		path == "/api/dashboard/feed" ||
		(strings.HasPrefix(path, "/api/dashboard/compliance/") && path != "/api/dashboard/compliance/")
	if !allowedPath {
		return false
	}
	values := r.URL.Query()["tenant"]
	return len(values) == 1 && strings.EqualFold(strings.TrimSpace(values[0]), "meridian") &&
		len(r.URL.Query()["tenant_id"]) == 0
}

func (s *demoServer) controlPlaneRequestTenants(r *http.Request) []string {
	seen := make(map[string]struct{})
	var tenants []string
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		key := strings.ToLower(value)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		tenants = append(tenants, value)
	}
	for _, key := range []string{"tenant", "tenant_id"} {
		for _, value := range r.URL.Query()[key] {
			add(value)
		}
	}

	body := requestJSONFields(r)
	if value, ok := body["tenant"].(string); ok {
		add(value)
	}
	if value, ok := body["tenant_id"].(string); ok {
		add(value)
	}

	if strings.HasPrefix(r.URL.Path, "/api/setup/") && s.rt.setupMgr != nil {
		conversationID := ""
		if value, ok := body["conversation_id"].(string); ok {
			conversationID = value
		}
		if conversationID == "" && r.URL.Path != "/api/setup/start" && r.URL.Path != "/api/setup/message" {
			conversationID = strings.TrimSpace(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		}
		if conversationID != "" {
			if snap, err := s.rt.setupMgr.GetConfig(conversationID); err == nil {
				add(snap.Tenant)
			}
		}
	}

	path := r.URL.Path
	// These mutate Meridian-global process state. Irrelevant query parameters
	// must not let a differently scoped principal relabel the target tenant.
	if path == "/api/admin/reload" || (path == "/api/upstream-mode" && r.Method == http.MethodPost) {
		add("meridian")
	}
	if (strings.HasPrefix(path, "/api/admin/roles") || path == "/api/admin/policies" || path == "/api/admin/reset" ||
		path == "/api/admin/enforcement-mode") && strings.TrimSpace(r.URL.Query().Get("tenant_id")) == "" {
		add("meridian")
	}
	return tenants
}

func requestJSONFields(r *http.Request) map[string]any {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	original := r.Body
	body, err := io.ReadAll(io.LimitReader(original, maxDemoRequestBodyBytes+1))
	_ = original.Close()
	if err != nil {
		return nil
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if len(body) == 0 || int64(len(body)) > maxDemoRequestBodyBytes {
		return nil
	}
	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil
	}
	return fields
}

// claimRolesContains reports whether a JWT roles claim contains want.
func claimRolesContains(roles any, want string) bool {
	for _, role := range claimRoles(roles) {
		if strings.EqualFold(role, want) {
			return true
		}
	}
	return false
}
