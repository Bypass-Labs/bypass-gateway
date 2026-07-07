// orgapi.go — HTTP handlers for org provisioning and client enrollment/auth.
package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/tenant"
	"github.com/google/uuid"
)

var validGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// handleOrgLookup checks if an email has an existing org.
// GET /api/org/lookup?email=user@example.com
func (s *demoServer) handleOrgLookup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	email := strings.TrimSpace(r.URL.Query().Get("email"))
	if email == "" {
		writeJSON(w, 400, map[string]string{"error": "email query param required"})
		return
	}
	rec, ok := s.rt.orgRegistry.GetByEmail(email)
	if !ok {
		writeJSON(w, 200, map[string]any{"found": false})
		return
	}
	writeJSON(w, 200, map[string]any{
		"found":     true,
		"tenant_id": rec.TenantID,
		"app_id":    rec.AppID,
	})
}

// handleOrgProvision creates a new tenant + org from the onboarding wizard.
// POST /api/org/provision
func (s *demoServer) handleOrgProvision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	// Self-service onboarding: any authenticated user (built-in admin token or a
	// Gmail/Firebase login) may create an org and becomes its admin. Do NOT
	// require a pre-existing admin token — the org doesn't exist yet.
	if err := s.authOnboardingUser(r); err != nil {
		writeJSON(w, 401, map[string]string{"error": "login required to create an organization"})
		return
	}
	var req struct {
		TenantSlug      string     `json:"tenant_slug"`
		AdminEmail      string     `json:"admin_email"`
		SSOProvider     string     `json:"sso_provider"`
		EntraTenantID   string     `json:"entra_tenant_id"`
		Groups          []OrgGroup `json:"groups"`
		EnforcementMode string     `json:"enforcement_mode"` // "monitor" | "blocklist" | "allowlist"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}

	// Sanitize slug.
	slug := sanitizeSlug(req.TenantSlug)
	if slug == "" {
		writeJSON(w, 400, map[string]string{"error": "tenant_slug is required"})
		return
	}
	if req.AdminEmail == "" {
		writeJSON(w, 400, map[string]string{"error": "admin_email is required"})
		return
	}
	// SSO is optional — admin can provision without it and link later.
	if req.SSOProvider == "" {
		req.SSOProvider = "none"
	}

	// Validate entra_tenant_id before proceeding.
	if req.SSOProvider == "entra" && !validGUID.MatchString(req.EntraTenantID) {
		writeJSON(w, 400, map[string]string{"error": "invalid entra_tenant_id: must be a valid GUID"})
		return
	}
	switch req.SSOProvider {
	case "none", "entra", "okta", "google", "generic":
		// valid
	default:
		writeJSON(w, 400, map[string]string{"error": "unsupported sso_provider: use none, entra, okta, google, or generic"})
		return
	}

	// Build and upsert tenant from a provisional OrgRecord.
	preRec := &OrgRecord{
		TenantID:    slug,
		AdminEmail:  req.AdminEmail,
		SSOProvider: req.SSOProvider,
		EntraTenant: req.EntraTenantID,
	}
	t := buildTenantFromOrgRecord(preRec)

	// Upsert tenant into the store.
	if err := s.rt.tStore.Upsert(t); err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			writeJSON(w, 409, map[string]string{"error": "tenant already exists"})
			return
		}
		s.rt.logger.Error("org provision: tenant upsert", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to create tenant"})
		return
	}

	// Create org record with a cryptographically strong App ID.
	// Format: wcf_ prefix + 40 chars of base62 (≈238 bits of entropy).
	appID := generateAppID()
	rec := &OrgRecord{
		TenantID:    slug,
		AppID:       appID,
		AdminEmail:  req.AdminEmail,
		SSOProvider: req.SSOProvider,
		EntraTenant: req.EntraTenantID,
		Groups:      req.Groups,
		CreatedAt:   time.Now(),
	}
	if err := s.rt.orgRegistry.Create(rec); err != nil {
		s.rt.logger.Error("org provision: registry create", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to register org"})
		return
	}

	// Initialize tenant roles with the enforcement mode chosen during onboarding.
	if s.rt.roleMgr != nil {
		enfMode := req.EnforcementMode
		if enfMode == "" {
			enfMode = "monitor"
		}
		s.rt.roleMgr.mu.Lock()
		s.rt.roleMgr.initTenantRoles(slug, enfMode)
		s.rt.roleMgr.mu.Unlock()
	}

	s.rt.logger.Info("org_provisioned",
		"tenant", slug,
		"sso", req.SSOProvider,
		"enforcement", req.EnforcementMode,
		"groups", len(req.Groups),
		"admin", req.AdminEmail)

	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"app_id":     appID,
		"tenant_id":  slug,
		"tenant_url": tenantURL(r),
	})
}

// DeviceInfo is machine metadata sent by the WCF Client during enrollment.
type DeviceInfo struct {
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	OSVersion   string `json:"os_version"`
	Username    string `json:"username"`
	Domain      string `json:"domain,omitempty"`
	EntraJoined bool   `json:"entra_joined,omitempty"`
	UPN         string `json:"upn,omitempty"` // User Principal Name from domain
}

// handleClientEnroll validates an App ID, registers the device, and issues
// auth + refresh tokens. The App ID IS the credential — no separate browser
// login is needed. The employee identity is derived from the device info.
// POST /api/client/enroll
func (s *demoServer) handleClientEnroll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		AppID    string     `json:"app_id"`
		DeviceID string     `json:"device_id"` // stable client-generated ID for dedup
		Device   DeviceInfo `json:"device"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if req.AppID == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id is required"})
		return
	}

	rec, ok := s.rt.orgRegistry.GetByAppID(req.AppID)
	if !ok {
		// Rate-limit invalid App-ID attempts per IP to blunt App-ID guessing.
		if s.rt.enrollLimiter != nil && !s.rt.enrollLimiter.allow(remoteIPOf(r)) {
			writeJSON(w, 429, map[string]any{"ok": false, "error": "too many enrollment attempts"})
			return
		}
		writeJSON(w, 401, map[string]any{"ok": false, "error": "invalid app_id"})
		return
	}

	// Derive employee identity from device info.
	// Priority: UPN (domain) > Username@Hostname > "unknown"
	email := req.Device.UPN
	if email == "" && req.Device.Username != "" {
		if req.Device.Domain != "" {
			email = req.Device.Username + "@" + req.Device.Domain
		} else {
			email = req.Device.Username + "@" + req.Device.Hostname
		}
	}
	if email == "" {
		email = "unknown@" + req.Device.Hostname
	}

	// Build roles from the org's groups (all employees get all group IDs).
	var roles []string
	for _, g := range rec.Groups {
		roles = append(roles, g.ID)
	}

	// Sign auth token.
	authToken, err := s.rt.orgSigner.Sign(email, rec.TenantID, roles)
	if err != nil {
		s.rt.logger.Error("enroll token sign", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to sign token"})
		return
	}

	// Issue refresh token.
	refreshToken := s.rt.refreshStore.Store(req.AppID, email, rec.TenantID, roles)

	// Use client-provided device_id if available (prevents duplicates on re-enrollment).
	deviceID := req.DeviceID
	if deviceID == "" {
		deviceID = req.Device.Hostname + "/" + req.Device.Username
	}
	s.rt.fleetStore.RegisterDevice(&FleetDevice{
		DeviceID:   deviceID,
		Hostname:   req.Device.Hostname,
		OS:         req.Device.OS,
		OSVersion:  req.Device.OSVersion,
		Username:   req.Device.Username,
		Email:      email,
		TenantID:   rec.TenantID,
		AppID:      req.AppID,
		EnrolledAt: time.Now(),
		LastSeenAt: time.Now(),
	})

	s.rt.logger.Info("client_enrolled",
		"tenant", rec.TenantID,
		"email", email,
		"hostname", req.Device.Hostname,
		"os", req.Device.OS,
		"domain", req.Device.Domain,
		"entra_joined", req.Device.EntraJoined)

	writeJSON(w, 200, map[string]any{
		"ok":            true,
		"project_id":    rec.TenantID,
		"auth_token":    authToken,
		"refresh_token": refreshToken,
		"email":         email,
	})
}

// handleClientToken exchanges an IdP token for a WCF auth token.
// POST /api/client/token
func (s *demoServer) handleClientToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		AppID         string `json:"app_id"`
		FirebaseToken string `json:"firebase_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if req.AppID == "" || req.FirebaseToken == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id and firebase_token are required"})
		return
	}

	rec, ok := s.rt.orgRegistry.GetByAppID(req.AppID)
	if !ok {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}

	// Verify the IdP token: signature + issuer + audience/tenant scope. This
	// rejects unsigned or wrong-tenant tokens (the previous unverified decode
	// accepted them). Handles the gateway (admin-issued), Entra, and Firebase
	// paths per the org's SSO provider.
	claims, err := s.verifyClientIdentityToken(r.Context(), rec, req.FirebaseToken)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": "invalid token"})
		return
	}

	// Extract email and groups.
	email := extractEmail(claims)
	if email == "" {
		writeJSON(w, 400, map[string]string{"error": "token missing email claim"})
		return
	}
	roles := extractGroupClaims(claims)

	// Sign a WCF auth token.
	authToken, err := s.rt.orgSigner.Sign(email, rec.TenantID, roles)
	if err != nil {
		s.rt.logger.Error("org token sign", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to sign token"})
		return
	}

	// Issue refresh token.
	refreshToken := s.rt.refreshStore.Store(req.AppID, email, rec.TenantID, roles)

	writeJSON(w, 200, map[string]any{
		"auth_token":    authToken,
		"refresh_token": refreshToken,
		"email":         email,
	})
}

// handleClientRefresh refreshes a WCF auth token.
// POST /api/client/refresh
func (s *demoServer) handleClientRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		AppID        string `json:"app_id"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if req.AppID == "" || req.RefreshToken == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id and refresh_token are required"})
		return
	}

	entry, err := s.rt.refreshStore.Consume(req.RefreshToken, req.AppID)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": err.Error()})
		return
	}

	// Sign new auth token.
	authToken, err := s.rt.orgSigner.Sign(entry.Email, entry.TenantID, entry.Roles)
	if err != nil {
		s.rt.logger.Error("org token refresh sign", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to sign token"})
		return
	}

	// Issue new refresh token (rotation).
	newRefresh := s.rt.refreshStore.Store(req.AppID, entry.Email, entry.TenantID, entry.Roles)

	writeJSON(w, 200, map[string]any{
		"auth_token":    authToken,
		"refresh_token": newRefresh,
		"email":         entry.Email,
	})
}

// handleOrgAuthMethod returns the auth method for a given App ID.
// GET /api/org/auth-method?app_id=...
func (s *demoServer) handleOrgAuthMethod(w http.ResponseWriter, r *http.Request) {
	appID := r.URL.Query().Get("app_id")
	if appID == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id query param required"})
		return
	}

	rec, ok := s.rt.orgRegistry.GetByAppID(appID)
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown app_id"})
		return
	}

	resp := map[string]string{"method": rec.SSOProvider}
	if rec.SSOProvider == "entra" {
		resp["entra_tenant_id"] = rec.EntraTenant
		resp["entra_client_id"] = "2dbcdb48-a326-44d1-a996-33111422e737"
	}
	writeJSON(w, 200, resp)
}

// handleOrgJWKS serves the public key for verifying WCF-issued auth tokens.
// GET /api/org/jwks
func (s *demoServer) handleOrgJWKS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	json.NewEncoder(w).Encode(s.rt.orgSigner.JWKS())
}

// --- helpers ---

// generateAppID returns a cryptographically strong App ID like:
// wcf_aB3kX9mQw2pR7vLzN4dF8hYjU6tG1cE5sI0oK
func generateAppID() string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	const length = 40
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		// Fallback to uuid if crypto/rand fails (should never happen).
		return "wcf_" + uuid.New().String() + uuid.New().String()
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "wcf_" + string(b)
}

func sanitizeSlug(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.ToLower(raw)
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else if r == ' ' || r == '_' {
			b.WriteRune('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 63 {
		slug = slug[:63]
	}
	return slug
}

func tenantURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		if fwd := r.Header.Get("X-Forwarded-Proto"); fwd != "" {
			scheme = fwd
		} else {
			scheme = "http"
		}
	}
	return scheme + "://" + r.Host
}

// extractEmail gets the email from JWT claims, trying multiple claim names.
func extractEmail(claims map[string]any) string {
	for _, key := range []string{"preferred_username", "email", "upn", "sub"} {
		if v, ok := claims[key].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// buildTenantFromOrgRecord constructs a tenant.Tenant from a provisioned org record.
// Used both during provisioning and on startup when reloading persisted orgs.
func buildTenantFromOrgRecord(rec *OrgRecord) *tenant.Tenant {
	t := &tenant.Tenant{
		ID:             rec.TenantID,
		Audience:       "aifw://" + rec.TenantID,
		AllowedAlgs:    []string{"RS256"},
		MaxJWTLifetime: 24 * time.Hour,
		MaxClockSkew:   60 * time.Second,
		Apps:           []tenant.App{{ID: "default", Mode: tenant.ModeMonitor}},
	}

	switch rec.SSOProvider {
	case "entra":
		t.Issuers = []string{
			fmt.Sprintf("https://login.microsoftonline.com/%s/v2.0", rec.EntraTenant),
		}
		t.JWKSURLs = []string{
			fmt.Sprintf("https://login.microsoftonline.com/%s/discovery/v2.0/keys", rec.EntraTenant),
		}
	case "okta", "google", "generic":
		t.Issuers = []string{fmt.Sprintf("https://sso.%s.placeholder/%s", rec.SSOProvider, rec.TenantID)}
		t.JWKSURLs = []string{fmt.Sprintf("https://sso.%s.placeholder/%s/.well-known/jwks.json", rec.SSOProvider, rec.TenantID)}
	default:
		// "none" — no SSO issuers
	}

	// Always register "wcf-gateway" as issuer so our tokens are valid.
	t.Issuers = append(t.Issuers, "wcf-gateway")
	t.JWKSURLs = append(t.JWKSURLs, "local://wcf-gateway")
	t.AllowedAlgs = append(t.AllowedAlgs, "EdDSA")
	return t
}

// extractGroupClaims gets group IDs from JWT claims.
func extractGroupClaims(claims map[string]any) []string {
	for _, key := range []string{"groups", "roles"} {
		if arr, ok := claims[key].([]any); ok {
			out := make([]string, 0, len(arr))
			for _, v := range arr {
				if s, ok := v.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}
