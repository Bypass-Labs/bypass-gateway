// orgapi.go — HTTP handlers for org provisioning and client enrollment/auth.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/aifw/aifw/internal/controlplane"
	"github.com/aifw/aifw/internal/tenant"
	buildversion "github.com/aifw/aifw/internal/version"
	"github.com/google/uuid"
)

var validGUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var validDeviceID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$`)
var validAppID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$`)

const maxOrgProvisionTenantIDAttempts = 32

var errOrgProvisionIdentityConflict = errors.New("authenticated user already has an organization")

// handleAdminEnrollmentCredentials lets the authenticated organization
// administrator recover the bootstrap credential needed by endpoint clients.
// The control-plane middleware enforces the same tenant, role, email, and
// identity-provider binding used by the rest of the administrator dashboard.
func (s *demoServer) handleAdminEnrollmentCredentials(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s == nil || s.rt == nil || s.rt.orgRegistry == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization service unavailable"})
		return
	}
	principal, ok := controlplane.PrincipalFromContext(r.Context())
	if !ok || !principal.HasAnyRole("admin") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
		return
	}
	tenantID, err := normalizeOnboardingTarget(r.URL.Query().Get("tenant_id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid tenant_id is required"})
		return
	}
	if !principal.AllowsTenant(tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	rec, lookupErr := s.rt.orgRegistry.LookupByTenant(r.Context(), tenantID)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "organization not found"})
		return
	}
	if lookupErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization lookup unavailable"})
		return
	}
	if rec == nil || normalizeIdentityEmail(rec.AdminEmail) != normalizeIdentityEmail(principal.Subject) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "organization administrator mismatch"})
		return
	}
	if !validAppID.MatchString(rec.AppID) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "enrollment credential unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"tenant_id":   rec.TenantID,
		"tenant_url":  tenantURL(r),
		"app_id":      rec.AppID,
		"auth_method": rec.SSOProvider,
	})
}

// handleOrgLookup checks if an email has an existing org.
// GET /api/org/lookup?email=user@example.com
func (s *demoServer) handleOrgLookup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.orgRegistry == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization service unavailable"})
		return
	}
	identity, err := s.authOnboardingUser(r)
	if err != nil {
		writeDemoAuthError(w)
		return
	}
	email := normalizeIdentityEmail(r.URL.Query().Get("email"))
	if email == "" {
		writeJSON(w, 400, map[string]string{"error": "email query param required"})
		return
	}
	if !strings.EqualFold(email, identity.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "email does not match authenticated user"})
		return
	}
	rec, lookupErr := s.rt.orgRegistry.LookupByEmail(r.Context(), email)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		writeJSON(w, 200, map[string]any{"found": false})
		return
	}
	if lookupErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization lookup unavailable"})
		return
	}
	if !adminAuthSourceMatches(rec, identity.AuthSource) {
		// Do not disclose a same-email organization owned through another
		// authentication provider, and never treat that collision as a login.
		writeJSON(w, http.StatusOK, map[string]any{"found": false})
		return
	}
	writeJSON(w, 200, map[string]any{
		"found":     true,
		"tenant_id": rec.TenantID,
	})
}

// handleOrgProvision creates a new tenant + org from the onboarding wizard.
// POST /api/org/provision
func (s *demoServer) handleOrgProvision(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.orgRegistry == nil || s.rt.tStore == nil || s.rt.orgSigner == nil || s.rt.roleMgr == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization service unavailable"})
		return
	}
	// Self-service onboarding: any authenticated user (built-in admin token or a
	// Gmail/Firebase login) may create an org and becomes its admin. Do NOT
	// require a pre-existing admin token — the org doesn't exist yet.
	identity, err := s.authOnboardingUser(r)
	if err != nil {
		writeJSON(w, 401, map[string]string{"error": "login required to create an organization"})
		return
	}
	if identity.AuthSource == authSourceNative && !s.rt.nativeSignup {
		// Accounts created by older builds did not prove email ownership. Keep
		// existing native-bound organizations usable, but do not let an unassigned
		// legacy account win first ownership after self-signup has been disabled.
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "organization creation for native accounts is disabled; contact an administrator",
		})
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
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}

	// Sanitize slug.
	slug := sanitizeSlug(req.TenantSlug)
	if slug == "" {
		writeJSON(w, 400, map[string]string{"error": "tenant_slug is required"})
		return
	}
	// Personal workspace IDs are server-generated and must never be claimable as
	// organization tenants through self-service provisioning.
	if slug == unassignedTenant || strings.HasPrefix(slug, "personal-") {
		writeJSON(w, 400, map[string]string{"error": "tenant_slug is reserved"})
		return
	}
	req.AdminEmail = normalizeIdentityEmail(req.AdminEmail)
	if req.AdminEmail == "" {
		writeJSON(w, 400, map[string]string{"error": "admin_email is required"})
		return
	}
	if !strings.EqualFold(req.AdminEmail, identity.Email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin_email must match authenticated user"})
		return
	}
	// Store the canonical, verified value rather than the request spelling.
	req.AdminEmail = identity.Email
	// SSO is optional — admin can provision without it and link later.
	if req.SSOProvider == "" {
		req.SSOProvider = "none"
	}
	if req.EnforcementMode == "" {
		req.EnforcementMode = "monitor"
	}
	switch req.EnforcementMode {
	case "monitor", "blocklist", "allowlist":
		// Supported onboarding modes.
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "enforcement_mode must be monitor, blocklist, or allowlist"})
		return
	}

	// Validate entra_tenant_id before proceeding.
	if req.SSOProvider == "entra" && !validGUID.MatchString(req.EntraTenantID) {
		writeJSON(w, 400, map[string]string{"error": "invalid entra_tenant_id: must be a valid GUID"})
		return
	}
	switch req.SSOProvider {
	case "none":
		if req.EntraTenantID != "" || len(req.Groups) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "entra_tenant_id and groups require entra SSO"})
			return
		}
	case "entra":
		if err := validateOrgGroups(req.Groups); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	case "okta", "google", "generic":
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "sso_provider is not available; use none or entra"})
		return
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported sso_provider: use none or entra"})
		return
	}

	existing, existingErr := s.lookupProvisionedOrgForIdentity(r.Context(), identity)
	switch {
	case existingErr == nil && existing != nil:
		if err := s.respondProvisionedOrg(w, r, identity, existing, "org_provision_recovered"); err != nil {
			s.rt.logger.Error("org provision: recover existing org", "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to recover existing organization"})
		}
		return
	case errors.Is(existingErr, errOrgProvisionIdentityConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": existingErr.Error()})
		return
	case existingErr != nil:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization lookup unavailable"})
		return
	}

	for attempt := 0; attempt < maxOrgProvisionTenantIDAttempts; attempt++ {
		tenantID := orgProvisionTenantIDCandidate(slug, attempt)
		if tenantID == "" {
			break
		}
		if err := s.ensureProvisionTenantIDAvailable(r.Context(), tenantID); err != nil {
			if errors.Is(err, ErrOrgAlreadyExists) {
				continue
			}
			if errors.Is(err, tenant.ErrTenantNotFound) {
				continue
			}
			s.rt.logger.Error("org provision: tenant lookup", "tenant", tenantID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to check tenant"})
			return
		}

		rec := &OrgRecord{
			TenantID:        tenantID,
			AppID:           generateAppID(),
			AdminEmail:      req.AdminEmail,
			AdminAuthSource: identity.AuthSource,
			SSOProvider:     req.SSOProvider,
			EntraTenant:     req.EntraTenantID,
			Groups:          req.Groups,
			CreatedAt:       time.Now(),
		}
		if s.rt.roleMgr != nil {
			roles := tenantRolesForEnforcementMode(req.EnforcementMode)
			s.rt.roleMgr.mu.Lock()
			prepared, prepErr := s.rt.roleMgr.prepareTenantRolesLocked(r.Context(), tenantID, roles)
			s.rt.roleMgr.mu.Unlock()
			if prepErr != nil {
				s.rt.logger.Error("org provision: policy validate", "tenant", tenantID, "err", prepErr)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to prepare tenant policy"})
				return
			}
			rec.PolicyRoles = prepared.roles
		}
		if err := buildTenantFromOrgRecord(rec).Validate(); err != nil {
			s.rt.logger.Error("org provision: tenant validate", "tenant", tenantID, "err", err)
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tenant configuration"})
			return
		}
		if err := s.rt.orgRegistry.CreateContext(r.Context(), rec); err != nil {
			if errors.Is(err, ErrOrgAlreadyExists) {
				existing, resolveErr := s.resolveProvisionConflict(r.Context(), identity, tenantID)
				switch {
				case resolveErr == nil && existing != nil:
					if err := s.respondProvisionedOrg(w, r, identity, existing, "org_provision_recovered"); err != nil {
						s.rt.logger.Error("org provision: recover conflicted org", "err", err)
						writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to recover existing organization"})
					}
					return
				case errors.Is(resolveErr, errOrgProvisionIdentityConflict):
					writeJSON(w, http.StatusConflict, map[string]string{"error": resolveErr.Error()})
					return
				case resolveErr != nil:
					s.rt.logger.Error("org provision: resolve conflict", "tenant", tenantID, "err", resolveErr)
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization lookup unavailable"})
					return
				default:
					continue
				}
			}
			s.rt.logger.Error("org provision: registry create", "tenant", tenantID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to register org"})
			return
		}
		if err := s.respondProvisionedOrg(w, r, identity, rec, "org_provisioned"); err != nil {
			s.rt.logger.Error("org provision: finalize created org", "tenant", tenantID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create tenant"})
			return
		}
		return
	}

	writeJSON(w, http.StatusConflict, map[string]string{"error": "could not allocate a unique tenant id"})
}

func orgProvisionTenantIDCandidate(base string, attempt int) string {
	if attempt < 0 || base == "" {
		return ""
	}
	if attempt == 0 {
		return base
	}
	suffix := "-" + strconv.Itoa(attempt+1)
	limit := 63 - len(suffix)
	if limit < 1 {
		return ""
	}
	trimmed := base
	if len(trimmed) > limit {
		trimmed = strings.TrimRight(trimmed[:limit], "-")
	}
	if trimmed == "" {
		return ""
	}
	return trimmed + suffix
}

func (s *demoServer) ensureProvisionTenantIDAvailable(ctx context.Context, tenantID string) error {
	if _, lookupErr := s.rt.orgRegistry.LookupByTenant(ctx, tenantID); lookupErr == nil || errors.Is(lookupErr, ErrOrgDeletionPending) {
		return ErrOrgAlreadyExists
	} else if !errors.Is(lookupErr, ErrOrgNotFound) {
		return lookupErr
	}
	if _, err := s.rt.tStore.Get(ctx, tenantID); err == nil {
		return ErrOrgAlreadyExists
	} else if !errors.Is(err, tenant.ErrTenantNotFound) {
		return err
	}
	return nil
}

func (s *demoServer) lookupProvisionedOrgForIdentity(ctx context.Context, identity verifiedIdentity) (*OrgRecord, error) {
	rec, lookupErr := s.rt.orgRegistry.LookupByEmail(ctx, identity.Email)
	switch {
	case lookupErr == nil && adminAuthSourceMatches(rec, identity.AuthSource):
		return rec, nil
	case lookupErr == nil:
		return nil, errOrgProvisionIdentityConflict
	case errors.Is(lookupErr, ErrOrgNotFound):
		return nil, nil
	default:
		return nil, lookupErr
	}
}

func (s *demoServer) resolveProvisionConflict(ctx context.Context, identity verifiedIdentity, tenantID string) (*OrgRecord, error) {
	existing, existingErr := s.lookupProvisionedOrgForIdentity(ctx, identity)
	switch {
	case existingErr == nil && existing != nil:
		return existing, nil
	case existingErr != nil:
		return nil, existingErr
	}
	if _, lookupErr := s.rt.orgRegistry.LookupByTenant(ctx, tenantID); lookupErr == nil || errors.Is(lookupErr, ErrOrgDeletionPending) {
		return nil, nil
	} else if !errors.Is(lookupErr, ErrOrgNotFound) {
		return nil, lookupErr
	}
	return nil, nil
}

func (s *demoServer) publishProvisionedOrgRuntime(ctx context.Context, rec *OrgRecord) error {
	if rec == nil {
		return errors.New("organization record is required")
	}
	runtimeTenant := buildTenantFromOrgRecord(rec)
	if err := s.rt.tStore.Create(runtimeTenant); err != nil {
		if !errors.Is(err, tenant.ErrDuplicateTenant) {
			return err
		}
		existing, lookupErr := s.rt.tStore.Get(ctx, rec.TenantID)
		if lookupErr != nil {
			return lookupErr
		}
		if !reflect.DeepEqual(existing, runtimeTenant) {
			return fmt.Errorf("%w: runtime tenant %q differs from durable organization", tenant.ErrDuplicateTenant, rec.TenantID)
		}
	}
	if s.rt.roleMgr == nil || len(rec.PolicyRoles) == 0 {
		return nil
	}
	s.rt.roleMgr.mu.Lock()
	defer s.rt.roleMgr.mu.Unlock()
	if s.rt.roleMgr.cat != nil {
		return s.rt.roleMgr.hydrateTenantRolesLocked(ctx, rec.TenantID, rec.PolicyRoles)
	}
	prepared, err := s.rt.roleMgr.prepareTenantRolesLocked(ctx, rec.TenantID, rec.PolicyRoles)
	if err != nil {
		return err
	}
	s.rt.roleMgr.publishTenantRoleStateLocked(rec.TenantID, prepared)
	return nil
}

func (s *demoServer) respondProvisionedOrg(w http.ResponseWriter, r *http.Request, identity verifiedIdentity, rec *OrgRecord, event string) error {
	if err := s.publishProvisionedOrgRuntime(r.Context(), rec); err != nil {
		return err
	}
	adminToken, err := s.rt.orgSigner.SignForAuthSource(identity.Email, rec.TenantID, []string{"admin"}, identity.AuthSource)
	if err != nil {
		return err
	}
	s.rt.logger.Info(event,
		"tenant", rec.TenantID,
		"admin_auth_source", identity.AuthSource,
		"sso", rec.SSOProvider,
		"groups", len(rec.Groups),
		"admin", rec.AdminEmail)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"app_id":     rec.AppID,
		"tenant_id":  rec.TenantID,
		"tenant_url": tenantURL(r),
		"token":      adminToken,
		"email":      identity.Email,
	})
	return nil
}

func validateOrgGroups(groups []OrgGroup) error {
	if len(groups) > 500 {
		return errors.New("groups exceeds the 500-group limit")
	}
	seen := make(map[string]struct{}, len(groups))
	for i := range groups {
		groups[i].ID = strings.TrimSpace(groups[i].ID)
		groups[i].Name = strings.TrimSpace(groups[i].Name)
		if groups[i].ID == "" || len(groups[i].ID) > 255 {
			return fmt.Errorf("groups[%d].id is invalid", i)
		}
		if groups[i].Name == "" || len(groups[i].Name) > 255 {
			return fmt.Errorf("groups[%d].name is invalid", i)
		}
		if groups[i].Count < 0 {
			return fmt.Errorf("groups[%d].count cannot be negative", i)
		}
		if _, duplicate := seen[groups[i].ID]; duplicate {
			return fmt.Errorf("groups[%d].id is duplicated", i)
		}
		seen[groups[i].ID] = struct{}{}
	}
	return nil
}

func normalizeClientRoles(roles []string) ([]string, error) {
	if len(roles) > 256 {
		return nil, errors.New("token contains too many role claims")
	}
	out := make([]string, 0, len(roles))
	seen := make(map[string]struct{}, len(roles))
	for _, raw := range roles {
		role := strings.TrimSpace(raw)
		if role == "" || len(role) > 255 {
			return nil, errors.New("token contains an invalid role claim")
		}
		for _, char := range role {
			if char < 0x20 || char == 0x7f {
				return nil, errors.New("token contains an invalid role claim")
			}
		}
		if _, duplicate := seen[role]; duplicate {
			continue
		}
		seen[role] = struct{}{}
		out = append(out, role)
	}
	return out, nil
}

// DeviceInfo is machine metadata sent by the WCF Client during enrollment.
type DeviceInfo struct {
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	OSVersion   string `json:"os_version"`
	Arch        string `json:"arch"`
	Username    string `json:"username"`
	Domain      string `json:"domain,omitempty"`
	EntraJoined bool   `json:"entra_joined,omitempty"`
	UPN         string `json:"upn,omitempty"` // User Principal Name from domain
}

func enrollmentCorrelationID(r *http.Request) string {
	if candidate := strings.TrimSpace(r.Header.Get("X-Correlation-ID")); candidate != "" {
		if parsed, err := uuid.Parse(candidate); err == nil && parsed != uuid.Nil {
			return parsed.String()
		}
	}
	return uuid.NewString()
}

func writeClientEnrollError(w http.ResponseWriter, status int, code, message, correlationID string, schemaVersion ...int) {
	w.Header().Set("X-Correlation-ID", correlationID)
	payload := map[string]any{
		"ok":             false,
		"code":           code,
		"message":        message,
		"error":          message, // Retained for clients that predate structured enrollment errors.
		"correlation_id": correlationID,
	}
	if len(schemaVersion) > 0 && schemaVersion[0] > 0 {
		payload["schema_version"] = clientEnrollmentSchemaVersion
		payload["gateway_version"] = buildversion.Version
		payload["supported_schema_versions"] = []int{clientEnrollmentSchemaVersion}
	}
	writeJSON(w, status, payload)
}

func (s *demoServer) rejectClientEnrollment(w http.ResponseWriter, status int, code, message, correlationID string, schemaVersion ...int) {
	if s != nil && s.rt != nil {
		s.rt.operationalMetrics().recordEnrollmentFailure(code)
	}
	if s != nil && s.rt != nil && s.rt.logger != nil {
		s.rt.logger.Warn("client_enrollment_rejected",
			"status", status, "code", code, "correlation_id", correlationID)
	}
	writeClientEnrollError(w, status, code, message, correlationID, schemaVersion...)
}

func clientEnrollmentRequestSchema(r *http.Request) int {
	if r == nil {
		return 0
	}
	requested, err := strconv.Atoi(strings.TrimSpace(r.Header.Get("X-WCF-Enrollment-Schema")))
	if err == nil && requested > 0 && requested <= 1000 {
		return requested
	}
	return 0
}

type clientEnrollRequest struct {
	AppID          string          `json:"app_id"`
	DeviceID       string          `json:"device_id"`
	Device         json.RawMessage `json:"device"`
	SchemaVersion  int             `json:"schema_version,omitempty"`
	ClientVersion  string          `json:"client_version,omitempty"`
	ClientBuild    string          `json:"client_build,omitempty"`
	ExpectedTenant string          `json:"expected_tenant_id,omitempty"`
}

const clientEnrollmentSchemaVersion = 1

func decodeClientEnrollRequest(r *http.Request) (clientEnrollRequest, DeviceInfo, error) {
	var wire clientEnrollRequest
	if err := decodeRequestJSON(r, &wire); err != nil {
		return wire, DeviceInfo{}, err
	}
	if wire.SchemaVersion < 0 || wire.SchemaVersion > clientEnrollmentSchemaVersion {
		return wire, DeviceInfo{}, errors.New("unsupported enrollment schema version")
	}
	if wire.SchemaVersion == clientEnrollmentSchemaVersion {
		wire.ClientVersion = strings.TrimSpace(wire.ClientVersion)
		wire.ClientBuild = strings.TrimSpace(wire.ClientBuild)
		if wire.ClientVersion == "" || len(wire.ClientVersion) > 128 || containsControlRune(wire.ClientVersion) ||
			wire.ClientBuild == "" || len(wire.ClientBuild) > 128 || containsControlRune(wire.ClientBuild) {
			return wire, DeviceInfo{}, errors.New("client version and build are required")
		}
		if wire.ExpectedTenant != "" && !validClientEnrollmentTenantID(wire.ExpectedTenant) {
			return wire, DeviceInfo{}, errors.New("invalid expected tenant")
		}
	}
	if len(wire.Device) == 0 || string(wire.Device) == "null" {
		return wire, DeviceInfo{}, errors.New("device metadata is required")
	}
	var device DeviceInfo
	// Keep the security-sensitive top level strict while allowing a newer client
	// to add diagnostic device metadata without breaking an older gateway.
	if err := json.Unmarshal(wire.Device, &device); err != nil {
		return wire, DeviceInfo{}, err
	}
	return wire, device, nil
}

// handleClientEnroll validates the org enrollment credential, registers a
// stable device, and issues a least-privilege device session. Human identity
// and group roles are granted only by handleClientToken after IdP verification.
// POST /api/client/enroll
func (s *demoServer) handleClientEnroll(w http.ResponseWriter, r *http.Request) {
	correlationID := enrollmentCorrelationID(r)
	responseSchema := clientEnrollmentRequestSchema(r)
	w.Header().Set("X-Correlation-ID", correlationID)
	if r.Method != http.MethodPost {
		s.rejectClientEnrollment(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", correlationID, responseSchema)
		return
	}
	if s.rt == nil || s.rt.orgRegistry == nil || s.rt.fleetStore == nil || s.rt.orgSigner == nil || s.rt.refreshStore == nil {
		s.rejectClientEnrollment(w, http.StatusServiceUnavailable, "enrollment_unavailable", "enrollment service unavailable", correlationID, responseSchema)
		return
	}
	req, device, err := decodeClientEnrollRequest(r)
	if req.SchemaVersion > 0 {
		responseSchema = req.SchemaVersion
	}
	if err != nil {
		code, message := "invalid_request", "bad json"
		if strings.Contains(err.Error(), "unsupported enrollment schema version") {
			code, message = "unsupported_client_version", "unsupported enrollment schema version"
		}
		s.rejectClientEnrollment(w, http.StatusBadRequest, code, message, correlationID, responseSchema)
		return
	}
	if !validAppID.MatchString(req.AppID) {
		s.rejectClientEnrollment(w, http.StatusBadRequest, "invalid_app_id", "a valid app_id is required", correlationID, responseSchema)
		return
	}
	if !validDeviceID.MatchString(req.DeviceID) {
		s.rejectClientEnrollment(w, http.StatusBadRequest, "invalid_device_id", "a valid device_id is required", correlationID, responseSchema)
		return
	}

	rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), req.AppID)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		// Rate-limit invalid App-ID attempts per IP to blunt App-ID guessing.
		if s.rt.enrollLimiter != nil && !s.rt.enrollLimiter.allow(remoteIPOf(r)) {
			s.rejectClientEnrollment(w, http.StatusTooManyRequests, "rate_limited", "too many enrollment attempts", correlationID, responseSchema)
			return
		}
		knownExpired, knownErr := s.rt.fleetStore.AppIDPreviouslyEnrolledContext(r.Context(), req.AppID)
		if knownErr != nil {
			s.rejectClientEnrollment(w, http.StatusServiceUnavailable, "enrollment_unavailable", "enrollment service unavailable", correlationID, responseSchema)
			return
		}
		if knownExpired {
			s.rejectClientEnrollment(w, http.StatusGone, "expired_invitation", "enrollment credential has expired", correlationID, responseSchema)
			return
		}
		s.rejectClientEnrollment(w, http.StatusUnauthorized, "unknown_app_id", "invalid app_id", correlationID, responseSchema)
		return
	}
	if lookupErr != nil {
		s.rejectClientEnrollment(w, http.StatusServiceUnavailable, "enrollment_unavailable", "enrollment service unavailable", correlationID, responseSchema)
		return
	}
	if req.ExpectedTenant != "" && req.ExpectedTenant != rec.TenantID {
		s.rejectClientEnrollment(w, http.StatusConflict, "tenant_mismatch", "app_id belongs to a different tenant", correlationID, responseSchema)
		return
	}
	s.deviceAuthMu.Lock()
	defer s.deviceAuthMu.Unlock()

	subject := deviceSubject(rec.TenantID, req.DeviceID)
	roles := []string{"device"}
	credentialID := uuid.NewString()
	// Signing is side-effect free, so complete it before making the device
	// visible as enrolled.
	authToken, err := s.rt.orgSigner.SignDeviceWithCredentialAndPosture(
		subject, rec.TenantID, roles, req.DeviceID, credentialID, s.rt.deviceFailOpenFor(rec.TenantID),
	)
	if err != nil {
		s.rt.logger.Error("enroll token sign", "correlation_id", correlationID, "err", err)
		s.rejectClientEnrollment(w, http.StatusInternalServerError, "token_issue_failed", "failed to sign token", correlationID, responseSchema)
		return
	}
	clientVersion := ""
	if req.SchemaVersion == clientEnrollmentSchemaVersion {
		clientVersion = boundedMetadata(req.ClientVersion)
	}

	refreshToken, err := registerClientEnrollmentContext(r.Context(), s.rt.fleetStore, s.rt.refreshStore, &FleetDevice{
		DeviceID:           req.DeviceID,
		Hostname:           boundedMetadata(device.Hostname),
		OS:                 boundedMetadata(device.OS),
		OSVersion:          boundedMetadata(device.OSVersion),
		Username:           boundedMetadata(device.Username),
		Version:            clientVersion,
		EnrollmentVersion:  clientVersion,
		Email:              "",
		TenantID:           rec.TenantID,
		AppID:              req.AppID,
		DeviceCredentialID: credentialID,
		EnrolledAt:         time.Now(),
		LastSeenAt:         time.Now(),
	})
	if err != nil {
		if errors.Is(err, errDeviceRevoked) {
			s.rejectClientEnrollment(w, http.StatusForbidden, "device_revoked", "device enrollment has been revoked", correlationID, responseSchema)
			return
		}
		if errors.Is(err, errClientEnrollmentAppChanged) {
			s.rejectClientEnrollment(w, http.StatusUnauthorized, "unknown_app_id", "invalid app_id", correlationID, responseSchema)
			return
		}
		if errors.Is(err, errClientEnrollmentRegistration) {
			s.rt.logger.Error("register enrolled device", "correlation_id", correlationID, "err", err)
			s.rejectClientEnrollment(w, http.StatusInternalServerError, "registration_failed", "failed to register device", correlationID, responseSchema)
		} else {
			s.rt.logger.Error("refresh token issue", "correlation_id", correlationID, "err", err)
			s.rejectClientEnrollment(w, http.StatusInternalServerError, "token_issue_failed", "failed to issue refresh token", correlationID, responseSchema)
		}
		return
	}

	s.rt.logger.Info("client_enrolled",
		"correlation_id", correlationID,
		"schema_version", req.SchemaVersion,
		"client_version", boundedMetadata(req.ClientVersion),
		"client_build", boundedMetadata(req.ClientBuild),
		"gateway_version", buildversion.Version,
		"app_id_lookup", "accepted",
		"tenant_identity_present", rec.TenantID != "",
		"device_identity_present", req.DeviceID != "",
		"hostname_present", device.Hostname != "",
		"os", boundedMetadata(device.OS),
		"arch", boundedMetadata(device.Arch),
		"domain_present", device.Domain != "",
		"entra_joined", device.EntraJoined)

	response := map[string]any{
		"ok":            true,
		"project_id":    rec.TenantID,
		"auth_token":    authToken,
		"refresh_token": refreshToken,
		"email":         subject,
	}
	// Schema-zero clients predate strict handshake fields and some reject
	// unknown response properties. Keep their success payload compatible while
	// every schema-one client receives and validates an explicit handshake.
	if req.SchemaVersion == clientEnrollmentSchemaVersion {
		response["correlation_id"] = correlationID
		response["schema_version"] = clientEnrollmentSchemaVersion
		response["gateway_version"] = buildversion.Version
		response["supported_schema_versions"] = []int{clientEnrollmentSchemaVersion}
	}
	writeJSON(w, http.StatusOK, response)
}

func validClientEnrollmentTenantID(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 128 {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) || unicode.IsSpace(char) || strings.ContainsRune("/?#", char) {
			return false
		}
	}
	return true
}

func deviceSubject(tenantID, deviceID string) string {
	digest := sha256.Sum256([]byte("aifw-device\x00" + tenantID + "\x00" + deviceID))
	return "device:" + base64.RawURLEncoding.EncodeToString(digest[:18])
}

func boundedMetadata(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 255 {
		return string(runes[:255])
	}
	return value
}

// handleClientToken exchanges an IdP token for a WCF auth token.
// POST /api/client/token
func (s *demoServer) handleClientToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.orgRegistry == nil || s.rt.fleetStore == nil || s.rt.orgSigner == nil || s.rt.refreshStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}
	var req struct {
		AppID         string `json:"app_id"`
		FirebaseToken string `json:"firebase_token"`
		DeviceID      string `json:"device_id"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if !validAppID.MatchString(req.AppID) || req.FirebaseToken == "" || len(req.FirebaseToken) > 128<<10 || !validDeviceID.MatchString(req.DeviceID) {
		writeJSON(w, 400, map[string]string{"error": "app_id, firebase_token, and valid device_id are required"})
		return
	}

	rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), req.AppID)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	if lookupErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}

	// Verify the IdP token: signature + issuer + audience/tenant scope. This
	// rejects unsigned or wrong-tenant tokens (the previous unverified decode
	// accepted them). Handles the gateway (admin-issued), Entra, and Firebase
	// paths per the org's SSO provider.
	claims, err := s.verifyClientExchangeToken(r.Context(), rec, req.FirebaseToken)
	if err != nil {
		if errors.Is(err, errIDPKeyServiceUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "identity provider verification unavailable"})
			return
		}
		writeJSON(w, 401, map[string]string{"error": "invalid token"})
		return
	}
	s.deviceAuthMu.Lock()
	defer s.deviceAuthMu.Unlock()
	credentialID, active, deviceErr := s.rt.fleetStore.DeviceCredentialContext(r.Context(), rec.TenantID, req.DeviceID)
	if deviceErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}
	if !active {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "device is not enrolled"})
		return
	}

	// Extract email and groups.
	email := normalizeIdentityEmail(extractEmail(claims))
	if email == "" {
		writeJSON(w, 400, map[string]string{"error": "token missing valid email claim"})
		return
	}
	roles, err := normalizeClientRoles(extractGroupClaims(claims))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token contains invalid role claims"})
		return
	}

	// Sign a WCF auth token.
	authToken, err := signDeviceAccessToken(
		s.rt.orgSigner, email, rec.TenantID, roles, req.DeviceID, credentialID,
		s.rt.deviceFailOpenFor(rec.TenantID),
	)
	if err != nil {
		s.rt.logger.Error("org token sign", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to sign token"})
		return
	}

	// Issue refresh token.
	refreshToken, err := s.rt.refreshStore.StoreContext(r.Context(), req.AppID, email, rec.TenantID, req.DeviceID, roles)
	if err != nil {
		if errors.Is(err, errDeviceRevoked) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "device is not enrolled"})
			return
		}
		s.rt.logger.Error("refresh token issue", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to issue refresh token"})
		return
	}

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
	if s.rt == nil || s.rt.orgRegistry == nil || s.rt.fleetStore == nil || s.rt.orgSigner == nil || s.rt.refreshStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}
	var req struct {
		AppID        string `json:"app_id"`
		RefreshToken string `json:"refresh_token"`
		DeviceID     string `json:"device_id"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad json"})
		return
	}
	if !validAppID.MatchString(req.AppID) || req.RefreshToken == "" || len(req.RefreshToken) > 512 || !validDeviceID.MatchString(req.DeviceID) {
		writeJSON(w, 400, map[string]string{"error": "app_id, refresh_token, and valid device_id are required"})
		return
	}
	s.deviceAuthMu.Lock()
	defer s.deviceAuthMu.Unlock()

	rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), req.AppID)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid refresh token"})
		return
	}
	if lookupErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}
	credentialID, active, deviceErr := s.rt.fleetStore.DeviceCredentialContext(r.Context(), rec.TenantID, req.DeviceID)
	if deviceErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}
	if !active {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid refresh token"})
		return
	}

	entry, newRefresh, err := s.rt.refreshStore.Rotate(r.Context(), req.RefreshToken, req.AppID, req.DeviceID)
	if err != nil {
		if errors.Is(err, errInvalidRefreshToken) || errors.Is(err, errRefreshTokenExpired) || errors.Is(err, errRefreshTokenReplay) {
			if errors.Is(err, errRefreshTokenReplay) && s.rt.logger != nil {
				s.rt.logger.Warn("refresh_token_replay", "app_id", req.AppID, "device_id", req.DeviceID)
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid refresh token"})
			return
		}
		if s.rt.logger != nil {
			s.rt.logger.Error("refresh token rotation unavailable", "err", err)
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "token service unavailable"})
		return
	}

	// Sign new auth token.
	authToken, err := signDeviceAccessToken(
		s.rt.orgSigner, entry.Email, entry.TenantID, entry.Roles, req.DeviceID, credentialID,
		s.rt.deviceFailOpenFor(entry.TenantID),
	)
	if err != nil {
		s.rt.logger.Error("org token refresh sign", "err", err)
		writeJSON(w, 500, map[string]string{"error": "failed to sign token"})
		return
	}

	writeJSON(w, 200, map[string]any{
		"auth_token":    authToken,
		"refresh_token": newRefresh,
		"email":         entry.Email,
	})
}

func signDeviceAccessToken(signer *OrgTokenSigner, subject, tenantID string, roles []string, deviceID, credentialID string, failOpen bool) (string, error) {
	if credentialID == legacyDeviceCredentialID {
		return signer.SignDeviceWithPosture(subject, tenantID, roles, deviceID, failOpen)
	}
	return signer.SignDeviceWithCredentialAndPosture(subject, tenantID, roles, deviceID, credentialID, failOpen)
}

// handleOrgAuthMethod returns the auth method for a given App ID.
// GET /api/org/auth-method?app_id=...
func (s *demoServer) handleOrgAuthMethod(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.orgRegistry == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization service unavailable"})
		return
	}
	appID := r.URL.Query().Get("app_id")
	if !validAppID.MatchString(appID) {
		writeJSON(w, 400, map[string]string{"error": "valid app_id query param required"})
		return
	}

	rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), appID)
	if errors.Is(lookupErr, ErrOrgNotFound) {
		writeJSON(w, 404, map[string]string{"error": "unknown app_id"})
		return
	}
	if lookupErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization lookup unavailable"})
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
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.rt == nil || s.rt.orgSigner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signing service unavailable"})
		return
	}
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
	scheme := "http"
	if requestUsesHTTPS(r) {
		scheme = "https"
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
	default:
		// "none" and legacy unsupported values have no external SSO issuers.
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
