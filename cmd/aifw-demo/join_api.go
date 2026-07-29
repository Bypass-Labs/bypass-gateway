package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/controlplane"
)

const (
	workspacePending            = "pending"
	workspaceIndividual         = "individual"
	workspaceOrganizationAdmin  = "organization_admin"
	workspaceOrganizationMember = "organization_member"
	organizationJoinResume      = "invitation_resume"
	onboardingResumeCookieName  = "wcf_join_resume"
	onboardingResumeCookiePath  = "/api/onboarding"
	onboardingResumeTTL         = 30 * time.Minute
)

var (
	errOnboardingWorkspaceUnauthorized = errors.New("identity has no durable workspace authority")
	errInvitationResumeUnavailable     = errors.New("invitation resume is unavailable")
)

type onboardingInvitationResume struct {
	Credential string `json:"credential"`
	ExpiresAt  int64  `json:"expires_at"`
}

type resolvedOnboardingWorkspace struct {
	Type       string
	TenantID   string
	Role       string
	Profile    *IndividualProfile
	Membership *OrganizationMembership
}

type onboardingCredentialRequest struct {
	Kind             string `json:"kind"`
	Credential       string `json:"credential"`
	ExpectedRevision int64  `json:"expected_revision"`
}

var onboardingConfigurationTransition = map[string][]string{
	"preserved": {
		"Device identity and local installation",
		"Proxy, TLS, and update preferences",
		"Local request history",
	},
	"not_transferred": {
		"Local detector and routing preferences must be reviewed separately",
	},
	"organization_managed": {
		"Browser workspace membership and signed session",
		"Managed policy in the organization workspace",
	},
}

func (s *demoServer) onboardingResumeCipher() (cipher.AEAD, error) {
	// Database-backed deployments require auditHMACKey to be stable, so sealed
	// resumes work across replicas and restarts. The no-database demo generates
	// this key per process and intentionally invalidates resumes on server restart.
	if s == nil || s.rt == nil || len(s.rt.auditHMACKey) != sha256.Size {
		return nil, errInvitationResumeUnavailable
	}
	derive := hmac.New(sha256.New, s.rt.auditHMACKey)
	_, _ = derive.Write([]byte("wcf/onboarding/invitation-resume/aes-gcm/v1"))
	block, err := aes.NewCipher(derive.Sum(nil))
	if err != nil {
		return nil, fmt.Errorf("initialize invitation resume cipher: %w", err)
	}
	return cipher.NewGCM(block)
}

func (s *demoServer) sealOnboardingInvitationResume(credential string, now time.Time) (string, time.Time, error) {
	aead, err := s.onboardingResumeCipher()
	if err != nil {
		return "", time.Time{}, err
	}
	expiresAt := now.UTC().Add(onboardingResumeTTL)
	plaintext, err := json.Marshal(onboardingInvitationResume{Credential: credential, ExpiresAt: expiresAt.Unix()})
	if err != nil {
		return "", time.Time{}, fmt.Errorf("encode invitation resume: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", time.Time{}, fmt.Errorf("generate invitation resume nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, plaintext, []byte(onboardingResumeCookieName+"/v1"))
	return base64.RawURLEncoding.EncodeToString(sealed), expiresAt, nil
}

func (s *demoServer) onboardingInvitationFromResume(r *http.Request, now time.Time) (string, bool) {
	if r == nil {
		return "", false
	}
	cookie, err := r.Cookie(onboardingResumeCookieName)
	if err != nil {
		return "", false
	}
	sealed, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cookie.Value))
	if err != nil {
		return "", false
	}
	aead, err := s.onboardingResumeCipher()
	if err != nil || len(sealed) < aead.NonceSize()+aead.Overhead() {
		return "", false
	}
	nonce := sealed[:aead.NonceSize()]
	plaintext, err := aead.Open(nil, nonce, sealed[aead.NonceSize():], []byte(onboardingResumeCookieName+"/v1"))
	if err != nil {
		return "", false
	}
	var resume onboardingInvitationResume
	if err := json.Unmarshal(plaintext, &resume); err != nil || resume.ExpiresAt <= now.Unix() {
		return "", false
	}
	_, credential, err := normalizeOnboardingCredential(organizationJoinInvitation, resume.Credential)
	if err != nil {
		return "", false
	}
	return credential, true
}

func (s *demoServer) clearOnboardingInvitationResume(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: onboardingResumeCookieName, Value: "", Path: onboardingResumeCookiePath, HttpOnly: true,
		Secure: requestUsesHTTPS(r), SameSite: http.SameSiteStrictMode,
		MaxAge: -1, Expires: time.Unix(1, 0).UTC(),
	})
}

func writeInvitationResumeUnavailable(w http.ResponseWriter) {
	writeOnboardingError(w, http.StatusGone, "invitation_resume_unavailable",
		"This invitation link can no longer be resumed.",
		"Open the original invitation link again or paste a current invitation code.")
}

func (s *demoServer) handleOnboardingInvitationResume(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	beginOnboardingRequest(w, r)
	if site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); site != "" && site != "same-origin" {
		writeOnboardingError(w, http.StatusForbidden, "cross_site_request",
			"The invitation could not be resumed from another site.", "Open the invitation link directly in this browser.")
		return
	}
	switch r.Method {
	case http.MethodDelete:
		s.clearOnboardingInvitationResume(w, r)
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
		if mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])); mediaType != "application/json" {
			writeOnboardingError(w, http.StatusUnsupportedMediaType, "invalid_content_type",
				"The invitation exchange format is invalid.", "Open the invitation link again.")
			return
		}
		var req struct {
			Invitation string `json:"invitation"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			writeOnboardingError(w, http.StatusBadRequest, "invalid_request",
				"The invitation link is invalid.", "Ask an organization administrator for a new invitation.")
			return
		}
		_, credential, err := normalizeOnboardingCredential(organizationJoinInvitation, req.Invitation)
		if err != nil {
			writeOnboardingError(w, http.StatusBadRequest, "invitation_invalid",
				"The invitation link is invalid.", "Ask an organization administrator for a new invitation.")
			return
		}
		sealed, expiresAt, err := s.sealOnboardingInvitationResume(credential, time.Now())
		if err != nil {
			writeOnboardingError(w, http.StatusServiceUnavailable, "invitation_resume_unavailable",
				"The invitation could not be saved for sign-in.", "Try opening the invitation link again.")
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: onboardingResumeCookieName, Value: sealed, Path: onboardingResumeCookiePath, HttpOnly: true,
			Secure: requestUsesHTTPS(r), SameSite: http.SameSiteStrictMode,
			MaxAge: int(onboardingResumeTTL / time.Second), Expires: expiresAt,
		})
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "POST, DELETE")
		writeOnboardingError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", "Reload the page and try again.")
	}
}

func (s *demoServer) resolveOnboardingCredential(r *http.Request, req onboardingCredentialRequest) (string, string, error) {
	if strings.EqualFold(strings.TrimSpace(req.Kind), organizationJoinResume) {
		if strings.TrimSpace(req.Credential) != "" {
			return "", "", errors.New("resumed invitation requests cannot include a credential")
		}
		credential, ok := s.onboardingInvitationFromResume(r, time.Now())
		if !ok {
			return "", "", errInvitationResumeUnavailable
		}
		return organizationJoinInvitation, credential, nil
	}
	return normalizeOnboardingCredential(req.Kind, req.Credential)
}

func (s *demoServer) resolveOnboardingWorkspace(ctx context.Context, id verifiedIdentity) (resolvedOnboardingWorkspace, error) {
	if s == nil || s.rt == nil || s.rt.orgRegistry == nil {
		return resolvedOnboardingWorkspace{}, errors.New("onboarding service unavailable")
	}

	// The built-in presentation administrator is the sole intentional
	// unregistered organization exception retained by control-plane auth.
	if id.Gateway && id.AuthSource == authSourceBuiltin && strings.EqualFold(id.TenantID, "meridian") && claimRolesContains(id.Roles, "admin") {
		return resolvedOnboardingWorkspace{Type: workspaceOrganizationAdmin, TenantID: "meridian", Role: "admin"}, nil
	}

	// Firebase identity tokens derive admin authority from the provider-bound
	// registry row. Gateway tokens must also carry an admin role; a server-signed
	// viewer/member token is never upgraded solely because its email matches.
	if !id.Gateway || claimRolesContains(id.Roles, "admin") {
		rec, err := s.rt.orgRegistry.LookupByEmail(ctx, id.Email)
		switch {
		case err == nil && adminAuthSourceMatches(rec, id.AuthSource):
			return resolvedOnboardingWorkspace{
				Type: workspaceOrganizationAdmin, TenantID: rec.TenantID, Role: "admin",
			}, nil
		case err == nil:
			// Equal email addresses from different identity providers do not share
			// administrator authority. Continue with this provider's own profile.
		case errors.Is(err, ErrOrgNotFound):
			// Continue with optional-organization onboarding.
		case err != nil:
			return resolvedOnboardingWorkspace{}, fmt.Errorf("resolve organization administrator: %w", err)
		}
	}

	if s.rt.individualProfiles == nil {
		if id.Gateway && !strings.EqualFold(id.TenantID, unassignedTenant) {
			return resolvedOnboardingWorkspace{}, errOnboardingWorkspaceUnauthorized
		}
		return resolvedOnboardingWorkspace{}, errors.New("onboarding service unavailable")
	}

	profile, err := s.rt.individualProfiles.Get(ctx, id.Email, id.AuthSource)
	if errors.Is(err, ErrIndividualProfileNotFound) {
		if id.Gateway && !strings.EqualFold(id.TenantID, unassignedTenant) {
			return resolvedOnboardingWorkspace{}, errOnboardingWorkspaceUnauthorized
		}
		return resolvedOnboardingWorkspace{Type: workspacePending}, nil
	}
	if err != nil {
		return resolvedOnboardingWorkspace{}, err
	}
	if profile.State == individualProfileActive {
		return resolvedOnboardingWorkspace{
			Type: workspaceIndividual, TenantID: profile.TenantID, Role: "individual", Profile: &profile,
		}, nil
	}

	membership, err := s.rt.individualProfiles.Membership(ctx, id.Email, id.AuthSource)
	if err != nil {
		return resolvedOnboardingWorkspace{}, fmt.Errorf("joined profile has no organization membership: %w", err)
	}
	if membership.TenantID != profile.JoinedTenantID {
		return resolvedOnboardingWorkspace{}, errors.New("joined profile membership is inconsistent")
	}
	if _, err := s.rt.orgRegistry.LookupByTenant(ctx, membership.TenantID); err != nil {
		if errors.Is(err, ErrOrgDeletionPending) {
			return resolvedOnboardingWorkspace{}, ErrOrgDeletionPending
		}
		if errors.Is(err, ErrOrgNotFound) {
			return resolvedOnboardingWorkspace{}, errOnboardingWorkspaceUnauthorized
		}
		return resolvedOnboardingWorkspace{}, fmt.Errorf("resolve membership organization: %w", err)
	}
	return resolvedOnboardingWorkspace{
		Type: workspaceOrganizationMember, TenantID: membership.TenantID, Role: membership.Role,
		Profile: &profile, Membership: &membership,
	}, nil
}

func onboardingActor(id verifiedIdentity) []byte {
	return (controlplane.Principal{Subject: id.AuthSource + ":" + id.Email}).ActorHMAC()
}

func (s *demoServer) mintOnboardingSession(id verifiedIdentity, workspace resolvedOnboardingWorkspace) (string, error) {
	if s == nil || s.rt == nil || s.rt.orgSigner == nil {
		return "", nil
	}
	if workspace.Type == workspacePending {
		return s.rt.orgSigner.SignForAuthSource(id.Email, unassignedTenant, []string{"admin"}, id.AuthSource)
	}
	return s.rt.orgSigner.SignForAuthSource(id.Email, workspace.TenantID, []string{workspace.Role}, id.AuthSource)
}

func onboardingStatusPayload(workspace resolvedOnboardingWorkspace, token string) map[string]any {
	revision := int64(0)
	if workspace.Profile != nil {
		revision = workspace.Profile.Revision
	}
	payload := map[string]any{
		"workspace_type":        workspace.Type,
		"tenant_id":             workspace.TenantID,
		"role":                  workspace.Role,
		"revision":              revision,
		"needs_onboarding":      workspace.Type == workspacePending,
		"can_join_organization": workspace.Type == workspacePending || workspace.Type == workspaceIndividual,
		"demo":                  strings.EqualFold(workspace.TenantID, "meridian"),
	}
	if token != "" {
		payload["token"] = token
	}
	return payload
}

// handleOnboardingStatus returns durable state for refresh, restart, and
// another-device recovery. It may refresh a gateway token from a Firebase or
// stale pre-join session, but it never mutates onboarding state.
func (s *demoServer) handleOnboardingStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	correlationID := beginOnboardingRequest(w, r)
	if r.Method != http.MethodGet {
		writeOnboardingError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", "Reload the page and try again.")
		return
	}
	id, err := s.authOnboardingUser(r)
	if err != nil {
		writeOnboardingAuthError(w, err)
		return
	}
	workspace, err := s.resolveOnboardingWorkspace(r.Context(), id)
	if err != nil {
		writeOnboardingResolutionError(w, err)
		return
	}
	token, err := s.mintOnboardingSession(id, workspace)
	if err != nil {
		writeOnboardingError(w, http.StatusServiceUnavailable, "session_unavailable", "A workspace session could not be issued.", "Try again. Your workspace state is already saved.")
		return
	}
	payload := onboardingStatusPayload(workspace, token)
	_, payload["invitation_resume_available"] = s.onboardingInvitationFromResume(r, time.Now())
	if workspace.Type == workspaceOrganizationAdmin || workspace.Type == workspaceOrganizationMember {
		s.clearOnboardingInvitationResume(w, r)
		payload["invitation_resume_available"] = false
	}
	payload["correlation_id"] = correlationID
	writeJSON(w, http.StatusOK, payload)
}

func (s *demoServer) handleOnboardingSkip(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	correlationID := beginOnboardingRequest(w, r)
	if r.Method != http.MethodPost {
		writeOnboardingError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", "Reload the page and try again.")
		return
	}
	id, err := s.authOnboardingUser(r)
	if err != nil {
		writeOnboardingAuthError(w, err)
		return
	}
	current, err := s.resolveOnboardingWorkspace(r.Context(), id)
	if err != nil {
		writeOnboardingResolutionError(w, err)
		return
	}
	if current.Type == workspaceOrganizationAdmin || current.Type == workspaceOrganizationMember {
		writeOnboardingError(w, http.StatusConflict, "organization_already_joined", "This account already belongs to an organization.", "Open the organization workspace instead.")
		return
	}

	profile, created, err := s.rt.individualProfiles.Skip(r.Context(), id.Email, id.AuthSource, onboardingActor(id))
	if errors.Is(err, ErrIndividualProfileJoined) {
		writeOnboardingError(w, http.StatusConflict, "organization_already_joined", "This account already belongs to an organization.", "Refresh to open the organization workspace.")
		return
	}
	if err != nil {
		writeOnboardingError(w, http.StatusServiceUnavailable, "individual_workspace_unavailable", "Your individual workspace could not be prepared.", "Try again. No duplicate workspace will be created.")
		return
	}
	workspace := resolvedOnboardingWorkspace{
		Type: workspaceIndividual, TenantID: profile.TenantID, Role: "individual", Profile: &profile,
	}
	token, err := s.mintOnboardingSession(id, workspace)
	if err != nil {
		writeOnboardingError(w, http.StatusServiceUnavailable, "session_unavailable", "Your workspace was saved, but its session could not be issued.", "Try again; the same workspace will be recovered.")
		return
	}
	payload := onboardingStatusPayload(workspace, token)
	payload["created"] = created
	payload["next_url"] = "/app"
	payload["correlation_id"] = correlationID
	s.clearOnboardingInvitationResume(w, r)
	writeJSON(w, http.StatusOK, payload)
}

func (s *demoServer) handleOnboardingJoinPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	correlationID := beginOnboardingRequest(w, r)
	if r.Method != http.MethodPost {
		writeOnboardingError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", "Reload the page and try again.")
		return
	}
	id, err := s.authOnboardingUser(r)
	if err != nil {
		writeOnboardingAuthError(w, err)
		return
	}
	current, err := s.resolveOnboardingWorkspace(r.Context(), id)
	if err != nil {
		writeOnboardingResolutionError(w, err)
		return
	}
	if current.Type == workspaceOrganizationAdmin || current.Type == workspaceOrganizationMember {
		writeOnboardingError(w, http.StatusConflict, "organization_already_joined", "This account already belongs to an organization.", "Open the current organization workspace.")
		return
	}
	var req onboardingCredentialRequest
	if err := decodeRequestJSON(r, &req); err != nil {
		writeOnboardingError(w, http.StatusBadRequest, "invalid_request", "Enter a valid App ID or invitation.", "Check the value and try again.")
		return
	}
	kind, credential, err := s.resolveOnboardingCredential(r, req)
	if err != nil {
		if errors.Is(err, errInvitationResumeUnavailable) {
			writeInvitationResumeUnavailable(w)
			return
		}
		writeOnboardingError(w, http.StatusBadRequest, "invalid_credential", "Enter a valid App ID or invitation.", "Check the value and try again.")
		return
	}

	var preview OrganizationInvitationPreview
	switch kind {
	case organizationJoinAppID:
		rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), credential)
		if errors.Is(lookupErr, ErrOrgNotFound) {
			writeOnboardingError(w, http.StatusNotFound, "app_id_not_found", "That App ID does not match an organization.", "Ask an organization administrator for the current App ID.")
			return
		}
		if lookupErr != nil {
			writeOnboardingError(w, http.StatusServiceUnavailable, "organization_lookup_unavailable", "The organization could not be checked.", "Try again without changing the credential.")
			return
		}
		preview = OrganizationInvitationPreview{TenantID: rec.TenantID, Role: organizationRoleMember}
	case organizationJoinInvitation:
		preview, err = s.rt.individualProfiles.PreviewInvitation(r.Context(), id.Email, credential)
		if err != nil {
			writeOrganizationJoinError(w, err)
			return
		}
	}
	revision := int64(0)
	if current.Profile != nil {
		revision = current.Profile.Revision
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"organization": map[string]any{
			"tenant_id": preview.TenantID,
			"role":      preview.Role,
			"expires_at": func() any {
				if preview.ExpiresAt.IsZero() {
					return nil
				}
				return preview.ExpiresAt
			}(),
		},
		"expected_revision":        revision,
		"configuration_transition": onboardingConfigurationTransition,
		"correlation_id":           correlationID,
	})
}

func (s *demoServer) handleOnboardingJoin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	correlationID := beginOnboardingRequest(w, r)
	if r.Method != http.MethodPost {
		writeOnboardingError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed.", "Reload the page and try again.")
		return
	}
	id, err := s.authOnboardingUser(r)
	if err != nil {
		writeOnboardingAuthError(w, err)
		return
	}
	current, err := s.resolveOnboardingWorkspace(r.Context(), id)
	if err != nil {
		writeOnboardingResolutionError(w, err)
		return
	}
	// A completed member may reach this handler through a network retry. Let the
	// store replay the matching idempotency receipt; administrators have no
	// member transition to replay and remain blocked here.
	if current.Type == workspaceOrganizationAdmin {
		writeOnboardingError(w, http.StatusConflict, "organization_already_joined", "This account already belongs to an organization.", "Open the current organization workspace.")
		return
	}
	var req onboardingCredentialRequest
	if err := decodeRequestJSON(r, &req); err != nil {
		writeOnboardingError(w, http.StatusBadRequest, "invalid_request", "Enter a valid App ID or invitation.", "Preview the organization again, then retry.")
		return
	}
	kind, credential, err := s.resolveOnboardingCredential(r, req)
	if err != nil {
		if errors.Is(err, errInvitationResumeUnavailable) {
			writeInvitationResumeUnavailable(w)
			return
		}
		writeOnboardingError(w, http.StatusBadRequest, "invalid_credential", "Enter a valid App ID or invitation.", "Check the value and preview the organization again.")
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if req.ExpectedRevision < 0 || validateOnboardingIdempotencyKey(idempotencyKey) != nil {
		writeOnboardingError(w, http.StatusBadRequest, "invalid_request", "A valid request key and workspace revision are required.", "Preview the organization again, then retry.")
		return
	}
	actor := onboardingActor(id)
	var result OrganizationJoinResult
	switch kind {
	case organizationJoinAppID:
		rec, lookupErr := s.rt.orgRegistry.LookupByAppID(r.Context(), credential)
		if errors.Is(lookupErr, ErrOrgNotFound) {
			_ = s.rt.individualProfiles.RecordJoinFailure(r.Context(), id.Email, id.AuthSource, "app_id_not_found", actor)
			writeOnboardingError(w, http.StatusNotFound, "app_id_not_found", "That App ID does not match an organization.", "Ask an organization administrator for the current App ID.")
			return
		}
		if lookupErr != nil {
			writeOnboardingError(w, http.StatusServiceUnavailable, "organization_lookup_unavailable", "The organization could not be checked.", "Try again without changing the credential.")
			return
		}
		result, err = s.rt.individualProfiles.JoinByAppID(r.Context(), id.Email, id.AuthSource,
			rec.TenantID, credential, req.ExpectedRevision, idempotencyKey, actor)
	case organizationJoinInvitation:
		result, err = s.rt.individualProfiles.JoinByInvitation(r.Context(), id.Email, id.AuthSource,
			credential, req.ExpectedRevision, idempotencyKey, actor)
	}
	if err != nil {
		code := onboardingJoinErrorCode(err)
		if code != "join_unavailable" {
			_ = s.rt.individualProfiles.RecordJoinFailure(r.Context(), id.Email, id.AuthSource, code, actor)
		}
		writeOrganizationJoinError(w, err)
		return
	}
	workspace := resolvedOnboardingWorkspace{
		Type: workspaceOrganizationMember, TenantID: result.Membership.TenantID, Role: result.Membership.Role,
		Profile: &result.Profile, Membership: &result.Membership,
	}
	token, err := s.mintOnboardingSession(id, workspace)
	if err != nil {
		writeOnboardingError(w, http.StatusServiceUnavailable, "session_unavailable", "Your organization membership was saved, but its session could not be issued.", "Try again; the completed membership will be recovered.")
		return
	}
	payload := onboardingStatusPayload(workspace, token)
	payload["joined"] = result.Changed
	payload["replayed"] = result.Replayed
	payload["join_timing"] = result.Kind
	payload["next_url"] = "/app?joined=1"
	payload["configuration_transition"] = onboardingConfigurationTransition
	payload["correlation_id"] = correlationID
	writeJSON(w, http.StatusOK, payload)
}

func (s *demoServer) handleAdminInvitations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s == nil || s.rt == nil || s.rt.individualProfiles == nil || s.rt.orgRegistry == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "invitation service unavailable"})
		return
	}
	principal, ok := controlplane.PrincipalFromContext(r.Context())
	if !ok || !principal.HasAnyRole("admin") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
		return
	}
	var req struct {
		TenantID       string `json:"tenant_id"`
		Email          string `json:"email"`
		Role           string `json:"role"`
		ExpiresInHours int    `json:"expires_in_hours"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	tenantID, err := normalizeOnboardingTarget(req.TenantID)
	if err != nil || !principal.AllowsTenant(tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	if _, err := s.rt.orgRegistry.LookupByTenant(r.Context(), tenantID); errors.Is(err, ErrOrgNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "organization not found"})
		return
	} else if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization lookup unavailable"})
		return
	}
	if req.ExpiresInHours == 0 {
		req.ExpiresInHours = 72
	}
	if req.ExpiresInHours < 1 || req.ExpiresInHours > 24*30 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_hours must be between 1 and 720"})
		return
	}
	token, preview, err := s.rt.individualProfiles.CreateInvitation(r.Context(), tenantID, req.Email,
		req.Role, time.Now().Add(time.Duration(req.ExpiresInHours)*time.Hour), principal.ActorHMAC())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid invitation request"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":      token,
		"join_url":   "/join#invite=" + url.QueryEscape(token),
		"tenant_id":  preview.TenantID,
		"role":       preview.Role,
		"expires_at": preview.ExpiresAt,
	})
}

func normalizeOnboardingCredential(kind, credential string) (string, string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	credential = strings.TrimSpace(credential)
	if len(credential) < 3 || len(credential) > 512 {
		return "", "", errors.New("invalid organization credential")
	}
	switch kind {
	case organizationJoinAppID:
		if !validAppID.MatchString(credential) {
			return "", "", errors.New("invalid App ID")
		}
	case organizationJoinInvitation:
		if _, err := organizationInvitationTokenHash(credential); err != nil {
			return "", "", ErrInvitationInvalid
		}
	default:
		return "", "", errors.New("credential kind must be app_id or invitation")
	}
	return kind, credential, nil
}

func writeOnboardingAuthError(w http.ResponseWriter, err error) {
	if errors.Is(err, errControlPlaneUnavailable) {
		writeOnboardingError(w, http.StatusServiceUnavailable, "authentication_unavailable", "Sign-in verification is temporarily unavailable.", "Try again without signing out.")
		return
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="wcf-onboarding"`)
	writeOnboardingError(w, http.StatusUnauthorized, "authentication_required", "Sign in is required.", "Sign in again, then return to this page.")
}

func writeOnboardingResolutionError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrOrgDeletionPending) {
		writeOnboardingError(w, http.StatusGone, "organization_recovery_pending",
			"This organization is unavailable while account recovery is pending.",
			"Contact the platform owner. A restored organization requires a fresh session.")
		return
	}
	if errors.Is(err, errOnboardingWorkspaceUnauthorized) {
		writeOnboardingError(w, http.StatusForbidden, "workspace_not_registered", "This session has no registered workspace access.", "Sign in again or ask an organization administrator to issue a new invitation.")
		return
	}
	writeOnboardingError(w, http.StatusServiceUnavailable, "onboarding_unavailable", "Your workspace status is temporarily unavailable.", "Try again without signing out. Your existing setup has not changed.")
}

func onboardingJoinErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrInvitationInvalid):
		return "invitation_invalid"
	case errors.Is(err, ErrInvitationExpired):
		return "invitation_expired"
	case errors.Is(err, ErrInvitationUsed):
		return "invitation_used"
	case errors.Is(err, ErrInvitationIdentityMismatch):
		return "invitation_identity_mismatch"
	case errors.Is(err, ErrOrganizationAlreadyJoined), errors.Is(err, ErrIndividualProfileJoined):
		return "organization_already_joined"
	case errors.Is(err, ErrOnboardingRevisionConflict):
		return "revision_conflict"
	case errors.Is(err, ErrOnboardingRequestConflict):
		return "idempotency_conflict"
	default:
		return "join_unavailable"
	}
}

func writeOrganizationJoinError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvitationInvalid):
		writeOnboardingError(w, http.StatusBadRequest, "invitation_invalid", "This invitation is not valid.", "Ask an organization administrator for a new invitation or use an App ID.")
	case errors.Is(err, ErrInvitationExpired):
		writeOnboardingError(w, http.StatusGone, "invitation_expired", "This invitation has expired.", "Ask an organization administrator to create a new invitation.")
	case errors.Is(err, ErrInvitationUsed):
		writeOnboardingError(w, http.StatusConflict, "invitation_used", "This invitation has already been used.", "Sign in with the account that accepted it, or ask for a new invitation.")
	case errors.Is(err, ErrInvitationIdentityMismatch):
		writeOnboardingError(w, http.StatusForbidden, "invitation_identity_mismatch", "This invitation was issued to a different email address.", "Sign in with the invited account or ask for a corrected invitation.")
	case errors.Is(err, ErrOrganizationAlreadyJoined), errors.Is(err, ErrIndividualProfileJoined):
		writeOnboardingError(w, http.StatusConflict, "organization_already_joined", "This account already belongs to an organization.", "Refresh to open the current organization workspace.")
	case errors.Is(err, ErrOnboardingRevisionConflict):
		writeOnboardingError(w, http.StatusConflict, "revision_conflict", "Your workspace changed in another session.", "Refresh the organization preview before trying again.")
	case errors.Is(err, ErrOnboardingRequestConflict):
		writeOnboardingError(w, http.StatusConflict, "idempotency_conflict", "This retry key was already used for another join request.", "Preview again and retry; a new request key will be generated.")
	default:
		writeOnboardingError(w, http.StatusServiceUnavailable, "join_unavailable", "The organization could not be joined right now.", "Try again. No partial membership was created.")
	}
}

func writeOnboardingError(w http.ResponseWriter, status int, code, message, recovery string) {
	correlationID := w.Header().Get("X-Correlation-ID")
	writeJSON(w, status, map[string]string{
		"code": code, "error": message, "recovery": recovery, "correlation_id": correlationID,
	})
}

func beginOnboardingRequest(w http.ResponseWriter, r *http.Request) string {
	correlationID := policyCorrelationID(r)
	w.Header().Set("X-Correlation-ID", correlationID)
	return correlationID
}
