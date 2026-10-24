package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
)

func newOnboardingAPITestServer(t *testing.T) (*demoServer, string) {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "acme", AppID: "app-acme", AdminEmail: "admin@example.com",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	s := &demoServer{rt: &demoRuntime{
		orgRegistry: registry, orgSigner: signer, individualProfiles: NewIndividualProfileStore(),
		auditHMACKey: bytes.Repeat([]byte{0x71}, 32),
	}}
	token, err := signer.SignForAuthSource("user@example.com", unassignedTenant, []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

func TestOnboardingInvitationResumeSurvivesBrowserAndServerRestartWithoutExposingSecret(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)
	invitation, _, err := s.rt.individualProfiles.CreateInvitation(t.Context(), "acme", "user@example.com",
		organizationRoleViewer, time.Now().Add(time.Hour), onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}

	captureReq := httptest.NewRequest(http.MethodPost, "https://gateway.example/api/onboarding/invitation/resume",
		strings.NewReader(`{"invitation":"`+invitation+`"}`))
	captureReq.Header.Set("Content-Type", "application/json")
	captureReq.Header.Set("Sec-Fetch-Site", "same-origin")
	captureRes := httptest.NewRecorder()
	s.handleOnboardingInvitationResume(captureRes, captureReq)
	if captureRes.Code != http.StatusNoContent || strings.Contains(captureRes.Body.String(), invitation) {
		t.Fatalf("capture status=%d body=%s", captureRes.Code, captureRes.Body.String())
	}
	var resumeCookie *http.Cookie
	for _, cookie := range captureRes.Result().Cookies() {
		if cookie.Name == onboardingResumeCookieName {
			resumeCookie = cookie
			break
		}
	}
	if resumeCookie == nil || !resumeCookie.HttpOnly || !resumeCookie.Secure ||
		resumeCookie.SameSite != http.SameSiteStrictMode || resumeCookie.MaxAge != int(onboardingResumeTTL/time.Second) ||
		resumeCookie.Path != onboardingResumeCookiePath || strings.Contains(resumeCookie.Value, invitation) {
		t.Fatalf("unsafe invitation resume cookie: %+v", resumeCookie)
	}

	// A new server instance with the same deployment key can decrypt the cookie.
	// This models both a browser restart and routing the next request to another replica.
	restarted := &demoServer{rt: s.rt}
	statusReq := httptest.NewRequest(http.MethodGet, "/api/onboarding/status", nil)
	statusReq.Header.Set("Authorization", "Bearer "+pendingToken)
	statusReq.AddCookie(resumeCookie)
	statusRes := httptest.NewRecorder()
	restarted.handleOnboardingStatus(statusRes, statusReq)
	var status map[string]any
	if err := json.Unmarshal(statusRes.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if statusRes.Code != http.StatusOK || status["invitation_resume_available"] != true ||
		strings.Contains(statusRes.Body.String(), invitation) {
		t.Fatalf("restart status=%d payload=%+v", statusRes.Code, status)
	}

	previewReq := httptest.NewRequest(http.MethodPost, "/api/onboarding/join/preview",
		strings.NewReader(`{"kind":"invitation_resume"}`))
	previewReq.Header.Set("Authorization", "Bearer "+pendingToken)
	previewReq.Header.Set("Content-Type", "application/json")
	previewReq.AddCookie(resumeCookie)
	previewRes := httptest.NewRecorder()
	restarted.handleOnboardingJoinPreview(previewRes, previewReq)
	if previewRes.Code != http.StatusOK || strings.Contains(previewRes.Body.String(), invitation) {
		t.Fatalf("resume preview status=%d body=%s", previewRes.Code, previewRes.Body.String())
	}
	var preview map[string]any
	if err := json.Unmarshal(previewRes.Body.Bytes(), &preview); err != nil {
		t.Fatal(err)
	}
	transition, _ := preview["configuration_transition"].(map[string]any)
	notTransferred, _ := transition["not_transferred"].([]any)
	if _, overclaimed := transition["merged"]; overclaimed || len(notTransferred) == 0 {
		t.Fatalf("configuration transition overclaims merge behavior: %+v", transition)
	}
	for _, entries := range onboardingConfigurationTransition {
		for _, entry := range entries {
			if !bytes.Contains(joinHTML, []byte(entry)) {
				t.Fatalf("join page does not match API transition copy %q", entry)
			}
		}
	}
	if bytes.Contains(joinHTML, []byte("Merged when compatible")) {
		t.Fatal("join page still overclaims automatic configuration merging")
	}

	joinReq := httptest.NewRequest(http.MethodPost, "/api/onboarding/join",
		strings.NewReader(`{"kind":"invitation_resume","expected_revision":0}`))
	joinReq.Header.Set("Authorization", "Bearer "+pendingToken)
	joinReq.Header.Set("Content-Type", "application/json")
	joinReq.Header.Set("Idempotency-Key", "join-resume-restart-0001")
	joinReq.AddCookie(resumeCookie)
	joinRes := httptest.NewRecorder()
	restarted.handleOnboardingJoin(joinRes, joinReq)
	if joinRes.Code != http.StatusOK || strings.Contains(joinRes.Body.String(), invitation) {
		t.Fatalf("resume join status=%d body=%s", joinRes.Code, joinRes.Body.String())
	}
	var joined map[string]any
	if err := json.Unmarshal(joinRes.Body.Bytes(), &joined); err != nil {
		t.Fatal(err)
	}
	memberToken, _ := joined["token"].(string)
	replayReq := httptest.NewRequest(http.MethodPost, "/api/onboarding/join",
		strings.NewReader(`{"kind":"invitation_resume","expected_revision":0}`))
	replayReq.Header.Set("Authorization", "Bearer "+memberToken)
	replayReq.Header.Set("Content-Type", "application/json")
	replayReq.Header.Set("Idempotency-Key", "join-resume-restart-0001")
	replayReq.AddCookie(resumeCookie)
	replayRes := httptest.NewRecorder()
	restarted.handleOnboardingJoin(replayRes, replayReq)
	var replayed map[string]any
	if err := json.Unmarshal(replayRes.Body.Bytes(), &replayed); err != nil {
		t.Fatal(err)
	}
	if replayRes.Code != http.StatusOK || replayed["replayed"] != true || strings.Contains(replayRes.Body.String(), invitation) {
		t.Fatalf("resume replay status=%d payload=%+v", replayRes.Code, replayed)
	}

	wrongKeyServer := &demoServer{rt: &demoRuntime{
		orgRegistry: s.rt.orgRegistry, orgSigner: s.rt.orgSigner,
		individualProfiles: s.rt.individualProfiles,
		auditHMACKey:       bytes.Repeat([]byte{0x72}, 32),
	}}
	wrongKeyReq := httptest.NewRequest(http.MethodGet, "/api/onboarding/status", nil)
	wrongKeyReq.AddCookie(resumeCookie)
	if credential, ok := wrongKeyServer.onboardingInvitationFromResume(wrongKeyReq, time.Now()); ok || credential != "" {
		t.Fatalf("wrong deployment key decrypted invitation resume")
	}
	clearReq := httptest.NewRequest(http.MethodDelete, "/api/onboarding/invitation/resume", nil)
	clearReq.Header.Set("Sec-Fetch-Site", "same-origin")
	clearReq.AddCookie(resumeCookie)
	clearRes := httptest.NewRecorder()
	restarted.handleOnboardingInvitationResume(clearRes, clearReq)
	cookies := clearRes.Result().Cookies()
	if clearRes.Code != http.StatusNoContent || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("resume clear status=%d cookies=%+v", clearRes.Code, cookies)
	}
}

func TestFirebaseOrganizationMemberCannotResolveDeletedWorkspaceAndNeedsFreshRestoredSession(t *testing.T) {
	s, _ := newOnboardingAPITestServer(t)
	const email = "firebase-member@example.com"
	if _, err := s.rt.individualProfiles.JoinByAppID(t.Context(), email, authSourceFirebase,
		"acme", "app-acme", 0, "firebase-member-join-1", onboardingActorForTest()); err != nil {
		t.Fatal(err)
	}
	id := verifiedIdentity{Email: email, AuthSource: authSourceFirebase}
	workspace, err := s.resolveOnboardingWorkspace(t.Context(), id)
	if err != nil || workspace.Type != workspaceOrganizationMember || workspace.TenantID != "acme" {
		t.Fatalf("active member workspace = %+v err=%v", workspace, err)
	}

	now := time.Now().UTC()
	if _, err := s.rt.orgRegistry.scheduleDeleteMemory(t.Context(), "acme", "deleted-app-acme", 1,
		now, now.Add(30*24*time.Hour), bytes.Repeat([]byte{0x52}, 32),
		"Platform owner placed tenant in recovery"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.resolveOnboardingWorkspace(t.Context(), id); !errors.Is(err, ErrOrgDeletionPending) {
		t.Fatalf("deleted member workspace error=%v, want ErrOrgDeletionPending", err)
	}
	res := httptest.NewRecorder()
	writeOnboardingResolutionError(res, ErrOrgDeletionPending)
	if res.Code != http.StatusGone || !strings.Contains(res.Body.String(), "organization_recovery_pending") ||
		strings.Contains(res.Body.String(), `"token"`) {
		t.Fatalf("deleted member status=%d body=%s", res.Code, res.Body.String())
	}

	if _, err := s.rt.orgRegistry.restoreMemory(t.Context(), "acme", "app-acme-restored", 2, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	restored, err := s.resolveOnboardingWorkspace(t.Context(), id)
	if err != nil || restored.Type != workspaceOrganizationMember {
		t.Fatalf("restored member workspace = %+v err=%v", restored, err)
	}
	freshToken, err := s.mintOnboardingSession(id, restored)
	if err != nil || freshToken == "" {
		t.Fatalf("fresh restored session token=%q err=%v", freshToken, err)
	}
}

func TestOnboardingInvitationResumeRejectsCrossSiteTamperedAndExpiredCookies(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)
	invitation, _, err := s.rt.individualProfiles.CreateInvitation(t.Context(), "acme", "user@example.com",
		organizationRoleViewer, time.Now().Add(time.Hour), onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, remoteAddr, forwardedProto string
		wantSecure                       bool
	}{
		{name: "trusted TLS terminator", remoteAddr: "127.0.0.1:443", forwardedProto: "https", wantSecure: true},
		{name: "untrusted forwarded header", remoteAddr: "203.0.113.9:443", forwardedProto: "https", wantSecure: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://gateway.example/api/onboarding/invitation/resume",
				strings.NewReader(`{"invitation":"`+invitation+`"}`))
			req.RemoteAddr = test.remoteAddr
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("X-Forwarded-Proto", test.forwardedProto)
			res := httptest.NewRecorder()
			s.handleOnboardingInvitationResume(res, req)
			cookies := res.Result().Cookies()
			if res.Code != http.StatusNoContent || len(cookies) != 1 || cookies[0].Secure != test.wantSecure {
				t.Fatalf("status=%d cookies=%+v", res.Code, cookies)
			}
		})
	}
	crossSiteReq := httptest.NewRequest(http.MethodPost, "/api/onboarding/invitation/resume",
		strings.NewReader(`{"invitation":"`+invitation+`"}`))
	crossSiteReq.Header.Set("Content-Type", "application/json")
	crossSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSiteRes := httptest.NewRecorder()
	s.handleOnboardingInvitationResume(crossSiteRes, crossSiteReq)
	if crossSiteRes.Code != http.StatusForbidden {
		t.Fatalf("cross-site capture status=%d body=%s", crossSiteRes.Code, crossSiteRes.Body.String())
	}

	sealed, _, err := s.sealOnboardingInvitationResume(invitation, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tampered := []byte(sealed)
	if tampered[0] == 'A' {
		tampered[0] = 'B'
	} else {
		tampered[0] = 'A'
	}
	for name, value := range map[string]string{
		"tampered": string(tampered),
		"expired": func() string {
			value, _, sealErr := s.sealOnboardingInvitationResume(invitation, time.Now().Add(-onboardingResumeTTL-time.Second))
			if sealErr != nil {
				t.Fatal(sealErr)
			}
			return value
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/onboarding/join/preview",
				strings.NewReader(`{"kind":"invitation_resume"}`))
			req.Header.Set("Authorization", "Bearer "+pendingToken)
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(&http.Cookie{Name: onboardingResumeCookieName, Value: value})
			res := httptest.NewRecorder()
			s.handleOnboardingJoinPreview(res, req)
			if res.Code != http.StatusGone || strings.Contains(res.Body.String(), invitation) {
				t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
			}
		})
	}
}

func callOnboardingHandler(t *testing.T, handler http.HandlerFunc, method, path, token, body, requestKey string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if requestKey != "" {
		req.Header.Set("Idempotency-Key", requestKey)
	}
	res := httptest.NewRecorder()
	handler(res, req)
	var payload map[string]any
	if res.Body.Len() > 0 {
		if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
			t.Fatalf("invalid JSON status=%d body=%s: %v", res.Code, res.Body.String(), err)
		}
	}
	return res, payload
}

func TestOnboardingAPIRecoversIndividualWorkspaceAndJoinsLeastPrivilege(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)

	res, status := callOnboardingHandler(t, s.handleOnboardingStatus, http.MethodGet,
		"/api/onboarding/status", pendingToken, "", "")
	if res.Code != http.StatusOK || status["workspace_type"] != workspacePending || status["revision"] != float64(0) {
		t.Fatalf("pending status=%d payload=%+v", res.Code, status)
	}
	pendingSessionToken, _ := status["token"].(string)
	if pendingSessionToken == "" {
		t.Fatalf("pending status did not issue a workspace token: %+v", status)
	}
	pendingClaims, err := s.rt.orgSigner.VerifyJWT(pendingSessionToken)
	if err != nil {
		t.Fatalf("verify pending workspace token: %v", err)
	}
	if claimTenant, err := claimTenantID(pendingClaims["aud"]); err != nil || claimTenant != unassignedTenant ||
		!claimRolesContains(claimRoles(pendingClaims["roles"]), "admin") {
		t.Fatalf("pending workspace token claims = %+v", pendingClaims)
	}
	if status["correlation_id"] == "" || status["correlation_id"] != res.Header().Get("X-Correlation-ID") {
		t.Fatalf("pending status correlation mismatch: header=%q payload=%+v", res.Header().Get("X-Correlation-ID"), status)
	}
	res, pendingSession := callOnboardingHandler(t, s.handleAuthSession, http.MethodGet,
		"/api/auth/session", pendingToken, "", "")
	if res.Code != http.StatusOK || pendingSession["workspace_type"] != workspacePending || pendingSession["needs_onboarding"] != true {
		t.Fatalf("pending auth session status=%d payload=%+v", res.Code, pendingSession)
	}

	res, skipped := callOnboardingHandler(t, s.handleOnboardingSkip, http.MethodPost,
		"/api/onboarding/skip", pendingToken, `{}`, "")
	if res.Code != http.StatusOK || skipped["workspace_type"] != workspaceIndividual || skipped["created"] != true {
		t.Fatalf("skip status=%d payload=%+v", res.Code, skipped)
	}
	if cookies := res.Result().Cookies(); len(cookies) != 1 || cookies[0].Name != onboardingResumeCookieName || cookies[0].MaxAge >= 0 {
		t.Fatalf("skip did not clear invitation resume cookie: %+v", cookies)
	}
	personalTenant, _ := skipped["tenant_id"].(string)
	individualToken, _ := skipped["token"].(string)
	if !strings.HasPrefix(personalTenant, "personal-") || individualToken == "" {
		t.Fatalf("invalid individual session: %+v", skipped)
	}
	claims, err := s.rt.orgSigner.VerifyJWT(individualToken)
	if err != nil {
		t.Fatal(err)
	}
	if claimTenant, err := claimTenantID(claims["aud"]); err != nil || claimTenant != personalTenant ||
		!claimRolesContains(claimRoles(claims["roles"]), "individual") || claimRolesContains(claimRoles(claims["roles"]), "admin") {
		t.Fatalf("individual claims = %+v", claims)
	}

	// A stale pre-skip token and a fresh token both recover the same durable
	// personal workspace rather than allocating another one.
	for _, bearer := range []string{pendingToken, individualToken} {
		res, recovered := callOnboardingHandler(t, s.handleOnboardingStatus, http.MethodGet,
			"/api/onboarding/status", bearer, "", "")
		if res.Code != http.StatusOK || recovered["tenant_id"] != personalTenant || recovered["revision"] != float64(1) {
			t.Fatalf("recovery status=%d payload=%+v", res.Code, recovered)
		}
	}
	res, browserSession := callOnboardingHandler(t, s.handleAuthSession, http.MethodGet,
		"/api/auth/session", individualToken, "", "")
	if res.Code != http.StatusOK || browserSession["workspace_type"] != workspaceIndividual ||
		browserSession["tenant_id"] != personalTenant {
		t.Fatalf("individual auth session status=%d payload=%+v", res.Code, browserSession)
	}
	nativeToken, _, nativeTenant, needsOnboarding, err := s.issueNativeSession(t.Context(),
		"user@example.com", "", false)
	if err != nil || needsOnboarding || nativeTenant != personalTenant {
		t.Fatalf("restarted native session = tenant:%q onboarding:%t err:%v", nativeTenant, needsOnboarding, err)
	}
	if claims, err := s.rt.orgSigner.VerifyJWT(nativeToken); err != nil ||
		!claimRolesContains(claimRoles(claims["roles"]), "individual") {
		t.Fatalf("restarted native session claims = %+v, err=%v", claims, err)
	}
	adminProbe := s.withControlPlaneAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	adminReq := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id="+personalTenant, nil)
	adminReq.Header.Set("Authorization", "Bearer "+individualToken)
	adminRes := httptest.NewRecorder()
	adminProbe.ServeHTTP(adminRes, adminReq)
	if adminRes.Code != http.StatusForbidden {
		t.Fatalf("individual token admin status=%d body=%s", adminRes.Code, adminRes.Body.String())
	}

	previewBody := `{"kind":"app_id","credential":"app-acme"}`
	res, preview := callOnboardingHandler(t, s.handleOnboardingJoinPreview, http.MethodPost,
		"/api/onboarding/join/preview", individualToken, previewBody, "")
	if res.Code != http.StatusOK || preview["expected_revision"] != float64(1) || strings.Contains(res.Body.String(), "app-acme") {
		t.Fatalf("preview status=%d body=%s", res.Code, res.Body.String())
	}
	organization, _ := preview["organization"].(map[string]any)
	if organization["tenant_id"] != "acme" || organization["role"] != organizationRoleMember {
		t.Fatalf("preview organization = %+v", organization)
	}

	joinBody := `{"kind":"app_id","credential":"app-acme","expected_revision":1}`
	res, joined := callOnboardingHandler(t, s.handleOnboardingJoin, http.MethodPost,
		"/api/onboarding/join", individualToken, joinBody, "join-api-0001")
	if res.Code != http.StatusOK || joined["workspace_type"] != workspaceOrganizationMember ||
		joined["tenant_id"] != "acme" || joined["role"] != organizationRoleMember || joined["join_timing"] != onboardingJoinedLater {
		t.Fatalf("join status=%d payload=%+v", res.Code, joined)
	}
	memberToken, _ := joined["token"].(string)
	claims, err = s.rt.orgSigner.VerifyJWT(memberToken)
	if err != nil {
		t.Fatal(err)
	}
	if claimTenant, err := claimTenantID(claims["aud"]); err != nil || claimTenant != "acme" ||
		!claimRolesContains(claimRoles(claims["roles"]), organizationRoleMember) || claimRolesContains(claimRoles(claims["roles"]), "admin") {
		t.Fatalf("member claims = %+v", claims)
	}
	joinedStatusReq := httptest.NewRequest(http.MethodGet, "/api/onboarding/status", nil)
	joinedStatusReq.Header.Set("Authorization", "Bearer "+memberToken)
	joinedStatusReq.AddCookie(&http.Cookie{Name: onboardingResumeCookieName, Value: "stale-resume"})
	joinedStatusRes := httptest.NewRecorder()
	s.handleOnboardingStatus(joinedStatusRes, joinedStatusReq)
	if cookies := joinedStatusRes.Result().Cookies(); joinedStatusRes.Code != http.StatusOK || len(cookies) != 1 || cookies[0].MaxAge >= 0 {
		t.Fatalf("joined status did not clear invitation resume cookie: status=%d cookies=%+v", joinedStatusRes.Code, cookies)
	}
	profile, err := s.rt.individualProfiles.Get(t.Context(), "user@example.com", authSourceNative)
	if err != nil || profile.TenantID != personalTenant || profile.JoinedTenantID != "acme" || profile.Revision != 2 {
		t.Fatalf("joined profile = (%+v, %v)", profile, err)
	}
	nativeToken, _, nativeTenant, needsOnboarding, err = s.issueNativeSession(t.Context(),
		"user@example.com", "", false)
	if err != nil || needsOnboarding || nativeTenant != "acme" {
		t.Fatalf("joined native session = tenant:%q onboarding:%t err:%v", nativeTenant, needsOnboarding, err)
	}
	if claims, err := s.rt.orgSigner.VerifyJWT(nativeToken); err != nil ||
		!claimRolesContains(claimRoles(claims["roles"]), organizationRoleMember) ||
		claimRolesContains(claimRoles(claims["roles"]), "admin") {
		t.Fatalf("joined native session claims = %+v, err=%v", claims, err)
	}

	// The exact retry is accepted even after the caller starts using its member
	// token; no second event or membership is created.
	res, replayed := callOnboardingHandler(t, s.handleOnboardingJoin, http.MethodPost,
		"/api/onboarding/join", memberToken, joinBody, "join-api-0001")
	if res.Code != http.StatusOK || replayed["replayed"] != true || len(s.rt.individualProfiles.Events()) != 2 {
		t.Fatalf("replay status=%d payload=%+v events=%+v", res.Code, replayed, s.rt.individualProfiles.Events())
	}
}

func TestOnboardingAPIInvitationFailuresAreSpecificAndDoNotEchoSecrets(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)
	actor := onboardingActorForTest()
	validToken, _, err := s.rt.individualProfiles.CreateInvitation(t.Context(), "acme", "user@example.com",
		organizationRoleViewer, time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	mismatchToken, _, err := s.rt.individualProfiles.CreateInvitation(t.Context(), "acme", "other@example.com",
		organizationRoleMember, time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	expiredToken, _, err := s.rt.individualProfiles.CreateInvitation(t.Context(), "acme", "user@example.com",
		organizationRoleMember, time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	expiredHash, _ := organizationInvitationTokenHash(expiredToken)
	s.rt.individualProfiles.mu.Lock()
	expired := s.rt.individualProfiles.invitations[hex.EncodeToString(expiredHash)]
	expired.ExpiresAt = time.Now().Add(-time.Minute)
	s.rt.individualProfiles.invitations[hex.EncodeToString(expiredHash)] = expired
	s.rt.individualProfiles.mu.Unlock()

	tests := []struct {
		name, token, code string
		status            int
	}{
		{name: "invalid", token: "wci_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", code: "invitation_invalid", status: http.StatusBadRequest},
		{name: "expired", token: expiredToken, code: "invitation_expired", status: http.StatusGone},
		{name: "different identity", token: mismatchToken, code: "invitation_identity_mismatch", status: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body := `{"kind":"invitation","credential":"` + test.token + `"}`
			res, payload := callOnboardingHandler(t, s.handleOnboardingJoinPreview, http.MethodPost,
				"/api/onboarding/join/preview", pendingToken, body, "")
			if res.Code != test.status || payload["code"] != test.code || strings.Contains(res.Body.String(), test.token) ||
				payload["correlation_id"] == "" || payload["correlation_id"] != res.Header().Get("X-Correlation-ID") {
				t.Fatalf("status=%d payload=%+v", res.Code, payload)
			}
		})
	}

	previewBody := `{"kind":"invitation","credential":"` + validToken + `"}`
	res, _ := callOnboardingHandler(t, s.handleOnboardingJoinPreview, http.MethodPost,
		"/api/onboarding/join/preview", pendingToken, previewBody, "")
	if res.Code != http.StatusOK || strings.Contains(res.Body.String(), validToken) {
		t.Fatalf("valid preview status=%d body=%s", res.Code, res.Body.String())
	}
	joinBody := `{"kind":"invitation","credential":"` + validToken + `","expected_revision":0}`
	res, _ = callOnboardingHandler(t, s.handleOnboardingJoin, http.MethodPost,
		"/api/onboarding/join", pendingToken, joinBody, "invite-api-0001")
	if res.Code != http.StatusOK {
		t.Fatalf("valid join status=%d body=%s", res.Code, res.Body.String())
	}

	// Another provider-bound identity with the same email cannot consume the
	// same one-time invitation after the native identity won.
	firebaseToken, err := s.rt.orgSigner.SignForAuthSource("user@example.com", unassignedTenant, []string{"admin"}, authSourceFirebase)
	if err != nil {
		t.Fatal(err)
	}
	res, payload := callOnboardingHandler(t, s.handleOnboardingJoin, http.MethodPost,
		"/api/onboarding/join", firebaseToken, joinBody, "invite-api-0002")
	if res.Code != http.StatusConflict || payload["code"] != "invitation_used" || strings.Contains(res.Body.String(), validToken) {
		t.Fatalf("used join status=%d payload=%+v", res.Code, payload)
	}
}

func TestOnboardingPolicySuggestReturnsLocalizedStructuredDraft(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)
	body := `{
		"instruction":"Block ChatGPT for Finance users when secrets or email addresses like ceo@example.com are detected",
		"lang":"ru",
		"bindings":[{"id":"finance","name":"Finance"}]
	}`
	res, payload := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost,
		"/api/onboarding/policy-suggest", pendingToken, body, "")
	if res.Code != http.StatusOK || payload["status"] != "draft_only" ||
		payload["correlation_id"] != res.Header().Get("X-Correlation-ID") ||
		!strings.Contains(strings.ToLower(payload["notice"].(string)), "черновик") ||
		!strings.Contains(strings.ToLower(payload["binding_notice"].(string)), "локаль") ||
		strings.Contains(res.Body.String(), "ceo@example.com") {
		t.Fatalf("status=%d payload=%+v body=%s", res.Code, payload, res.Body.String())
	}
	draft, ok := payload["draft"].(map[string]any)
	if !ok || draft["method"] != "ai" {
		t.Fatalf("draft payload = %+v", payload["draft"])
	}
	rego, _ := draft["rego"].(string)
	if rego == "" || !strings.Contains(rego, `input.app == "chatgpt"`) || !strings.Contains(rego, `selected_rules := {"secrets"}`) {
		t.Fatalf("rego draft = %q", rego)
	}
	if _, err := ast.ParseModule("onboarding.rego", rego); err != nil {
		t.Fatalf("rego parse: %v\n%s", err, rego)
	}
	validation, ok := draft["validation"].(map[string]any)
	if !ok || validation["valid"] != true {
		t.Fatalf("validation = %+v", draft["validation"])
	}
	bindings, ok := draft["bindings"].([]any)
	if !ok || len(bindings) != 1 || bindings[0] != "finance" {
		t.Fatalf("draft bindings = %+v", draft["bindings"])
	}
}

func TestOnboardingPolicySuggestStaysPendingOnlyAndRateLimited(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)
	s.rt.onboardingPolicySuggestLimiter = newIPRateLimiter(1, time.Now)
	body := `{"instruction":"Block ChatGPT for Finance users","lang":"en","bindings":[{"id":"finance","name":"Finance"}]}`

	first, _ := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost,
		"/api/onboarding/policy-suggest", pendingToken, body, "")
	if first.Code != http.StatusOK {
		t.Fatalf("first draft status=%d body=%s", first.Code, first.Body.String())
	}
	limited, limitedPayload := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost,
		"/api/onboarding/policy-suggest", pendingToken, body, "")
	if limited.Code != http.StatusTooManyRequests || limitedPayload["code"] != "rate_limited" {
		t.Fatalf("rate-limited status=%d payload=%+v", limited.Code, limitedPayload)
	}
	neighborToken, err := s.rt.orgSigner.SignForAuthSource(
		"neighbor@example.com", unassignedTenant, []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	neighbor, _ := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost,
		"/api/onboarding/policy-suggest", neighborToken, body, "")
	if neighbor.Code != http.StatusOK {
		t.Fatalf("neighbor behind same IP was rate limited status=%d body=%s", neighbor.Code, neighbor.Body.String())
	}
	sameEmailOtherProvider, err := s.rt.orgSigner.SignForAuthSource(
		"user@example.com", unassignedTenant, []string{"admin"}, authSourceFirebase)
	if err != nil {
		t.Fatal(err)
	}
	providerIsolated, _ := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost,
		"/api/onboarding/policy-suggest", sameEmailOtherProvider, body, "")
	if providerIsolated.Code != http.StatusOK {
		t.Fatalf("same email from another provider was rate limited status=%d body=%s", providerIsolated.Code, providerIsolated.Body.String())
	}

	s.rt.onboardingPolicySuggestLimiter = nil
	skipRes, skipped := callOnboardingHandler(t, s.handleOnboardingSkip, http.MethodPost,
		"/api/onboarding/skip", pendingToken, `{}`, "")
	if skipRes.Code != http.StatusOK {
		t.Fatalf("skip status=%d body=%s", skipRes.Code, skipRes.Body.String())
	}
	individualToken, _ := skipped["token"].(string)
	conflict, conflictPayload := callOnboardingHandler(t, s.handleOnboardingPolicySuggest, http.MethodPost,
		"/api/onboarding/policy-suggest", individualToken, body, "")
	if conflict.Code != http.StatusConflict || conflictPayload["code"] != "policy_draft_unavailable" {
		t.Fatalf("individual status=%d payload=%+v", conflict.Code, conflictPayload)
	}
}

func TestOnboardingPolicyApplicationAssumptionsRespectLocale(t *testing.T) {
	for _, language := range []struct {
		code, remoteName, remoteDescription, remoteAssumption string
		chatgptMapping, claudeMapping                         string
	}{
		{
			code: "en", remoteName: "Remote review draft",
			remoteDescription: "Review this proposed draft before publication.",
			remoteAssumption:  "The remote model supplied this review assumption.",
			chatgptMapping:    "The draft mapped the named OpenAI chat service to chatgpt for local review.",
			claudeMapping:     "The draft mapped the named Claude service to claude for local review.",
		},
		{
			code: "ru", remoteName: "Черновик модели для проверки",
			remoteDescription: "Проверьте предложенный черновик перед публикацией.",
			remoteAssumption:  "Модель добавила эту предпосылку для проверки.",
			chatgptMapping:    "В черновике указанный чат-сервис OpenAI сопоставлен с chatgpt для локальной проверки.",
			claudeMapping:     "В черновике указанный сервис Claude сопоставлен с claude для локальной проверки.",
		},
	} {
		for _, application := range []struct{ id, mapping string }{
			{"chatgpt", language.chatgptMapping}, {"claude", language.claudeMapping},
		} {
			for _, model := range []string{"none", "no-runtime", "unconfigured", "scripted", "success", "unavailable"} {
				t.Run(language.code+"/"+application.id+"/"+model, func(t *testing.T) {
					var server *demoServer
					var capture *policyAuthoringRequestCapture
					const remoteRego = "package onboarding.remote\n\ndefault allow = false"
					switch model {
					case "none":
					case "no-runtime":
						server = &demoServer{}
					case "unconfigured":
						server = &demoServer{rt: &demoRuntime{mode: modeLive}}
					case "scripted":
						server = &demoServer{rt: &demoRuntime{mode: modeScripted, scriptedOnly: true}}
					default:
						content, err := json.Marshal(onboardingPolicyRemoteDraft{
							Name: language.remoteName, Description: language.remoteDescription,
							Rego: remoteRego, Assumptions: []string{language.remoteAssumption},
						})
						if err != nil {
							t.Fatal(err)
						}
						status := http.StatusOK
						if model == "unavailable" {
							status = http.StatusBadRequest
						}
						server, capture = newRemotePolicyAuthoringTestServer(t, string(content), status)
					}
					draft, assumptions, _ := server.suggestOnboardingPolicyDraft(t.Context(), "127.0.0.1",
						"Block secrets in "+application.id, language.code,
						[]onboardingPolicyBindingDraft{{ID: "finance", Name: "Finance"}})
					if draft.Method != "ai" || !draft.Validation.Valid || strings.Join(draft.Bindings, ",") != "finance" {
						t.Fatalf("draft contract changed: %+v", draft)
					}
					if model == "success" {
						if draft.Name != language.remoteName || draft.Rego != remoteRego || !containsRunString(assumptions, language.remoteAssumption) {
							t.Fatalf("remote draft was not retained: draft=%+v assumptions=%q", draft, assumptions)
						}
					} else if !strings.Contains(draft.Rego, `input.app == "`+application.id+`"`) || !strings.Contains(draft.Rego, `selected_rules := {"secrets"}`) {
						t.Fatalf("fallback lost requested application or sensitive-data scope: %s", draft.Rego)
					}
					if capture != nil && len(capture.snapshot()) != 1 {
						t.Fatalf("upstream calls=%d, want 1", len(capture.snapshot()))
					}
					if disclosed := containsRunString(assumptions, onboardingPolicyLocaleFor(language.code).FallbackAssumption); disclosed != (model != "success") {
						t.Fatalf("local fallback disclosure=%v for model=%s: %q", disclosed, model, assumptions)
					}
					if !containsRunString(assumptions, application.mapping) {
						t.Fatalf("missing %s application-mapping assumption %q: %q", language.code, application.mapping, assumptions)
					}
					if language.code == "ru" && strings.Contains(strings.Join(assumptions, "\n"), "The draft mapped") {
						t.Fatalf("English system assumption in Russian draft: %q", assumptions)
					}
				})
			}
		}
	}
}

func TestOnboardingPolicyValidateUsesAuthoritativeOPAParser(t *testing.T) {
	s, pendingToken := newOnboardingAPITestServer(t)

	valid, validPayload := callOnboardingHandler(t, s.handleOnboardingPolicyValidate, http.MethodPost,
		"/api/onboarding/policy-validate", pendingToken,
		`{"lang":"en","rego":"package onboarding.manual\n\ndefault allow = false"}`, "")
	validation, _ := validPayload["validation"].(map[string]any)
	if valid.Code != http.StatusOK || validation["valid"] != true {
		t.Fatalf("valid status=%d payload=%+v", valid.Code, validPayload)
	}

	invalid, invalidPayload := callOnboardingHandler(t, s.handleOnboardingPolicyValidate, http.MethodPost,
		"/api/onboarding/policy-validate", pendingToken,
		`{"lang":"en","rego":"package onboarding.manual\n\nthis is not valid rego ???"}`, "")
	invalidValidation, _ := invalidPayload["validation"].(map[string]any)
	if invalid.Code != http.StatusOK || invalidValidation["valid"] != false {
		t.Fatalf("invalid status=%d payload=%+v", invalid.Code, invalidPayload)
	}
	errors, _ := invalidValidation["errors"].([]any)
	if len(errors) == 0 {
		t.Fatalf("invalid validation omitted parser error: %+v", invalidValidation)
	}

	unsafe, unsafePayload := callOnboardingHandler(t, s.handleOnboardingPolicyValidate, http.MethodPost,
		"/api/onboarding/policy-validate", pendingToken,
		`{"lang":"en","rego":"package onboarding.manual\n\nallow if { input.user == undefined_user }"}`, "")
	unsafeValidation, _ := unsafePayload["validation"].(map[string]any)
	if unsafe.Code != http.StatusOK || unsafeValidation["valid"] != false {
		t.Fatalf("unsafe status=%d payload=%+v", unsafe.Code, unsafePayload)
	}
}

func TestAdminInvitationEndpointRequiresAdminAndReturnsFragmentLink(t *testing.T) {
	s, _ := newOnboardingAPITestServer(t)
	srv, err := newDemoServer("127.0.0.1:0", s.rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.lis.Close() })
	adminToken, err := s.rt.orgSigner.SignForAuthSource("admin@example.com", "acme", []string{"admin"}, authSourceBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	viewerToken, err := s.rt.orgSigner.SignForAuthSource("admin@example.com", "acme", []string{"viewer"}, authSourceBuiltin)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"tenant_id":"acme","email":"invitee@example.com","role":"viewer","expires_in_hours":24}`

	for _, test := range []struct {
		name, token string
		want        int
	}{
		{name: "anonymous", want: http.StatusUnauthorized},
		{name: "viewer", token: viewerToken, want: http.StatusForbidden},
		{name: "admin", token: adminToken, want: http.StatusCreated},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/admin/invitations", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			if test.token != "" {
				req.Header.Set("Authorization", "Bearer "+test.token)
			}
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", res.Code, test.want, res.Body.String())
			}
			if test.want == http.StatusCreated {
				var payload map[string]any
				if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
					t.Fatal(err)
				}
				token, _ := payload["token"].(string)
				link, _ := payload["join_url"].(string)
				if token == "" || !strings.HasPrefix(link, "/join#invite=") || !strings.Contains(link, token) {
					t.Fatalf("invitation response = %+v", payload)
				}
			}
		})
	}
}
