package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func performSuperAdminMutation(t *testing.T, srv *demoServer, cookie *http.Cookie, csrf, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Host = "127.0.0.1"
	req.RemoteAddr = "127.0.0.1:41000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(cookie)
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	return res
}

func TestSuperAdminLifecycleMutationsFailClosedWithoutDurableAuditTransaction(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)

	deleted := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/tenant-a/lifecycle/schedule-delete",
		`{"confirm_tenant_id":"tenant-a","reason":"Customer requested account recovery hold","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`)
	if deleted.Code != http.StatusServiceUnavailable {
		t.Fatalf("memory schedule-delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	rec, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), "tenant-a")
	if err != nil || rec.LifecycleState != orgLifecycleActive || rec.LifecycleRevision != 1 {
		t.Fatalf("failed-closed lifecycle mutated tenant: %+v, %v", rec, err)
	}

	restored := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/tenant-a/lifecycle/restore",
		`{"confirm_tenant_id":"tenant-a","reason":"Platform owner approved recovery","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`)
	if restored.Code != http.StatusServiceUnavailable {
		t.Fatalf("memory restore status=%d body=%s", restored.Code, restored.Body.String())
	}
}

func TestSuperAdminPermanentPurgeIsExplicitlyUnsupportedAndDoesNotMutate(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)

	res := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/tenant-a/lifecycle/purge", `{}`)
	if res.Code != http.StatusNotImplemented ||
		!strings.Contains(res.Body.String(), `"supported":false`) ||
		!strings.Contains(res.Body.String(), "permanent tenant purge is not supported") {
		t.Fatalf("purge status=%d body=%s", res.Code, res.Body.String())
	}
	rec, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), "tenant-a")
	if err != nil || rec.LifecycleState != orgLifecycleActive || rec.LifecycleRevision != 1 ||
		rec.DeletedAt != nil || rec.RecoveryExpiresAt != nil {
		t.Fatalf("unsupported purge mutated tenant: %+v, %v", rec, err)
	}
}

func TestSuperAdminScheduledDeletionRequiresExactConfirmationReasonAndPassword(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)
	path := "/api/super-admin/tenants/tenant-a/lifecycle/schedule-delete"

	cases := []struct {
		name string
		body string
		want int
	}{
		{"confirmation", `{"confirm_tenant_id":"tenant-b","reason":"Customer requested deletion","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`, http.StatusBadRequest},
		{"reason", `{"confirm_tenant_id":"tenant-a","reason":"short","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`, http.StatusBadRequest},
		{"password", `{"confirm_tenant_id":"tenant-a","reason":"Customer requested deletion","current_password":"wrong","expected_revision":1}`, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := performSuperAdminMutation(t, srv, cookie, csrf, path, tc.body)
			if res.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", res.Code, tc.want, res.Body.String())
			}
			rec, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), "tenant-a")
			if err != nil || rec.LifecycleRevision != 1 {
				t.Fatalf("failed validation mutated tenant: %+v, %v", rec, err)
			}
		})
	}
}

func TestSuperAdminLifecycleReauthenticationIsRateLimitedPerSessionAndRemoteIP(t *testing.T) {
	now := time.Date(2026, 7, 25, 19, 0, 0, 0, time.UTC)
	cfg := superAdminTestConfig(t, func() time.Time { return now })
	srv := newSuperAdminHTTPTestServer(t, cfg)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)
	body := `{"confirm_tenant_id":"tenant-a","reason":"Customer requested deletion","current_password":"wrong","expected_revision":1}`
	for attempt := 0; attempt < superAdminReauthAttemptsPerMinute+1; attempt++ {
		res := performSuperAdminMutation(t, srv, cookie, csrf,
			"/api/super-admin/tenants/tenant-a/lifecycle/schedule-delete", body)
		want := http.StatusForbidden
		if attempt == superAdminReauthAttemptsPerMinute {
			want = http.StatusTooManyRequests
		}
		if res.Code != want {
			t.Fatalf("attempt %d status=%d want=%d body=%s", attempt+1, res.Code, want, res.Body.String())
		}
	}
}
