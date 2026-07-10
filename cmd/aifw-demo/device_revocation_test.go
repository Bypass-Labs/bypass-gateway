package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newDeviceRevocationHTTPTestServer(t *testing.T) (*demoServer, *OrgTokenSigner, *OrgRecord) {
	t.Helper()
	srv, signer := newControlPlaneTestServer(t)
	srv.rt.fleetStore = NewFleetStore()
	srv.rt.refreshStore = NewRefreshStore()
	srv.rt.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	rec, ok := srv.rt.orgRegistry.GetByTenant("acme")
	if !ok {
		t.Fatal("acme organization missing")
	}
	return srv, signer, rec
}

func TestAdminDeviceRevocationStopsExistingSessions(t *testing.T) {
	srv, signer, rec := newDeviceRevocationHTTPTestServer(t)
	const deviceID = "device-123"
	registerTokenTestDevice(t, srv, rec, deviceID)
	refreshToken, err := srv.rt.refreshStore.Store(rec.AppID, "user@example.com", rec.TenantID, deviceID, []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	accessToken, err := signer.SignDevice("user@example.com", rec.TenantID, []string{"user"}, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	adminToken := signControlPlaneToken(t, signer, rec.TenantID, "admin")
	viewerToken := signControlPlaneToken(t, signer, rec.TenantID, "viewer")

	usageBody := `{"app_id":"wcf_acme","device_id":"device-123","provider":"OpenAI","host":"api.openai.com","path":"/v1/chat/completions","status_code":200}`
	usageReq := httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(usageBody))
	usageReq.Header.Set("Authorization", "Bearer "+accessToken)
	usageRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(usageRes, usageReq)
	if usageRes.Code != http.StatusOK {
		t.Fatalf("pre-revocation usage status = %d: %s", usageRes.Code, usageRes.Body.String())
	}

	deletePath := "/api/admin/devices?tenant_id=acme&device_id=" + deviceID
	for _, tc := range []struct {
		name  string
		path  string
		token string
		want  int
	}{
		{name: "unauthenticated", path: deletePath, want: http.StatusUnauthorized},
		{name: "non admin", path: deletePath, token: viewerToken, want: http.StatusForbidden},
		{name: "wrong tenant", path: "/api/admin/devices?tenant_id=globex&device_id=" + deviceID, token: adminToken, want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			res := httptest.NewRecorder()
			srv.http.Handler.ServeHTTP(res, req)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", res.Code, tc.want, res.Body.String())
			}
		})
	}
	if !srv.rt.fleetStore.HasDevice(rec.TenantID, deviceID) {
		t.Fatal("failed authorization attempt revoked the device")
	}

	deleteReq := httptest.NewRequest(http.MethodDelete, deletePath, nil)
	deleteReq.Header.Set("Authorization", "Bearer "+adminToken)
	deleteRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(deleteRes, deleteReq)
	if deleteRes.Code != http.StatusOK {
		t.Fatalf("delete status = %d: %s", deleteRes.Code, deleteRes.Body.String())
	}
	if srv.rt.fleetStore.HasDevice(rec.TenantID, deviceID) {
		t.Fatal("revoked device remains active")
	}

	usageReq = httptest.NewRequest(http.MethodPost, "/api/client/usage", strings.NewReader(usageBody))
	usageReq.Header.Set("Authorization", "Bearer "+accessToken)
	usageRes = httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(usageRes, usageReq)
	if usageRes.Code != http.StatusUnauthorized {
		t.Fatalf("revoked access JWT status = %d, want %d: %s", usageRes.Code, http.StatusUnauthorized, usageRes.Body.String())
	}
	if _, _, err := srv.rt.refreshStore.Rotate(t.Context(), refreshToken, rec.AppID, deviceID); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("revoked refresh family error = %v, want invalid token", err)
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/admin/devices?tenant_id=acme", nil)
	listReq.Header.Set("Authorization", "Bearer "+adminToken)
	listRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(listRes, listReq)
	if listRes.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", listRes.Code, listRes.Body.String())
	}
	var listed struct {
		Devices []FleetDevice `json:"devices"`
	}
	if err := json.NewDecoder(listRes.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Devices) != 0 {
		t.Fatalf("revoked device remains in active list: %+v", listed.Devices)
	}

	enrollReq := httptest.NewRequest(http.MethodPost, "/api/client/enroll", strings.NewReader(
		`{"app_id":"wcf_acme","device_id":"device-123","device":{"hostname":"revive"}}`,
	))
	enrollRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(enrollRes, enrollReq)
	if enrollRes.Code != http.StatusForbidden {
		t.Fatalf("re-enrollment status = %d, want %d: %s", enrollRes.Code, http.StatusForbidden, enrollRes.Body.String())
	}

	secondReq := httptest.NewRequest(http.MethodDelete, deletePath, nil)
	secondReq.Header.Set("Authorization", "Bearer "+adminToken)
	secondRes := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(secondRes, secondReq)
	if secondRes.Code != http.StatusNotFound {
		t.Fatalf("second delete status = %d, want %d: %s", secondRes.Code, http.StatusNotFound, secondRes.Body.String())
	}
}

func TestDeviceRevocationMemoryIsCrossTenantSafe(t *testing.T) {
	srv, _, _ := newDeviceRevocationHTTPTestServer(t)
	now := time.Now()
	for _, tenantID := range []string{"tenant-a", "tenant-b"} {
		if err := srv.rt.fleetStore.RegisterDevice(&FleetDevice{
			DeviceID: "shared-device", TenantID: tenantID, AppID: "app-" + tenantID,
			Hostname: tenantID, EnrolledAt: now, LastSeenAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	refreshA, err := srv.rt.refreshStore.Store("app-tenant-a", "user@example.com", "tenant-a", "shared-device", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}
	refreshB, err := srv.rt.refreshStore.Store("app-tenant-b", "user@example.com", "tenant-b", "shared-device", []string{"user"})
	if err != nil {
		t.Fatal(err)
	}

	revoked, err := srv.revokeClientDevice(t.Context(), "tenant-a", "shared-device")
	if err != nil || !revoked {
		t.Fatalf("revoke tenant-a: revoked=%v err=%v", revoked, err)
	}
	if srv.rt.fleetStore.HasDevice("tenant-a", "shared-device") || !srv.rt.fleetStore.HasDevice("tenant-b", "shared-device") {
		t.Fatal("fleet revocation crossed tenant boundary")
	}
	if _, _, err := srv.rt.refreshStore.Rotate(t.Context(), refreshA, "app-tenant-a", "shared-device"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("tenant-a refresh error = %v", err)
	}
	if _, _, err := srv.rt.refreshStore.Rotate(t.Context(), refreshB, "app-tenant-b", "shared-device"); err != nil {
		t.Fatalf("tenant-b refresh was revoked: %v", err)
	}
}
