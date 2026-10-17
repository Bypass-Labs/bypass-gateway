package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUserPreferencesStoreDefaultsIsolationAndConcurrentUpdates(t *testing.T) {
	store := NewUserPreferencesStore()
	for _, source := range []string{authSourceNative, authSourceFirebase, authSourceBuiltin} {
		got, err := store.Get(t.Context(), "person@example.test", source)
		if err != nil || got.Language != "en" {
			t.Fatalf("default=%+v err=%v", got, err)
		}
	}
	if len(store.byIdentity) != 0 {
		t.Fatal("default GET created a preference")
	}
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		if err := store.SetLanguage(t.Context(), "Person@Example.Test", authSourceNative, lang); err != nil {
			t.Fatal(err)
		}
		got, err := store.Get(t.Context(), "person@example.test", authSourceNative)
		if err != nil || got.Language != lang {
			t.Fatalf("saved=%+v err=%v", got, err)
		}
	}
	for _, pair := range [][2]string{{"person@example.test", authSourceFirebase}, {"other@example.test", authSourceNative}} {
		got, err := store.Get(t.Context(), pair[0], pair[1])
		if err != nil || got.Language != "en" {
			t.Fatalf("identity leaked %+v %v", got, err)
		}
	}
	var wg sync.WaitGroup
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := store.SetLanguage(t.Context(), "person@example.test", authSourceNative, lang); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	got, err := store.Get(t.Context(), "person@example.test", authSourceNative)
	if err != nil || !supportedLanguage(got.Language) {
		t.Fatalf("concurrent=%+v %v", got, err)
	}
}

func TestUserPreferencesStoreRejectsInvalidStateAndPropagatesOutage(t *testing.T) {
	store := NewUserPreferencesStore()
	for _, lang := range []string{"", "EN", "fr", "ar-SA", "../ar", "es\x00"} {
		if err := store.SetLanguage(t.Context(), "person@example.test", authSourceNative, lang); err == nil {
			t.Fatalf("accepted %q", lang)
		}
	}
	if _, err := store.Get(t.Context(), "", authSourceNative); err == nil {
		t.Fatal("empty identity accepted")
	}
	if _, err := store.Get(t.Context(), "person@example.test", "device"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := store.Get(ctx, "person@example.test", authSourceNative); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled get=%v", err)
	}
	if err := store.SetLanguage(ctx, "person@example.test", authSourceNative, "ar"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled write=%v", err)
	}
	db, err := sql.Open("pgx", "postgres://invalid.invalid/unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	outage := NewPGUserPreferencesStore(db)
	if _, err := outage.Get(t.Context(), "person@example.test", authSourceNative); err == nil {
		t.Fatal("database outage silently defaulted")
	}
	if err := outage.SetLanguage(t.Context(), "person@example.test", authSourceNative, "es"); err == nil {
		t.Fatal("database outage reported saved")
	}
}

func TestUserPreferencesAPIAuthIsolationAndStrictPayload(t *testing.T) {
	s, signer := newControlPlaneTestServer(t)
	s.rt.userPreferences = NewUserPreferencesStore()
	sign := func(email, source string) string {
		t.Helper()
		token, err := signer.SignForAuthSource(email, unassignedTenant, []string{"viewer"}, source)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	native := sign("person@example.test", authSourceNative)
	firebase := sign("person@example.test", authSourceFirebase)
	device, err := signer.SignDevice("person@example.test", "acme", []string{"admin"}, "device-1")
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := signer.SignClientExchangeForAuthSource("person@example.test", "acme", []string{"admin"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, token, body, contentType string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/user/preferences", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, req)
		if res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("preferences may be cached")
		}
		return res
	}
	for _, token := range []string{"", device, exchange} {
		if res := call(http.MethodGet, token, "", ""); res.Code != http.StatusUnauthorized {
			t.Fatalf("non-browser token status=%d", res.Code)
		}
	}
	if res := call(http.MethodPut, native, `{"language":"ar"}`, "application/json"); res.Code != http.StatusOK {
		t.Fatalf("save status=%d body=%s", res.Code, res.Body.String())
	}
	for _, tc := range []struct{ token, language string }{{native, "ar"}, {firebase, "en"}, {sign("other@example.test", authSourceNative), "en"}} {
		res := call(http.MethodGet, tc.token, "", "")
		var got UserPreferences
		if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil || res.Code != http.StatusOK || got.Language != tc.language {
			t.Fatalf("read status=%d body=%s err=%v", res.Code, res.Body.String(), err)
		}
	}
	for _, body := range []string{`{}`, `{"language":"fr"}`, `{"language":"es","email":"other@example.test"}`, `{"language":"ar","tenant_id":"acme"}`, `{"language":"ar"} {}`, `{"language":null}`, strings.Repeat("x", 2049)} {
		if res := call(http.MethodPut, native, body, "application/json"); res.Code != http.StatusBadRequest {
			t.Fatalf("invalid body accepted status=%d", res.Code)
		}
	}
	if res := call(http.MethodPut, native, `{"language":"es"}`, "text/plain"); res.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("content type status=%d", res.Code)
	}
	if res := call(http.MethodPost, native, `{"language":"es"}`, "application/json"); res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("method status=%d", res.Code)
	}
	s.rt.userPreferences = nil
	if res := call(http.MethodPut, native, `{"language":"es"}`, "application/json"); res.Code != http.StatusServiceUnavailable {
		t.Fatalf("outage status=%d", res.Code)
	}
}

func TestUserPreferencesRejectsDeletedAndPreRestoreSessions(t *testing.T) {
	s, signer := newControlPlaneTestServer(t)
	s.rt.userPreferences = NewUserPreferencesStore()
	token := signControlPlaneToken(t, signer, "acme", "viewer")
	call := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/user/preferences", strings.NewReader(`{"language":"es"}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, req)
		return res
	}
	if res := call(); res.Code != http.StatusOK {
		t.Fatalf("active viewer status=%d body=%s", res.Code, res.Body.String())
	}
	deletedAt := time.Now().UTC().Add(time.Second)
	if _, err := s.rt.orgRegistry.scheduleDeleteMemory(t.Context(), "acme", "deleted-acme", 1,
		deletedAt, deletedAt.Add(24*time.Hour), bytes.Repeat([]byte{0x42}, 32), "test lifecycle"); err != nil {
		t.Fatal(err)
	}
	if res := call(); res.Code != http.StatusUnauthorized {
		t.Fatalf("deleted organization session status=%d", res.Code)
	}
	if _, err := s.rt.orgRegistry.restoreMemory(t.Context(), "acme", "restored-acme", 2, deletedAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if res := call(); res.Code != http.StatusUnauthorized {
		t.Fatalf("pre-restore session status=%d", res.Code)
	}
}

func TestUserPreferencesCORSAndExplicitQueryCannotChangeAnotherIdentity(t *testing.T) {
	t.Setenv("AIFW_DEMO_CORS_ORIGINS", "")
	s, signer := newControlPlaneTestServer(t)
	s.rt.userPreferences = NewUserPreferencesStore()
	token, err := signer.SignForAuthSource("person@example.test", unassignedTenant, []string{"viewer"}, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"https://other.example", "chrome-extension://abcdefghijklmnopabcdefghijklmnop", "null"} {
		for _, method := range []string{http.MethodPut, http.MethodOptions} {
			req := httptest.NewRequest(method, "https://gateway.example/api/user/preferences", strings.NewReader(`{"language":"ar"}`))
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
			req.Header.Set("Access-Control-Request-Method", http.MethodPut)
			res := httptest.NewRecorder()
			s.http.Handler.ServeHTTP(res, req)
			if res.Code != http.StatusForbidden {
				t.Fatalf("%s from %s status=%d", method, origin, res.Code)
			}
		}
	}
	req := httptest.NewRequest(http.MethodGet, "https://gateway.example/api/user/preferences?language=ar&lang=es&email=other@example.test&tenant_id=acme", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://gateway.example")
	res := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(res, req)
	var got UserPreferences
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil || res.Code != http.StatusOK || got.Language != "en" {
		t.Fatalf("explicit query saved preference status=%d body=%s err=%v", res.Code, res.Body.String(), err)
	}
	if len(s.rt.userPreferences.byIdentity) != 0 {
		t.Fatal("rejected cross-origin request or GET created preferences")
	}
}
