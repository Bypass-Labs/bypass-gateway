package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLocalizedRoutesHaveExplicitLanguageAndKeepEnglishDefault(t *testing.T) {
	s := newMinimalServer(t)
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		prefix := ""
		if lang != "en" {
			prefix = "/" + lang
		}
		for _, page := range []string{"/", "/platform", "/security", "/productivity", "/cost-savings", "/contact", "/docs", "/get-started", "/login", "/onboarding", "/join", "/app", "/demo"} {
			t.Run(lang+page, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, prefix+page, nil)
				req.Header.Set("Accept-Language", "ar,es;q=0.9,ru;q=0.8")
				req.AddCookie(&http.Cookie{Name: "wcf-lang", Value: "ar"})
				res := httptest.NewRecorder()
				s.http.Handler.ServeHTTP(res, req)
				if res.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
				}
				body := res.Body.String()
				start := strings.Index(body, "<html")
				if start < 0 {
					t.Fatal("missing HTML root")
				}
				end := strings.Index(body[start:], ">")
				if end < 0 {
					t.Fatal("unterminated HTML root")
				}
				root := body[start : start+end+1]
				if !strings.Contains(root, `lang="`+lang+`"`) {
					t.Fatalf("document root=%s; want language %s", root, lang)
				}
				if lang == "ar" && !strings.Contains(root, `dir="rtl"`) {
					t.Fatal("Arabic lacks RTL document direction")
				}
				if res.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("HTML caching=%q", res.Header().Get("Cache-Control"))
				}
			})
		}
	}
}

func TestLocalizedRoutesKeepAliasesBoundedAndPreserveQuery(t *testing.T) {
	s := newMinimalServer(t)
	for _, tc := range []struct{ path, location string }{
		{"/es", "/es/"}, {"/ar?campaign=x", "/ar/?campaign=x"},
		{"/ru/workspace?lens=ciso&embed=1", "/ru/demo?lens=ciso&embed=1"},
		{"/get-started?lang=ar&version=v1", "/ar/get-started?version=v1"},
		{"/login?lang=es&return_to=%2Fapp", "/es/login?return_to=%2Fapp"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, req)
		if res.Code != http.StatusMovedPermanently || res.Header().Get("Location") != tc.location {
			t.Fatalf("%s => %d %q; want301 %q", tc.path, res.Code, res.Header().Get("Location"), tc.location)
		}
	}
	for _, path := range []string{"/fr/", "/es/unknown", "/ar/api/auth/session", "/ru/downloads/wcf-client.msi", "/es/assets/locale.js"} {
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		if res.Code != http.StatusNotFound {
			t.Fatalf("%s status=%d", path, res.Code)
		}
	}
	for _, lang := range []string{"ru", "es", "ar"} {
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodPost, "/"+lang+"/app", nil))
		if res.Code != http.StatusMethodNotAllowed {
			t.Fatalf("localized HTML accepted POST: %d", res.Code)
		}
	}
}

func TestLocalizationAssetsAreExplicitEmbeddedModules(t *testing.T) {
	s := newMinimalServer(t)
	for _, path := range []string{"/assets/locale.js", "/locales/app.js", "/locales/login.js", "/locales/join.js", "/locales/onboarding.js", "/locales/get-started.js", "/locales/workspace.js"} {
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, path, nil))
		if res.Code != http.StatusOK || !strings.Contains(res.Header().Get("Content-Type"), "javascript") || res.Body.Len() == 0 {
			t.Fatalf("%s status=%d type=%s", path, res.Code, res.Header().Get("Content-Type"))
		}
		if res.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s stale translations may be cached", path)
		}
	}
}

func TestExplicitLocalePathWinsOverLegacyQueryWithoutSavingPreference(t *testing.T) {
	s := newMinimalServer(t)
	res := httptest.NewRecorder()
	s.http.Handler.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/es/app?lang=ar", nil))
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `<html lang="es">`) {
		t.Fatalf("explicit Spanish path did not win: status=%d", res.Code)
	}
	if len(res.Result().Cookies()) != 0 {
		t.Fatal("visiting a localized URL saved a language cookie")
	}
}

func TestUserPreferencesRouteRequiresVerifiedBrowserIdentity(t *testing.T) {
	s := newMinimalServer(t)
	for _, method := range []string{http.MethodGet, http.MethodPut} {
		res := httptest.NewRecorder()
		s.http.Handler.ServeHTTP(res, httptest.NewRequest(method, "/api/user/preferences", strings.NewReader(`{"language":"es"}`)))
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("%s preferences status=%d want401", method, res.Code)
		}
	}
}

func TestLocalizedDownloadsCanonicalUsesExplicitPath(t *testing.T) {
	s := newMinimalServer(t)
	for _, lang := range []string{"en", "ru", "es", "ar"} {
		prefix := ""
		if lang != "en" {
			prefix = "/" + lang
		}
		res := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, prefix+"/get-started?campaign=qa", nil)
		req.Host = "untrusted.example"
		s.http.Handler.ServeHTTP(res, req)
		want := `<link rel="canonical" href="https://gateway.bypasslabs.ai` + prefix + `/get-started">`
		if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), want) || strings.Count(res.Body.String(), `rel="canonical"`) != 1 {
			t.Fatalf("%s lacks canonical %s", lang, want)
		}
	}
}
