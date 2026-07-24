package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardBrandShieldIsServedAsImmutableSVGAsset(t *testing.T) {
	for name, test := range map[string]struct {
		path    string
		handler http.HandlerFunc
		white   bool
	}{
		"default": {path: "/webcook-shield.svg", handler: (&Dashboard{}).handleBrandShield},
		"white":   {path: "/webcook-shield-white.svg", handler: (&Dashboard{}).handleBrandShieldWhite, white: true},
	} {
		t.Run(name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)

			test.handler(recorder, request)

			if recorder.Code != http.StatusOK {
				t.Fatalf("brand shield status = %d, want %d", recorder.Code, http.StatusOK)
			}
			if got := recorder.Header().Get("Content-Type"); got != "image/svg+xml" {
				t.Fatalf("brand shield content type = %q", got)
			}
			if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("brand shield nosniff header = %q", got)
			}
			if got := recorder.Header().Get("Cache-Control"); got != "public, max-age=86400" {
				t.Fatalf("brand shield cache control = %q", got)
			}
			body := recorder.Body.String()
			for _, required := range []string{`<svg`, `viewBox="0 0 40 44"`, `#12E993`, `#FF4D63`} {
				if !strings.Contains(body, required) {
					t.Errorf("brand shield is missing %q", required)
				}
			}
			if test.white && (!strings.Contains(body, `fill="#f6f9f7"`) || strings.Contains(body, `fill="#1d2530"`)) {
				t.Fatal("white favicon shield does not use the permanent white treatment")
			}
			if test.white && !strings.Contains(body, `fill="#0e1420"`) {
				t.Fatal("white favicon shield has no dark contrast tile for light browser chrome")
			}
			if strings.Contains(strings.ToLower(body), "<script") {
				t.Fatal("brand shield contains executable script content")
			}
		})
	}
}
