package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardBrandShieldIsServedAsImmutableSVGAsset(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/webcook-shield.svg", nil)

	(&Dashboard{}).handleBrandShield(recorder, request)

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
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Fatal("brand shield contains executable script content")
	}
}
