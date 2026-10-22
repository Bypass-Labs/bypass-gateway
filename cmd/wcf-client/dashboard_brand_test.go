package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestDashboardBrandAssetsAndLegacyAliases(t *testing.T) {
	cfg := &Config{ProxyAddr: "127.0.0.1:18400", DashboardAddr: "127.0.0.1:18401", path: filepath.Join(t.TempDir(), "client-config.json")}
	d := NewDashboard(cfg, NewProxy(cfg, nil))
	for _, test := range []struct {
		path, contentType, required string
	}{
		{"/bypass-mark.svg", "image/svg+xml", `fill="#E8391F"`},
		{"/webcook-shield.svg", "image/svg+xml", `fill="#E8391F"`},
		{"/bypass-favicon.svg", "image/svg+xml", `fill="#F5F4F0"`},
		{"/webcook-shield-white.svg", "image/svg+xml", `fill="#F5F4F0"`},
		{"/fonts/space-grotesk-latin.woff2", "font/woff2", "wOF2"},
		{"/fonts/jetbrains-mono-latin.woff2", "font/woff2", "wOF2"},
		{"/fonts/space-grotesk-OFL.txt", "text/plain; charset=utf-8", "SIL OPEN FONT LICENSE"},
		{"/fonts/jetbrains-mono-OFL.txt", "text/plain; charset=utf-8", "SIL OPEN FONT LICENSE"},
	} {
		t.Run(test.path, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18401"+test.path, nil)
			d.server.Handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != test.contentType {
				t.Fatalf("asset response = %d, %q", recorder.Code, recorder.Header().Get("Content-Type"))
			}
			if recorder.Header().Get("X-Content-Type-Options") != "nosniff" || recorder.Header().Get("Cache-Control") != "public, max-age=86400" {
				t.Fatal("brand asset lost its content-type or cache contract")
			}
			body := recorder.Body.String()
			if !strings.Contains(body, test.required) {
				t.Fatalf("asset is missing %q", test.required)
			}
			if test.contentType == "image/svg+xml" {
				for _, required := range []string{`viewBox="-8 -8 116 116"`, `fill="#E8391F"`, `fill="#161311"`} {
					if !strings.Contains(body, required) {
						t.Errorf("product mark is missing %q", required)
					}
				}
				if strings.Contains(strings.ToLower(body), "<script") {
					t.Fatal("brand SVG contains executable content")
				}
			}
		})
	}
}
