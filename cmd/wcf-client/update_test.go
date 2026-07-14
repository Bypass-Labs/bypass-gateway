package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestParseSemver(t *testing.T) {
	cases := []struct {
		in            string
		maj, min, pat int
		ok            bool
	}{
		{"v1.2.3", 1, 2, 3, true},
		{"1.2.3", 1, 2, 3, true},
		{"v1.0.5-131-gabc123", 1, 0, 5, true},
		{"1.2.3+build", 1, 2, 3, true},
		{"dev", 0, 0, 0, false},
		{"375adea", 0, 0, 0, false},
		{"1.2", 0, 0, 0, false},
		{"", 0, 0, 0, false},
	}
	for _, c := range cases {
		maj, min, pat, ok := parseSemver(c.in)
		if ok != c.ok || (ok && (maj != c.maj || min != c.min || pat != c.pat)) {
			t.Errorf("parseSemver(%q) = %d.%d.%d ok=%v, want %d.%d.%d ok=%v",
				c.in, maj, min, pat, ok, c.maj, c.min, c.pat, c.ok)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		current, latest string
		newer           bool
	}{
		{"v1.2.3", "1.2.4", true},
		{"1.2.3", "1.3.0", true},
		{"1.2.3", "2.0.0", true},
		{"1.2.3", "1.2.3", false},
		{"1.3.0", "1.2.9", false},
		{"v1.0.5-131-gabc", "1.0.5", false},
		{"v1.0.5-131-gabc", "1.0.6", true},
		{"dev", "1.2.3", false},
		{"1.2.3", "garbage", false},
	}
	for _, c := range cases {
		if got := compareVersions(c.current, c.latest); got != c.newer {
			t.Errorf("compareVersions(%q,%q)=%v want %v", c.current, c.latest, got, c.newer)
		}
	}
}

func TestDownloadURLFor(t *testing.T) {
	base := "https://r2.example/latest"
	if got := downloadURLFor(base, "windows", "1.2.3"); got != "https://r2.example/v1.2.3/wcf-client-windows-amd64.msi" {
		t.Errorf("windows: %q", got)
	}
	if got := downloadURLFor(base, "darwin", "v1.2.3"); got != "https://r2.example/v1.2.3/wcf-client-macos-universal" {
		t.Errorf("darwin: %q", got)
	}
	if got := downloadURLFor(base+"/", "windows", "1.2.3"); got != "https://r2.example/v1.2.3/wcf-client-windows-amd64.msi" {
		t.Errorf("trailing slash not trimmed: %q", got)
	}
	if got := downloadURLFor(base, "linux", "1.2.3"); got != "" {
		t.Errorf("linux should be empty, got %q", got)
	}
	for _, invalid := range []struct{ base, version string }{
		{base: "https://r2.example/releases", version: "1.2.3"},
		{base: base, version: "1.2.3-beta"},
		{base: base, version: "-1.2.3"},
		{base: base, version: "../1.2.3"},
	} {
		if got := downloadURLFor(invalid.base, "windows", invalid.version); got != "" {
			t.Errorf("downloadURLFor(%q, %q) = %q, want empty", invalid.base, invalid.version, got)
		}
	}
}

func TestParseManifest(t *testing.T) {
	v, n, err := parseManifest([]byte(`{"version":"1.3.0","notes":"hi"}`))
	if err != nil || v != "1.3.0" || n != "hi" {
		t.Fatalf("valid: v=%q n=%q err=%v", v, n, err)
	}
	if _, _, err := parseManifest([]byte(`not json`)); err == nil {
		t.Fatal("garbage should error")
	}
	v2, _, err := parseManifest([]byte(`{}`))
	if err != nil || v2 != "" {
		t.Fatalf("missing fields: v=%q err=%v", v2, err)
	}
}

func TestFetchLatestManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version.json" {
			_, _ = w.Write([]byte(`{"version":"9.9.9","notes":"new"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	v, n, err := fetchLatestManifest(srv.URL)
	if err != nil || v != "9.9.9" || n != "new" {
		t.Fatalf("v=%q n=%q err=%v", v, n, err)
	}

	if _, _, err := fetchLatestManifest(srv.URL + "/missing-base"); err == nil {
		t.Fatal("non-200 should error")
	}
}

func TestFetchLatestManifestRefusesRedirect(t *testing.T) {
	var targetCalls atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		_, _ = w.Write([]byte(`{"version":"9.9.9"}`))
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL+"/version.json")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	if _, _, err := fetchLatestManifest(source.URL); err == nil {
		t.Fatal("redirecting manifest should fail")
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("redirect target calls = %d, want 0", targetCalls.Load())
	}
}

func TestUpdateCheckDisabled(t *testing.T) {
	cfg := &Config{}
	if updateCheckDisabled(cfg) {
		t.Fatal("default should be enabled")
	}
	cfg.UpdateCheckDisabled = true
	if !updateCheckDisabled(cfg) {
		t.Fatal("cfg flag should disable")
	}
	cfg.UpdateCheckDisabled = false
	t.Setenv("WCF_DISABLE_UPDATE_CHECK", "1")
	if !updateCheckDisabled(cfg) {
		t.Fatal("env should disable")
	}
}
