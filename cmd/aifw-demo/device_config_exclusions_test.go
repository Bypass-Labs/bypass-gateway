package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestValidateTrafficExclusions(t *testing.T) {
	cases := []struct {
		name    string
		in      []trafficExclusion
		wantErr bool
	}{
		{"empty list", nil, false},
		{"host ok", []trafficExclusion{{Type: "host", Value: "chatgpt.com"}}, false},
		{"path ok", []trafficExclusion{{Type: "path", Value: "/internal"}}, false},
		{"contains ok", []trafficExclusion{{Type: "contains", Value: "corp"}}, false},
		{"regex ok", []trafficExclusion{{Type: "regex", Value: `.*\.corp\.example\.com`}}, false},
		{"trims value", []trafficExclusion{{Type: "host", Value: "  chatgpt.com  "}}, false},
		{"unknown type", []trafficExclusion{{Type: "bogus", Value: "x"}}, true},
		{"empty value", []trafficExclusion{{Type: "host", Value: "   "}}, true},
		{"URL is not host", []trafficExclusion{{Type: "host", Value: "https://chatgpt.com/path"}}, true},
		{"control in host", []trafficExclusion{{Type: "host", Value: "chatgpt.com\x00suffix"}}, true},
		{"control in path", []trafficExclusion{{Type: "path", Value: "/internal\nheader"}}, true},
		{"bad regex", []trafficExclusion{{Type: "regex", Value: "(unclosed["}}, true},
		{"Go-only regex", []trafficExclusion{{Type: "regex", Value: `(?i)secret`}}, true},
		{"semantic mismatch regex", []trafficExclusion{{Type: "regex", Value: `[[:alpha:]]+`}}, true},
		{"backtracking-risk regex", []trafficExclusion{{Type: "regex", Value: `(a+)+$`}}, true},
		{"too long", []trafficExclusion{{Type: "host", Value: strings.Repeat("a", 513)}}, true},
		{"too many", func() []trafficExclusion {
			out := make([]trafficExclusion, maxTrafficExclusionsPerOS+1)
			for i := range out {
				out[i] = trafficExclusion{Type: "host", Value: "h"}
			}
			return out
		}(), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := validateTrafficExclusions(c.in)
			if c.wantErr && err == nil {
				t.Fatalf("expected error, got none (out=%v)", out)
			}
			if !c.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !c.wantErr && err == nil && c.name == "trims value" && out[0].Value != "chatgpt.com" {
				t.Fatalf("value not trimmed: %q", out[0].Value)
			}
		})
	}
}

func TestDeviceConfigExclusionsRoundTrip(t *testing.T) {
	s := &demoServer{rt: &demoRuntime{}}

	// PUT macOS -> all_plus_exclusions with a host + regex exclusion.
	body := `{"traffic_modes":{"macos":"all_plus_exclusions"},"traffic_exclusions":{"macos":[{"type":"host","value":"chatgpt.com"},{"type":"regex","value":".*\\.corp\\.example\\.com"}]}}`
	rec := httptest.NewRecorder()
	s.handleAdminDeviceConfig(rec, httptest.NewRequest(http.MethodPut, "/api/admin/device-config?tenant_id=meridian", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET back and confirm persistence + stable [] shape for untouched OSes.
	rec = httptest.NewRecorder()
	s.handleAdminDeviceConfig(rec, httptest.NewRequest(http.MethodGet, "/api/admin/device-config?tenant_id=meridian", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status=%d", rec.Code)
	}
	var got struct {
		TrafficModes      map[string]string             `json:"traffic_modes"`
		TrafficExclusions map[string][]trafficExclusion `json:"traffic_exclusions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.TrafficModes["macos"] != "all_plus_exclusions" {
		t.Fatalf("macos mode=%q", got.TrafficModes["macos"])
	}
	if len(got.TrafficExclusions["macos"]) != 2 {
		t.Fatalf("macos exclusions=%v", got.TrafficExclusions["macos"])
	}
	if got.TrafficExclusions["windows"] == nil || len(got.TrafficExclusions["windows"]) != 0 {
		t.Fatalf("windows exclusions should be empty non-nil slice, got %v", got.TrafficExclusions["windows"])
	}
}

func TestDeviceConfigExclusionsRejectsBadRequest(t *testing.T) {
	s := &demoServer{rt: &demoRuntime{}}
	for _, body := range []string{
		`{"traffic_exclusions":{"macos":[{"type":"regex","value":"(unclosed["}]}}`,
		`{"traffic_exclusions":{"macos":[{"type":"regex","value":"(?i)secret"}]}}`,
		`{"traffic_exclusions":{"macos":[{"type":"regex","value":"(a+)+$"}]}}`,
		`{"traffic_exclusions":{"macos":[{"type":"host","value":"https://example.test/path"}]}}`,
		`{"traffic_exclusions":{"macos":[{"type":"path","value":"/private\nheader"}]}}`,
		`{"traffic_exclusions":{"macos":[{"type":"bogus","value":"x"}]}}`,
		`{"traffic_exclusions":{"nosuchos":[{"type":"host","value":"x"}]}}`,
	} {
		rec := httptest.NewRecorder()
		s.handleAdminDeviceConfig(rec, httptest.NewRequest(http.MethodPut, "/api/admin/device-config?tenant_id=meridian", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", body, rec.Code)
		}
	}
}
