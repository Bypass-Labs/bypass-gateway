package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func trafficExclusionBundle(t *testing.T, exclusions []clientTrafficExclusion) clientPolicyBundleV2 {
	t.Helper()
	bundle := validDesktopPolicyBundle()
	bundle.TrafficModes = map[string]string{
		"windows": "all_plus_exclusions",
		"macos":   "all_plus_exclusions",
		"linux":   "all_plus_exclusions",
	}
	bundle.TrafficExclusions = map[string][]clientTrafficExclusion{
		"windows": append([]clientTrafficExclusion(nil), exclusions...),
		"macos":   append([]clientTrafficExclusion(nil), exclusions...),
		"linux":   append([]clientTrafficExclusion(nil), exclusions...),
	}
	resealDesktopPolicyBundle(&bundle)
	signDesktopTestBundle(&bundle)
	validated, err := validateClientPolicyBundle(bundle)
	if err != nil {
		t.Fatalf("validate traffic exclusion bundle: %v", err)
	}
	return validated
}

func TestSignedTrafficExclusionsDrivePACAndRuntimeMatching(t *testing.T) {
	exclusions := []clientTrafficExclusion{
		{Type: "host", Value: "example.com"},
		{Type: "path", Value: "/internal"},
		{Type: "contains", Value: "direct-token"},
		{Type: "regex", Value: `^https://secure\.[^/]+/private`},
	}
	enforcer := NewPolicyEnforcer(nil)
	enforcer.applyPolicyBundle(trafficExclusionBundle(t, exclusions))
	proxy := NewProxy(&Config{ProxyAddr: "127.0.0.1:8400"}, nil)
	proxy.SetEnforcer(enforcer)

	for _, test := range []struct {
		name string
		url  string
		host string
	}{
		{name: "host", url: "https://example.com/", host: "example.com"},
		{name: "host subdomain", url: "https://docs.example.com/", host: "docs.example.com"},
		{name: "path", url: "https://unlisted.test/v1/internal/status", host: "unlisted.test"},
		{name: "contains", url: "https://unlisted.test/?route=direct-token", host: "unlisted.test"},
		{name: "regex", url: "https://secure.example/private/report", host: "secure.example"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if proxy.inPolicyScopeForRequest(test.url, test.host) {
				t.Fatalf("excluded request remained in policy scope: %s", test.url)
			}
		})
	}
	if !proxy.inPolicyScopeForRequest("https://www.iana.org/domains/reserved", "www.iana.org") {
		t.Fatal("non-excluded control did not remain in full proxy scope")
	}

	pac := pacScriptForPolicyWithExclusions(
		"127.0.0.1:8400", proxy.PolicyDomains(), proxy.InfrastructureDomains(), proxy.trafficExclusions(), true,
	)
	assertPACStructure(t, pac)
	exclusionCheck := strings.Index(pac, "wcfTrafficExcluded(url, host)")
	fullCoverage := strings.Index(pac, `url.substring(0, 6) == "https:"`)
	if exclusionCheck < 0 || fullCoverage < 0 || exclusionCheck > fullCoverage {
		t.Fatalf("PAC exclusion check does not precede full coverage:\n%s", pac)
	}
	for _, want := range []string{
		`host == "example.com"`, `dnsDomainIs(host, "." + "example.com")`,
		`wcfPath.indexOf("/internal")`, `url.indexOf("direct-token")`,
		`new RegExp("^https://secure\\.[^/]+/private")`,
	} {
		if !strings.Contains(pac, want) {
			t.Fatalf("PAC missing exclusion matcher %q:\n%s", want, pac)
		}
	}
}

func TestPACRefreshesTrafficExclusionsAfterPolicySyncWithoutRestart(t *testing.T) {
	enforcer := NewPolicyEnforcer(nil)
	proxy := NewProxy(&Config{ProxyAddr: "127.0.0.1:8400"}, nil)
	proxy.SetEnforcer(enforcer)
	dashboard := &Dashboard{cfg: proxy.cfg, proxy: proxy}
	fetchPAC := func() string {
		recorder := httptest.NewRecorder()
		dashboard.handlePAC(recorder, httptest.NewRequest("GET", "http://localhost:8401/proxy.pac", nil))
		if recorder.Code != 200 || recorder.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("PAC response status=%d cache=%q", recorder.Code, recorder.Header().Get("Cache-Control"))
		}
		return recorder.Body.String()
	}

	enforcer.applyPolicyBundle(trafficExclusionBundle(t, []clientTrafficExclusion{{Type: "host", Value: "example.com"}}))
	first := fetchPAC()
	if !strings.Contains(first, `host == "example.com"`) {
		t.Fatalf("initial synchronized exclusion missing:\n%s", first)
	}

	enforcer.applyPolicyBundle(trafficExclusionBundle(t, []clientTrafficExclusion{{Type: "path", Value: "/replacement"}}))
	changed := fetchPAC()
	if strings.Contains(changed, `host == "example.com"`) || !strings.Contains(changed, `wcfPath.indexOf("/replacement")`) {
		t.Fatalf("PAC did not atomically replace exclusions after sync:\n%s", changed)
	}

	enforcer.applyPolicyBundle(trafficExclusionBundle(t, nil))
	removed := fetchPAC()
	if strings.Contains(removed, "wcfTrafficExcluded") || !strings.Contains(removed, `return "PROXY 127.0.0.1:8400";`) {
		t.Fatalf("PAC did not remove exclusions while retaining full proxy coverage:\n%s", removed)
	}
}

func TestTrafficExclusionBundleRejectsUnsupportedEntries(t *testing.T) {
	for _, test := range []struct {
		name       string
		exclusions map[string][]clientTrafficExclusion
	}{
		{name: "unknown OS", exclusions: map[string][]clientTrafficExclusion{"plan9": {{Type: "host", Value: "example.com"}}}},
		{name: "unknown type", exclusions: map[string][]clientTrafficExclusion{"windows": {{Type: "glob", Value: "*.example.com"}}}},
		{name: "invalid host", exclusions: map[string][]clientTrafficExclusion{"windows": {{Type: "host", Value: "https://example.com/path"}}}},
		{name: "invalid regex", exclusions: map[string][]clientTrafficExclusion{"windows": {{Type: "regex", Value: "(unclosed["}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bundle := validDesktopPolicyBundle()
			bundle.TrafficExclusions = test.exclusions
			resealDesktopPolicyBundle(&bundle)
			signDesktopTestBundle(&bundle)
			if _, err := validateClientPolicyBundle(bundle); err == nil {
				t.Fatal("invalid traffic exclusion bundle was accepted")
			}
		})
	}
}
