package main

import (
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/applicationpolicy"
)

func TestBuiltinChatGPTDependenciesAreVendorScopedAndCapabilityBound(t *testing.T) {
	dependencies := builtinApplicationDependencies["chatgpt"]
	policy, err := applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version: "catalog-test",
		Mode:    applicationpolicy.ModeAllowlist,
		Services: []applicationpolicy.Service{{
			ID: "chatgpt", Domain: "chatgpt.com", Dependencies: dependencies,
			Intent: applicationpolicy.IntentAllow,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	capabilities := make(map[string]map[applicationpolicy.DependencyCapability]bool)
	for _, dependency := range policy.Services[0].Dependencies {
		for _, shared := range []string{
			"stripe", "cloudflare", "intercom", "google", "workos", "statsig", "sentry", "datadog", "sendgrid",
		} {
			if strings.Contains(dependency.Domain, shared) {
				t.Fatalf("shared third-party dependency %q entered the signed catalog", dependency.Domain)
			}
		}
		capabilities[dependency.Domain] = make(map[applicationpolicy.DependencyCapability]bool)
		for _, capability := range dependency.Capabilities {
			capabilities[dependency.Domain][capability] = true
		}
	}
	for domain, capability := range map[string]applicationpolicy.DependencyCapability{
		"auth.openai.com": applicationpolicy.DependencyMainFrame,
		"oaistatic.com":   applicationpolicy.DependencyScript,
		"api.openai.com":  applicationpolicy.DependencyXMLHTTPRequest,
	} {
		if !capabilities[domain][capability] {
			t.Fatalf("dependency %q is missing capability %q", domain, capability)
		}
	}
	if !capabilities["api.openai.com"][applicationpolicy.DependencyWebSocket] {
		t.Fatal("api.openai.com is missing WebSocket capability")
	}
}
