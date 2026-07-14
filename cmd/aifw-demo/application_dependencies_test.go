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

func TestBuiltinClaudeCatalogPreservesMonitorModeAndAllowsVettedVendorHosts(t *testing.T) {
	tools := []MonitoredTool{{ID: "claude", Domain: "claude.ai"}}
	document := defaultTenantPolicyDocument()

	services, err := applicationServices(document, tools)
	if err != nil {
		t.Fatal(err)
	}
	monitorPolicy, err := applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version: "claude-catalog-monitor", Mode: document.ApplicationMode, Services: services,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"claude.ai", "api.anthropic.com", "platform.claude.com"} {
		decision, err := applicationpolicy.Evaluate(monitorPolicy, host)
		if err != nil || decision.Disposition != applicationpolicy.DispositionMonitor ||
			!decision.Matched || decision.ServiceID != "claude" || decision.Dependency {
			t.Fatalf("monitor decision for %q = %+v, err=%v", host, decision, err)
		}
	}

	document.ApplicationMode = applicationpolicy.ModeAllowlist
	document.ApplicationIntents["claude"] = applicationpolicy.IntentAllow
	services, err = applicationServices(document, tools)
	if err != nil {
		t.Fatal(err)
	}
	allowPolicy, err := applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version: "claude-catalog-allow", Mode: document.ApplicationMode, Services: services,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"claude.ai", "api.anthropic.com", "platform.claude.com"} {
		decision, err := applicationpolicy.Evaluate(allowPolicy, host)
		if err != nil || decision.Disposition != applicationpolicy.DispositionAllow ||
			!decision.Matched || decision.ServiceID != "claude" || decision.Dependency {
			t.Fatalf("allowlist decision for %q = %+v, err=%v", host, decision, err)
		}
	}
	bridge, err := applicationpolicy.Evaluate(allowPolicy, "bridge.claudeusercontent.com")
	if err != nil || bridge.Disposition != applicationpolicy.DispositionAllow ||
		!bridge.Matched || bridge.ServiceID != "claude" || !bridge.Dependency {
		t.Fatalf("bridge dependency decision = %+v, err=%v", bridge, err)
	}

	for _, host := range []string{"anthropic.com", "statsig.anthropic.com", "o1158394.ingest.us.sentry.io"} {
		decision, err := applicationpolicy.Evaluate(allowPolicy, host)
		if err != nil || decision.Disposition != applicationpolicy.DispositionBlock || decision.Matched {
			t.Fatalf("unvetted host decision for %q = %+v, err=%v", host, decision, err)
		}
	}

	dependencies := builtinApplicationDependencies["claude"]
	if len(dependencies) != 1 || dependencies[0].Domain != "bridge.claudeusercontent.com" ||
		len(dependencies[0].Capabilities) != 1 || dependencies[0].Capabilities[0] != applicationpolicy.DependencyWebSocket {
		t.Fatalf("Claude dependencies = %+v", dependencies)
	}
}
