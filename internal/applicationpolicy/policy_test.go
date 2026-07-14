package applicationpolicy

import (
	"errors"
	"testing"
)

func testDependency(domain string, capabilities ...DependencyCapability) Dependency {
	if len(capabilities) == 0 {
		capabilities = []DependencyCapability{DependencyImage}
	}
	return Dependency{Domain: domain, Capabilities: capabilities}
}

func testSnapshot(mode Mode) Snapshot {
	return Snapshot{Version: "pv-1", Mode: mode, Services: []Service{
		{ID: "root", Domain: "example.com", Intent: IntentBlock},
		{
			ID: "ai", Domain: "ai.example.com", Aliases: []string{"api.ai.example.net"},
			Dependencies: []Dependency{
				testDependency("auth.ai-vendor.example", DependencyMainFrame, DependencyScript),
				testDependency("static.ai-vendor.example", DependencyStylesheet, DependencyImage),
			},
			Intent: IntentAllow,
		},
		{ID: "other", Domain: "other.example", Intent: IntentInherit},
	}}
}

func TestEvaluateApplicationModesAndLongestSuffix(t *testing.T) {
	tests := []struct {
		name       string
		mode       Mode
		host       string
		want       Disposition
		wantID     string
		wantReason string
	}{
		{"allowlisted exact", ModeAllowlist, "ai.example.com", DispositionAllow, "ai", "application_allowlisted"},
		{"allowlisted subdomain", ModeAllowlist, "chat.ai.example.com:443", DispositionAllow, "ai", "application_allowlisted"},
		{"allowlisted alias", ModeAllowlist, "api.ai.example.net", DispositionAllow, "ai", "application_allowlisted"},
		{"allowlisted dependency", ModeAllowlist, "cdn.static.ai-vendor.example", DispositionAllow, "ai", "application_allowlisted"},
		{"allowlist explicit block", ModeAllowlist, "example.com", DispositionBlock, "root", "application_not_allowlisted"},
		{"allowlist unknown", ModeAllowlist, "unknown.example", DispositionBlock, "", "application_not_allowlisted"},
		{"denylisted exact", ModeDenylist, "example.com", DispositionBlock, "root", "application_denylisted"},
		{"denylist prepared allow", ModeDenylist, "ai.example.com", DispositionAllow, "ai", "application_not_denylisted"},
		{"denylist unknown", ModeDenylist, "unknown.example", DispositionAllow, "", "application_not_denylisted"},
		{"monitor prepared block", ModeMonitor, "example.com", DispositionMonitor, "root", "application_monitor_only"},
		{"monitor unknown", ModeMonitor, "unknown.example", DispositionMonitor, "", "application_monitor_only"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := Evaluate(testSnapshot(tc.mode), tc.host)
			if err != nil {
				t.Fatal(err)
			}
			if decision.Disposition != tc.want || decision.ServiceID != tc.wantID || decision.ReasonCode != tc.wantReason {
				t.Fatalf("decision = %+v", decision)
			}
		})
	}
}

func TestDependencyDomainsOnlyExtendExplicitAllowlistServices(t *testing.T) {
	allowlisted, err := Evaluate(testSnapshot(ModeAllowlist), "auth.ai-vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	if allowlisted.Disposition != DispositionAllow || allowlisted.ServiceID != "ai" ||
		allowlisted.ServiceDomain != "auth.ai-vendor.example" || !allowlisted.Matched ||
		!allowlisted.Listed || !allowlisted.Dependency {
		t.Fatalf("allowlisted dependency decision = %+v", allowlisted)
	}

	denylisted := testSnapshot(ModeDenylist)
	denylisted.Services[1].Intent = IntentBlock
	decision, err := Evaluate(denylisted, "auth.ai-vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	if decision.Disposition != DispositionAllow || decision.Matched || decision.Listed ||
		decision.ServiceID != "" || decision.Dependency {
		t.Fatalf("denylist dependency must retain unlisted default-allow semantics: %+v", decision)
	}

	unprepared := testSnapshot(ModeAllowlist)
	unprepared.Services[1].Intent = IntentInherit
	decision, err = Evaluate(unprepared, "auth.ai-vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	if decision.Disposition != DispositionBlock || decision.Matched || decision.Dependency {
		t.Fatalf("dependency for a non-allowed service must remain blocked: %+v", decision)
	}
}

func TestValidateCanonicalizesAndSeparatesDependencyDomains(t *testing.T) {
	snapshot := testSnapshot(ModeAllowlist)
	snapshot.Services[1].Dependencies = []Dependency{
		testDependency("STATIC.AI-VENDOR.EXAMPLE.", DependencyImage, DependencyFont),
		testDependency("auth.ai-vendor.example", DependencyScript, DependencyMainFrame),
	}
	normalized, err := Validate(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var dependencies []Dependency
	for _, service := range normalized.Services {
		if service.ID == "ai" {
			dependencies = service.Dependencies
		}
	}
	if len(dependencies) != 2 || dependencies[0].Domain != "auth.ai-vendor.example" ||
		dependencies[1].Domain != "static.ai-vendor.example" ||
		len(dependencies[0].Capabilities) != 2 ||
		dependencies[0].Capabilities[0] != DependencyMainFrame ||
		dependencies[0].Capabilities[1] != DependencyScript {
		t.Fatalf("canonical dependencies = %v", dependencies)
	}

	for name, mutate := range map[string]func(*Snapshot){
		"duplicate dependency": func(policy *Snapshot) {
			policy.Services[2].Dependencies = []Dependency{testDependency("auth.ai-vendor.example")}
		},
		"dependency is primary": func(policy *Snapshot) {
			policy.Services[1].Dependencies = []Dependency{testDependency("other.example")}
		},
		"primary is dependency": func(policy *Snapshot) {
			policy.Services[2].Domain = "auth.ai-vendor.example"
		},
		"primary is dependency child": func(policy *Snapshot) {
			policy.Services[2].Domain = "login.auth.ai-vendor.example"
		},
		"dependency is primary parent": func(policy *Snapshot) {
			policy.Services[1].Dependencies = []Dependency{testDependency("example.com")}
		},
		"missing capabilities": func(policy *Snapshot) {
			policy.Services[1].Dependencies = []Dependency{{Domain: "assets.ai-vendor.example"}}
		},
		"unsupported capability": func(policy *Snapshot) {
			policy.Services[1].Dependencies = []Dependency{{
				Domain: "assets.ai-vendor.example", Capabilities: []DependencyCapability{"execute_anything"},
			}}
		},
		"duplicate capability": func(policy *Snapshot) {
			policy.Services[1].Dependencies = []Dependency{{
				Domain:       "assets.ai-vendor.example",
				Capabilities: []DependencyCapability{DependencyScript, DependencyScript},
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			policy := testSnapshot(ModeAllowlist)
			mutate(&policy)
			if _, err := Validate(policy); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("validation error = %v", err)
			}
		})
	}
}

func TestEvaluateRejectsSuffixConfusionAndMalformedPolicy(t *testing.T) {
	for _, host := range []string{"evilexample.com", "https://example.com", "example.com@evil.test", "127.0.0.1", "localhost"} {
		if _, err := Evaluate(testSnapshot(ModeDenylist), host); !errors.Is(err, ErrInvalidHost) && host != "evilexample.com" {
			t.Fatalf("host %q error = %v", host, err)
		}
	}
	decision, err := Evaluate(testSnapshot(ModeDenylist), "evilexample.com")
	if err != nil || decision.ServiceID != "" || decision.Disposition != DispositionAllow {
		t.Fatalf("suffix-confusion decision = %+v, err=%v", decision, err)
	}

	bad := testSnapshot(ModeAllowlist)
	bad.Services = append(bad.Services, Service{ID: "duplicate", Domain: "example.com", Intent: IntentAllow})
	if _, err := Validate(bad); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("duplicate policy error = %v", err)
	}
}

func TestCountPreservesPreparedIntentInMonitorMode(t *testing.T) {
	counts, err := Count(testSnapshot(ModeMonitor))
	if err != nil {
		t.Fatal(err)
	}
	if counts.Monitored != 3 || counts.Allowed != 0 || counts.Blocked != 0 || counts.PreparedAllow != 1 || counts.PreparedBlock != 1 {
		t.Fatalf("counts = %+v", counts)
	}
}
