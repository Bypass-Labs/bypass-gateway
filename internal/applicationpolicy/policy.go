// Package applicationpolicy defines and evaluates tenant application-access
// policy. It is deliberately independent from the dashboard and transport
// layers so previews and every enforcement surface use identical semantics.
package applicationpolicy

import (
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

type Mode string

const (
	ModeAllowlist Mode = "allowlist"
	ModeDenylist  Mode = "denylist"
	ModeMonitor   Mode = "monitor_only"
)

type Intent string

const (
	IntentInherit Intent = "inherit"
	IntentAllow   Intent = "allow"
	IntentBlock   Intent = "block"
)

type Disposition string

const (
	DispositionAllow   Disposition = "allow"
	DispositionBlock   Disposition = "block"
	DispositionMonitor Disposition = "monitor"
)

type DependencyCapability string

const (
	DependencyMainFrame      DependencyCapability = "main_frame"
	DependencySubFrame       DependencyCapability = "sub_frame"
	DependencyStylesheet     DependencyCapability = "stylesheet"
	DependencyScript         DependencyCapability = "script"
	DependencyImage          DependencyCapability = "image"
	DependencyFont           DependencyCapability = "font"
	DependencyXMLHTTPRequest DependencyCapability = "xmlhttprequest"
	DependencyPing           DependencyCapability = "ping"
	DependencyMedia          DependencyCapability = "media"
	DependencyWebSocket      DependencyCapability = "websocket"
	DependencyWebTransport   DependencyCapability = "webtransport"
)

var (
	ErrInvalidPolicy = errors.New("invalid application policy")
	ErrInvalidHost   = errors.New("invalid application host")
)

// Dependency is a supporting hostname and the browser resource capabilities
// it may serve inside its owning application's navigation/request chain.
type Dependency struct {
	Domain       string                 `json:"domain"`
	Capabilities []DependencyCapability `json:"capabilities"`
}

// Service is one stable application identity and its tenant intent. Domain is
// a hostname, never a URL. In monitor-only mode Intent remains prepared state
// and does not block traffic.
type Service struct {
	ID           string       `json:"id"`
	Domain       string       `json:"domain"`
	Aliases      []string     `json:"aliases,omitempty"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
	Intent       Intent       `json:"intent"`
}

// Snapshot is the complete runtime application-access policy.
type Snapshot struct {
	Version  string    `json:"version"`
	Mode     Mode      `json:"mode"`
	Services []Service `json:"services"`
}

type Decision struct {
	Disposition   Disposition `json:"disposition"`
	ReasonCode    string      `json:"reason_code"`
	PolicyVersion string      `json:"policy_version"`
	ServiceID     string      `json:"service_id,omitempty"`
	ServiceDomain string      `json:"service_domain,omitempty"`
	Intent        Intent      `json:"intent"`
	Listed        bool        `json:"listed"`
	Matched       bool        `json:"matched"`
	Dependency    bool        `json:"dependency,omitempty"`
}

type Counts struct {
	Allowed       int `json:"allowed"`
	Blocked       int `json:"blocked"`
	Monitored     int `json:"monitored"`
	PreparedAllow int `json:"prepared_allow"`
	PreparedBlock int `json:"prepared_block"`
}

func ValidMode(mode Mode) bool {
	return mode == ModeAllowlist || mode == ModeDenylist || mode == ModeMonitor
}

func ValidIntent(intent Intent) bool {
	return intent == IntentInherit || intent == IntentAllow || intent == IntentBlock
}

func ValidDependencyCapability(capability DependencyCapability) bool {
	switch capability {
	case DependencyMainFrame, DependencySubFrame, DependencyStylesheet, DependencyScript,
		DependencyImage, DependencyFont, DependencyXMLHTTPRequest, DependencyPing,
		DependencyMedia, DependencyWebSocket, DependencyWebTransport:
		return true
	default:
		return false
	}
}

// Validate returns a normalized, deterministically ordered snapshot.
func Validate(snapshot Snapshot) (Snapshot, error) {
	if !ValidMode(snapshot.Mode) {
		return Snapshot{}, fmt.Errorf("%w: unsupported mode %q", ErrInvalidPolicy, snapshot.Mode)
	}
	if strings.TrimSpace(snapshot.Version) == "" || len(snapshot.Version) > 128 {
		return Snapshot{}, fmt.Errorf("%w: version is required", ErrInvalidPolicy)
	}
	out := Snapshot{Version: strings.TrimSpace(snapshot.Version), Mode: snapshot.Mode}
	out.Services = make([]Service, 0, len(snapshot.Services))
	if len(snapshot.Services) > 4096 {
		return Snapshot{}, fmt.Errorf("%w: too many services", ErrInvalidPolicy)
	}
	ids := make(map[string]struct{}, len(snapshot.Services))
	domains := make(map[string]struct{}, len(snapshot.Services))
	dependencies := make(map[string]struct{})
	for _, service := range snapshot.Services {
		id := strings.TrimSpace(service.ID)
		if id == "" || len(id) > 128 || hasControl(id) {
			return Snapshot{}, fmt.Errorf("%w: invalid service id", ErrInvalidPolicy)
		}
		if _, exists := ids[id]; exists {
			return Snapshot{}, fmt.Errorf("%w: duplicate service id %q", ErrInvalidPolicy, id)
		}
		domain, err := NormalizeHost(service.Domain)
		if err != nil {
			return Snapshot{}, fmt.Errorf("%w: service %q: %v", ErrInvalidPolicy, id, err)
		}
		if _, exists := domains[domain]; exists {
			return Snapshot{}, fmt.Errorf("%w: duplicate service domain %q", ErrInvalidPolicy, domain)
		}
		for dependency := range dependencies {
			if domainsOverlap(domain, dependency) {
				return Snapshot{}, fmt.Errorf("%w: service domain %q overlaps dependency %q", ErrInvalidPolicy, domain, dependency)
			}
		}
		if !ValidIntent(service.Intent) {
			return Snapshot{}, fmt.Errorf("%w: service %q has unsupported intent %q", ErrInvalidPolicy, id, service.Intent)
		}
		aliases := make([]string, 0, len(service.Aliases))
		if len(service.Aliases) > 32 {
			return Snapshot{}, fmt.Errorf("%w: service %q has too many aliases", ErrInvalidPolicy, id)
		}
		for _, rawAlias := range service.Aliases {
			alias, err := NormalizeHost(rawAlias)
			if err != nil {
				return Snapshot{}, fmt.Errorf("%w: service %q alias: %v", ErrInvalidPolicy, id, err)
			}
			if alias == domain {
				continue
			}
			if _, exists := domains[alias]; exists {
				return Snapshot{}, fmt.Errorf("%w: duplicate service domain %q", ErrInvalidPolicy, alias)
			}
			for dependency := range dependencies {
				if domainsOverlap(alias, dependency) {
					return Snapshot{}, fmt.Errorf("%w: service domain %q overlaps dependency %q", ErrInvalidPolicy, alias, dependency)
				}
			}
			domains[alias] = struct{}{}
			aliases = append(aliases, alias)
		}
		sort.Strings(aliases)
		serviceDependencies := make([]Dependency, 0, len(service.Dependencies))
		if len(service.Dependencies) > 64 {
			return Snapshot{}, fmt.Errorf("%w: service %q has too many dependencies", ErrInvalidPolicy, id)
		}
		for _, rawDependency := range service.Dependencies {
			dependency, err := NormalizeHost(rawDependency.Domain)
			if err != nil {
				return Snapshot{}, fmt.Errorf("%w: service %q dependency: %v", ErrInvalidPolicy, id, err)
			}
			if domainsOverlap(dependency, domain) {
				return Snapshot{}, fmt.Errorf("%w: dependency %q overlaps service domain %q", ErrInvalidPolicy, dependency, domain)
			}
			for serviceDomain := range domains {
				if domainsOverlap(dependency, serviceDomain) {
					return Snapshot{}, fmt.Errorf("%w: dependency %q overlaps service domain %q", ErrInvalidPolicy, dependency, serviceDomain)
				}
			}
			if _, exists := dependencies[dependency]; exists {
				return Snapshot{}, fmt.Errorf("%w: duplicate service dependency %q", ErrInvalidPolicy, dependency)
			}
			if len(rawDependency.Capabilities) == 0 || len(rawDependency.Capabilities) > 16 {
				return Snapshot{}, fmt.Errorf("%w: service %q dependency %q has invalid capabilities", ErrInvalidPolicy, id, dependency)
			}
			capabilities := append([]DependencyCapability(nil), rawDependency.Capabilities...)
			for _, capability := range capabilities {
				if !ValidDependencyCapability(capability) {
					return Snapshot{}, fmt.Errorf("%w: service %q dependency %q has unsupported capability %q", ErrInvalidPolicy, id, dependency, capability)
				}
			}
			sort.Slice(capabilities, func(i, j int) bool { return capabilities[i] < capabilities[j] })
			for i := 1; i < len(capabilities); i++ {
				if capabilities[i] == capabilities[i-1] {
					return Snapshot{}, fmt.Errorf("%w: service %q dependency %q has duplicate capabilities", ErrInvalidPolicy, id, dependency)
				}
			}
			dependencies[dependency] = struct{}{}
			serviceDependencies = append(serviceDependencies, Dependency{Domain: dependency, Capabilities: capabilities})
		}
		sort.Slice(serviceDependencies, func(i, j int) bool {
			return serviceDependencies[i].Domain < serviceDependencies[j].Domain
		})
		ids[id] = struct{}{}
		domains[domain] = struct{}{}
		out.Services = append(out.Services, Service{
			ID: id, Domain: domain, Aliases: aliases, Dependencies: serviceDependencies, Intent: service.Intent,
		})
	}
	sort.Slice(out.Services, func(i, j int) bool {
		if out.Services[i].Domain == out.Services[j].Domain {
			return out.Services[i].ID < out.Services[j].ID
		}
		return out.Services[i].Domain < out.Services[j].Domain
	})
	return out, nil
}

// NormalizeHost accepts a hostname with an optional port. It rejects URLs,
// IP literals, Unicode, and suffix-confusion inputs rather than guessing.
func NormalizeHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if host == "" {
		return "", ErrInvalidHost
	}
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	} else if strings.Contains(host, ":") {
		return "", ErrInvalidHost
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil || strings.ContainsAny(host, "/@?#[]") {
		return "", ErrInvalidHost
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", ErrInvalidHost
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrInvalidHost
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", ErrInvalidHost
			}
		}
	}
	return host, nil
}

// Evaluate uses the longest matching domain suffix, making overlapping service
// domains deterministic. Unknown hosts are unlisted and therefore blocked by
// an allowlist, allowed by a denylist, and observed in monitor-only mode.
func Evaluate(snapshot Snapshot, rawHost string) (Decision, error) {
	policy, err := Validate(snapshot)
	if err != nil {
		return Decision{}, err
	}
	host, err := NormalizeHost(rawHost)
	if err != nil {
		return Decision{}, err
	}
	var matched *Service
	matchedDomain := ""
	for i := range policy.Services {
		service := &policy.Services[i]
		for _, domain := range append([]string{service.Domain}, service.Aliases...) {
			if host != domain && !strings.HasSuffix(host, "."+domain) {
				continue
			}
			if matched == nil || len(domain) > len(matchedDomain) {
				matched = service
				matchedDomain = domain
			}
		}
	}
	intent := IntentInherit
	decision := Decision{PolicyVersion: policy.Version, Intent: intent}
	if matched != nil {
		intent = matched.Intent
		decision.Intent = intent
		decision.ServiceID = matched.ID
		decision.ServiceDomain = matchedDomain
		decision.Matched = true
	}
	if matched == nil && policy.Mode == ModeAllowlist {
		for i := range policy.Services {
			service := &policy.Services[i]
			if service.Intent != IntentAllow {
				continue
			}
			for _, dependency := range service.Dependencies {
				if host != dependency.Domain && !strings.HasSuffix(host, "."+dependency.Domain) {
					continue
				}
				if matched == nil || len(dependency.Domain) > len(matchedDomain) {
					matched = service
					matchedDomain = dependency.Domain
				}
			}
		}
		if matched != nil {
			intent = matched.Intent
			decision.Intent = intent
			decision.ServiceID = matched.ID
			decision.ServiceDomain = matchedDomain
			decision.Matched = true
			decision.Dependency = true
		}
	}

	switch policy.Mode {
	case ModeMonitor:
		decision.Disposition = DispositionMonitor
		decision.Listed = intent != IntentInherit
		decision.ReasonCode = "application_monitor_only"
	case ModeAllowlist:
		decision.Listed = intent == IntentAllow
		if intent == IntentAllow {
			decision.Disposition = DispositionAllow
			decision.ReasonCode = "application_allowlisted"
		} else {
			decision.Disposition = DispositionBlock
			decision.ReasonCode = "application_not_allowlisted"
		}
	case ModeDenylist:
		decision.Listed = intent == IntentBlock
		if intent == IntentBlock {
			decision.Disposition = DispositionBlock
			decision.ReasonCode = "application_denylisted"
		} else {
			decision.Disposition = DispositionAllow
			decision.ReasonCode = "application_not_denylisted"
		}
	}
	return decision, nil
}

func Count(snapshot Snapshot) (Counts, error) {
	policy, err := Validate(snapshot)
	if err != nil {
		return Counts{}, err
	}
	var counts Counts
	for _, service := range policy.Services {
		switch service.Intent {
		case IntentAllow:
			counts.PreparedAllow++
		case IntentBlock:
			counts.PreparedBlock++
		}
		switch policy.Mode {
		case ModeMonitor:
			counts.Monitored++
		case ModeAllowlist:
			if service.Intent == IntentAllow {
				counts.Allowed++
			} else {
				counts.Blocked++
			}
		case ModeDenylist:
			if service.Intent == IntentBlock {
				counts.Blocked++
			} else {
				counts.Allowed++
			}
		}
	}
	return counts, nil
}

func hasControl(value string) bool {
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func domainsOverlap(left, right string) bool {
	return left == right || strings.HasSuffix(left, "."+right) || strings.HasSuffix(right, "."+left)
}
