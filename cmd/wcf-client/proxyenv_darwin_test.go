//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const darwinTestSignedNoProxy = "openai.com,.openai.com,chatgpt.com,.chatgpt.com," +
	"oaistatic.com,.oaistatic.com,oaiusercontent.com,.oaiusercontent.com"

func darwinTestFullRoutingPolicy() systemProxyPolicy {
	return systemProxyPolicy{
		TrafficMode: "all_plus_exclusions",
		HostExclusions: []clientTrafficExclusion{
			{Type: "host", Value: "openai.com"},
			{Type: "host", Value: "chatgpt.com"},
			{Type: "host", Value: "oaistatic.com"},
			{Type: "host", Value: "oaiusercontent.com"},
		},
	}
}

func setDarwinFullSystemProxy(proxyAddr, dashboardAddr, caPath string) error {
	return setSystemProxyForPolicy(proxyAddr, dashboardAddr, caPath, darwinTestFullRoutingPolicy())
}

func persistDarwinTestRoutingOwnership(t *testing.T, proxyAddr, dashboardAddr, caPath string) {
	t.Helper()
	inputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caPath)
	if err != nil {
		t.Fatal(err)
	}
	inputs.processProxy = true
	inputs.noProxy, err = darwinNoProxyForPolicy(darwinTestFullRoutingPolicy())
	if err != nil {
		t.Fatal(err)
	}
	identity := darwinEnvironmentIdentity(inputs)
	record := darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema, OwnerUID: os.Getuid(),
		Phase: darwinRoutingOwnershipActive,
		Owned: []darwinRoutingEnvironmentIdentity{identity}, Desired: identity,
	}
	if err := persistDarwinRoutingOwnership(record); err != nil {
		t.Fatal(err)
	}
}

type fakeDarwinManualProxy struct {
	host    string
	port    string
	enabled bool
}

type fakeDarwinNetworkService struct {
	pacURL  string
	pacOn   bool
	manuals map[string]fakeDarwinManualProxy
}

type fakeDarwinOutcomeKind int

const (
	fakeDarwinFailBefore fakeDarwinOutcomeKind = iota + 1
	fakeDarwinFailAfter
	fakeDarwinIgnoreMutation
)

type fakeDarwinCommandOutcome struct {
	match string
	kind  fakeDarwinOutcomeKind
	used  bool
}

var (
	errFakeDarwinCommandBefore = errors.New("injected command failure before mutation")
	errFakeDarwinCommandAfter  = errors.New("injected command failure after mutation")
)

type fakeDarwinRoutingSnapshot struct {
	services    map[string]fakeDarwinNetworkService
	environment map[string]string
}

type fakeDarwinRoutingHost struct {
	mu            sync.Mutex
	serviceOrder  []string
	services      map[string]*fakeDarwinNetworkService
	environment   map[string]string
	commands      []string
	outcomes      []fakeDarwinCommandOutcome
	setPACEnables bool
}

func newFakeDarwinRoutingHost(serviceNames ...string) *fakeDarwinRoutingHost {
	host := &fakeDarwinRoutingHost{
		serviceOrder: append([]string(nil), serviceNames...),
		services:     make(map[string]*fakeDarwinNetworkService, len(serviceNames)),
		environment:  make(map[string]string),
	}
	for _, name := range serviceNames {
		manuals := make(map[string]fakeDarwinManualProxy, len(darwinManualProxyKinds))
		for _, kind := range darwinManualProxyKinds {
			manuals[kind.name] = fakeDarwinManualProxy{port: "0"}
		}
		host.services[name] = &fakeDarwinNetworkService{manuals: manuals}
	}
	host.setPACEnables = true
	return host
}

func (f *fakeDarwinRoutingHost) service(t *testing.T, name string) *fakeDarwinNetworkService {
	t.Helper()
	service := f.services[name]
	if service == nil {
		t.Fatalf("unknown fake network service %q", name)
	}
	return service
}

func (f *fakeDarwinRoutingHost) setManual(
	t *testing.T, serviceName, kindName, host, port string, enabled bool,
) {
	t.Helper()
	service := f.service(t, serviceName)
	if _, ok := service.manuals[kindName]; !ok {
		t.Fatalf("unknown fake manual proxy kind %q", kindName)
	}
	service.manuals[kindName] = fakeDarwinManualProxy{host: host, port: port, enabled: enabled}
}

func (f *fakeDarwinRoutingHost) addOutcome(match string, kind fakeDarwinOutcomeKind) {
	f.outcomes = append(f.outcomes, fakeDarwinCommandOutcome{match: match, kind: kind})
}

func (f *fakeDarwinRoutingHost) snapshot() fakeDarwinRoutingSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()

	snapshot := fakeDarwinRoutingSnapshot{
		services:    make(map[string]fakeDarwinNetworkService, len(f.services)),
		environment: make(map[string]string, len(f.environment)),
	}
	for name, service := range f.services {
		manuals := make(map[string]fakeDarwinManualProxy, len(service.manuals))
		for kind, manual := range service.manuals {
			manuals[kind] = manual
		}
		snapshot.services[name] = fakeDarwinNetworkService{
			pacURL: service.pacURL, pacOn: service.pacOn, manuals: manuals,
		}
	}
	for name, value := range f.environment {
		snapshot.environment[name] = value
	}
	return snapshot
}

func (f *fakeDarwinRoutingHost) mutationCommands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	var mutations []string
	for _, command := range f.commands {
		if strings.HasPrefix(command, "launchctl setenv ") ||
			strings.HasPrefix(command, "launchctl unsetenv ") ||
			strings.HasPrefix(command, "networksetup -set") {
			mutations = append(mutations, command)
		}
	}
	return mutations
}

func (f *fakeDarwinRoutingHost) run(name string, args ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	command := filepath.Base(name)
	if len(args) > 0 {
		command += " " + strings.Join(args, " ")
	}
	f.commands = append(f.commands, command)

	outcome := fakeDarwinCommandOutcome{}
	for index := range f.outcomes {
		if !f.outcomes[index].used && strings.Contains(command, f.outcomes[index].match) {
			f.outcomes[index].used = true
			outcome = f.outcomes[index]
			break
		}
	}
	if outcome.kind == fakeDarwinFailBefore {
		return "", errFakeDarwinCommandBefore
	}
	if outcome.kind == fakeDarwinIgnoreMutation {
		return "", nil
	}

	output, err := f.runCommand(filepath.Base(name), args...)
	if err != nil {
		return "", err
	}
	if outcome.kind == fakeDarwinFailAfter {
		return "", errFakeDarwinCommandAfter
	}
	return output, nil
}

func (f *fakeDarwinRoutingHost) runCommand(name string, args ...string) (string, error) {
	switch name {
	case filepath.Base(darwinNetworkSetupCommand):
		if len(args) == 1 && args[0] == "-listallnetworkservices" {
			return "An asterisk (*) denotes that a network service is disabled.\n" +
				strings.Join(f.serviceOrder, "\n") + "\n", nil
		}
		if len(args) < 2 {
			return "", fmt.Errorf("unexpected networksetup arguments: %v", args)
		}
		service := f.services[args[1]]
		if service == nil {
			return "", fmt.Errorf("unknown network service %q", args[1])
		}
		switch args[0] {
		case "-getautoproxyurl":
			pacURL := service.pacURL
			if pacURL == "" {
				pacURL = "(null)"
			}
			return fmt.Sprintf("URL: %s\nEnabled: %s\n", pacURL, fakeDarwinYesNo(service.pacOn)), nil
		case "-setautoproxyurl":
			if len(args) != 3 {
				return "", fmt.Errorf("unexpected set PAC URL arguments: %v", args)
			}
			if args[2] == "" {
				return "", errors.New("networksetup rejects an empty PAC URL")
			}
			service.pacURL = args[2]
			if f.setPACEnables {
				service.pacOn = true
			}
			return "", nil
		case "-setautoproxystate":
			if len(args) != 3 || (args[2] != "on" && args[2] != "off") {
				return "", fmt.Errorf("unexpected set PAC state arguments: %v", args)
			}
			service.pacOn = args[2] == "on"
			return "", nil
		}
		for _, kind := range darwinManualProxyKinds {
			if args[0] == kind.getCommand {
				manual := service.manuals[kind.name]
				return fmt.Sprintf(
					"Enabled: %s\nServer: %s\nPort: %s\nAuthenticated Proxy Enabled: 0\n",
					fakeDarwinYesNo(manual.enabled), manual.host, manual.port,
				), nil
			}
			if args[0] == kind.setStateCommand {
				if len(args) != 3 || (args[2] != "on" && args[2] != "off") {
					return "", fmt.Errorf("unexpected set %s proxy arguments: %v", kind.name, args)
				}
				manual := service.manuals[kind.name]
				manual.enabled = args[2] == "on"
				service.manuals[kind.name] = manual
				return "", nil
			}
		}
	case filepath.Base(darwinLaunchctlCommand):
		if len(args) < 2 {
			return "", fmt.Errorf("unexpected launchctl arguments: %v", args)
		}
		switch args[0] {
		case "getenv":
			if len(args) != 2 {
				return "", fmt.Errorf("unexpected launchctl getenv arguments: %v", args)
			}
			if value := f.environment[args[1]]; value != "" {
				return value + "\n", nil
			}
			return "", nil
		case "setenv":
			if len(args) != 3 {
				return "", fmt.Errorf("unexpected launchctl setenv arguments: %v", args)
			}
			f.environment[args[1]] = args[2]
			return "", nil
		case "unsetenv":
			if len(args) != 2 {
				return "", fmt.Errorf("unexpected launchctl unsetenv arguments: %v", args)
			}
			delete(f.environment, args[1])
			return "", nil
		}
	}
	return "", fmt.Errorf("unexpected command: %s %v", name, args)
}

func fakeDarwinYesNo(value bool) string {
	if value {
		return "Yes"
	}
	return "No"
}

func installDarwinRoutingTestHook(t *testing.T, host *fakeDarwinRoutingHost) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	previous := darwinRoutingRunCommand
	previousDirectPAC := darwinRoutingDirectPACForTests
	darwinRoutingRunCommand = host.run
	darwinRoutingDirectPACForTests = true
	t.Cleanup(func() {
		darwinRoutingRunCommand = previous
		darwinRoutingDirectPACForTests = previousDirectPAC
	})
}

func requireDarwinSetupErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected setup error %q", code)
	}
	var setupErr *systemProxySetupError
	if !errors.As(err, &setupErr) {
		t.Fatalf("expected *systemProxySetupError, got %T: %v", err, err)
	}
	if setupErr.Code != code {
		t.Fatalf("setup error code = %q, want %q: %v", setupErr.Code, code, err)
	}
}

func requireDarwinSnapshotEqual(
	t *testing.T, got, want fakeDarwinRoutingSnapshot,
) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("routing state changed unexpectedly\ngot:  %#v\nwant: %#v", got, want)
	}
}

func TestValidateDarwinRoutingInputs(t *testing.T) {
	tests := []struct {
		name         string
		proxy        string
		dashboard    string
		caPath       string
		wantProxyURL string
		wantPACURL   string
		wantError    bool
	}{
		{
			name: "defaults", wantProxyURL: "http://127.0.0.1:8400",
			wantPACURL: "http://127.0.0.1:8401/proxy.pac",
		},
		{
			name: "IPv4", proxy: "127.0.0.1:18400", dashboard: "127.0.0.1:18401",
			caPath:       "/Library/Application Support/WCF/ca.pem",
			wantProxyURL: "http://127.0.0.1:18400", wantPACURL: "http://127.0.0.1:18401/proxy.pac",
		},
		{
			name: "localhost", proxy: "localhost:8400", dashboard: "localhost:8401",
			wantProxyURL: "http://localhost:8400", wantPACURL: "http://localhost:8401/proxy.pac",
		},
		{
			name: "IPv6", proxy: "[::1]:8400", dashboard: "[::1]:8401",
			wantProxyURL: "http://[::1]:8400", wantPACURL: "http://[::1]:8401/proxy.pac",
		},
		{name: "blank proxy is not an implicit default", proxy: " ", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "blank dashboard is not an implicit default", proxy: "127.0.0.1:8400", dashboard: "\t", wantError: true},
		{name: "external proxy", proxy: "proxy.example:8400", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "external dashboard", proxy: "127.0.0.1:8400", dashboard: "example.com:8401", wantError: true},
		{name: "proxy missing port", proxy: "127.0.0.1", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "dashboard missing port", proxy: "127.0.0.1:8400", dashboard: "127.0.0.1", wantError: true},
		{name: "proxy zero port", proxy: "127.0.0.1:0", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "proxy signed port", proxy: "127.0.0.1:+8400", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "dashboard high port", proxy: "127.0.0.1:8400", dashboard: "127.0.0.1:65536", wantError: true},
		{name: "proxy credentials", proxy: "user@127.0.0.1:8400", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "proxy path", proxy: "127.0.0.1:8400/path", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "dashboard query", proxy: "127.0.0.1:8400", dashboard: "127.0.0.1:8401?x=1", wantError: true},
		{name: "control character", proxy: "127.0.0.1:8400\n", dashboard: "127.0.0.1:8401", wantError: true},
		{name: "embedded CA control character", proxy: "127.0.0.1:8400", dashboard: "127.0.0.1:8401", caPath: "/var/db/wcf/ca\t.pem", wantError: true},
		{name: "relative CA", proxy: "127.0.0.1:8400", dashboard: "127.0.0.1:8401", caPath: "ca.pem", wantError: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			inputs, err := validateDarwinRoutingInputs(test.proxy, test.dashboard, test.caPath)
			if test.wantError {
				if err == nil {
					t.Fatalf("validateDarwinRoutingInputs(%q, %q, %q) unexpectedly succeeded: %#v",
						test.proxy, test.dashboard, test.caPath, inputs)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if inputs.proxyURL != test.wantProxyURL || inputs.pacURL != test.wantPACURL || inputs.caPath != test.caPath {
				t.Fatalf("validated inputs = %#v, want proxy=%q PAC=%q CA=%q",
					inputs, test.wantProxyURL, test.wantPACURL, test.caPath)
			}
		})
	}
}

func TestSetSystemProxyDarwinConfiguresExactStateAndIsIdempotent(t *testing.T) {
	const (
		proxyAddr     = "127.0.0.1:8400"
		dashboardAddr = "127.0.0.1:8401"
		proxyURL      = "http://127.0.0.1:8400"
		pacURL        = "http://127.0.0.1:8401/proxy.pac"
		caPath        = "/Library/Application Support/WCF/ca.pem"
	)
	host := newFakeDarwinRoutingHost("Wi-Fi", "USB 10/100/1000 LAN")
	host.service(t, "Wi-Fi").pacURL = pacURL
	host.setManual(t, "Wi-Fi", "socks", "corp-proxy.example", "1080", false)
	host.service(t, "USB 10/100/1000 LAN").pacURL = pacURL
	host.service(t, "USB 10/100/1000 LAN").pacOn = true
	host.environment["REQUESTS_CA_BUNDLE"] = caPath
	host.environment["SSL_CERT_FILE"] = caPath
	installDarwinRoutingTestHook(t, host)

	if err := setDarwinFullSystemProxy(proxyAddr, dashboardAddr, caPath); err != nil {
		t.Fatal(err)
	}
	for _, serviceName := range host.serviceOrder {
		service := host.service(t, serviceName)
		if service.pacURL != pacURL || !service.pacOn {
			t.Errorf("%s PAC = (%q, %t), want (%q, true)", serviceName, service.pacURL, service.pacOn, pacURL)
		}
		for kind, manual := range service.manuals {
			if manual.enabled {
				t.Errorf("%s %s manual proxy remains enabled: %#v", serviceName, kind, manual)
			}
		}
	}
	wantEnvironment := map[string]string{
		"HTTP_PROXY": proxyURL, "HTTPS_PROXY": proxyURL,
		"NO_PROXY": darwinTestSignedNoProxy, "NODE_EXTRA_CA_CERTS": caPath,
	}
	if !reflect.DeepEqual(host.environment, wantEnvironment) {
		t.Fatalf("launchd environment = %#v, want %#v", host.environment, wantEnvironment)
	}
	for _, mutation := range host.mutationCommands() {
		if strings.HasPrefix(mutation, "launchctl setenv REQUESTS_CA_BUNDLE ") ||
			strings.HasPrefix(mutation, "launchctl setenv SSL_CERT_FILE ") {
			t.Fatalf("root-only CA bundle was published through a replacement variable: %s", mutation)
		}
	}
	inspectInputs, err := validateDarwinRoutingInputs(proxyAddr, dashboardAddr, caPath)
	if err != nil {
		t.Fatal(err)
	}
	inspectInputs.processProxy = true
	inspectInputs.noProxy = darwinTestSignedNoProxy
	if health := inspectDarwinSystemProxyInputs(inspectInputs); !health.Ready || health.State != routingStateReady {
		t.Fatalf("routing health after setup = %#v, want ready", health)
	}

	mutationsBefore := len(host.mutationCommands())
	if err := setDarwinFullSystemProxy(proxyAddr, dashboardAddr, caPath); err != nil {
		t.Fatalf("idempotent setup failed: %v", err)
	}
	if mutationsAfter := len(host.mutationCommands()); mutationsAfter != mutationsBefore {
		t.Fatalf("idempotent setup issued %d new mutations: %v",
			mutationsAfter-mutationsBefore, host.mutationCommands()[mutationsBefore:])
	}
}

func TestDarwinProcessEnvironmentTracksSignedHostBypassAcrossRoutingModes(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	installDarwinRoutingTestHook(t, host)
	const (
		proxyAddr = "127.0.0.1:8400"
		dashAddr  = "127.0.0.1:8401"
		caPath    = "/var/db/wcf/ca.pem"
	)

	if err := setSystemProxyForPolicy(proxyAddr, dashAddr, caPath,
		systemProxyPolicy{TrafficMode: "ai_only"}); err != nil {
		t.Fatal(err)
	}
	if host.environment["HTTP_PROXY"] != "http://127.0.0.1:8400" ||
		host.environment["HTTPS_PROXY"] != "http://127.0.0.1:8400" ||
		host.environment["NODE_EXTRA_CA_CERTS"] != caPath || host.environment["NO_PROXY"] != "" {
		t.Fatalf("ai_only process transport routing = %#v", host.environment)
	}

	if err := setSystemProxyForPolicy(proxyAddr, dashAddr, caPath,
		systemProxyPolicy{TrafficMode: "all"}); err != nil {
		t.Fatal(err)
	}
	if host.environment["HTTP_PROXY"] != "http://127.0.0.1:8400" ||
		host.environment["HTTPS_PROXY"] != "http://127.0.0.1:8400" ||
		host.environment["NODE_EXTRA_CA_CERTS"] != caPath || host.environment["NO_PROXY"] != "" {
		t.Fatalf("all mode process routing = %#v", host.environment)
	}

	first := systemProxyPolicy{TrafficMode: "all_plus_exclusions", HostExclusions: []clientTrafficExclusion{
		{Type: "host", Value: "old.example"}, {Type: "path", Value: "/pac-only"},
	}}
	if err := setSystemProxyForPolicy(proxyAddr, dashAddr, caPath, first); err != nil {
		t.Fatal(err)
	}
	if got := host.environment["NO_PROXY"]; got != "old.example,.old.example" {
		t.Fatalf("initial signed host bypass = %q", got)
	}
	second := systemProxyPolicy{TrafficMode: "all_plus_exclusions", HostExclusions: []clientTrafficExclusion{
		{Type: "host", Value: "new.example"},
	}}
	if err := setSystemProxyForPolicy(proxyAddr, dashAddr, caPath, second); err != nil {
		t.Fatal(err)
	}
	if got := host.environment["NO_PROXY"]; got != "new.example,.new.example" || strings.Contains(got, "old.example") {
		t.Fatalf("rotated signed host bypass retained stale policy: %q", got)
	}

	if err := setSystemProxyForPolicy(proxyAddr, dashAddr, caPath,
		systemProxyPolicy{TrafficMode: "ai_only"}); err != nil {
		t.Fatal(err)
	}
	if host.environment["HTTP_PROXY"] != "http://127.0.0.1:8400" ||
		host.environment["HTTPS_PROXY"] != "http://127.0.0.1:8400" ||
		host.environment["NODE_EXTRA_CA_CERTS"] != caPath || host.environment["NO_PROXY"] != "" {
		t.Fatalf("all-to-ai_only rotation retained a stale bypass: %#v", host.environment)
	}
}

func TestDarwinExactPreexistingEnvironmentWithoutOwnershipIsForeign(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	host.environment["HTTP_PROXY"] = "http://127.0.0.1:8400"
	host.environment["HTTPS_PROXY"] = "http://127.0.0.1:8400"
	installDarwinRoutingTestHook(t, host)
	before := host.snapshot()
	err := setSystemProxyForPolicy("127.0.0.1:8400", "127.0.0.1:8401", "",
		systemProxyPolicy{TrafficMode: "all"})
	requireDarwinSetupErrorCode(t, err, "foreign_environment_deployment_blocked")
	requireDarwinSnapshotEqual(t, host.snapshot(), before)
}

func TestDarwinPolicyRotationFailureDisablesExactPACAndEnvironment(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	installDarwinRoutingTestHook(t, host)
	caPath := localCACertPath()
	current := systemProxyPolicy{TrafficMode: "all_plus_exclusions", HostExclusions: []clientTrafficExclusion{
		{Type: "host", Value: "old.example"},
	}}
	if err := setSystemProxyForPolicy("127.0.0.1:8400", "127.0.0.1:8401", caPath, current); err != nil {
		t.Fatal(err)
	}
	host.addOutcome("launchctl setenv NO_PROXY new.example,.new.example", fakeDarwinFailAfter)
	cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	proxy := NewProxy(cfg, nil)
	dashboard := &Dashboard{
		cfg: cfg, proxy: proxy,
		routingHooks: &dashboardRoutingHooks{
			supported:    func() bool { return true },
			isTrusted:    func(string) bool { return true },
			cleanupTrust: func() bool { return false },
		},
	}
	next := systemProxyPolicy{TrafficMode: "all_plus_exclusions", HostExclusions: []clientTrafficExclusion{
		{Type: "host", Value: "new.example"},
	}}
	if err := dashboard.reconcileSystemProxyPolicy(next); err == nil {
		t.Fatal("injected policy rotation failure unexpectedly succeeded")
	}
	if host.service(t, "Wi-Fi").pacOn {
		t.Fatal("failed policy rotation left the exact WCF PAC enabled")
	}
	if len(host.environment) != 0 {
		t.Fatalf("failed policy rotation left exact WCF process routing: %#v", host.environment)
	}
	if _, exists, err := loadDarwinRoutingOwnership(); err != nil || exists {
		t.Fatalf("failed policy rotation retained routing ownership: exists=%t err=%v", exists, err)
	}
}

func TestDarwinPolicyRotationKeepsNextPolicyThroughInspectionAndPublication(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	installDarwinRoutingTestHook(t, host)
	const (
		proxyAddr = "127.0.0.1:8400"
		dashAddr  = "127.0.0.1:8401"
	)
	caPath := localCACertPath()

	bundleA := validDesktopPolicyBundle()
	bundleA.TrafficModes = map[string]string{clientTrafficOS(): "all_plus_exclusions"}
	bundleA.TrafficExclusions = map[string][]clientTrafficExclusion{clientTrafficOS(): {
		{Type: "host", Value: "old.example"},
	}}
	resealDesktopPolicyBundle(&bundleA)
	signDesktopTestBundle(&bundleA)
	validatedA, err := validateClientPolicyBundle(bundleA)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &Config{ProxyAddr: proxyAddr, DashboardAddr: dashAddr}
	proxy := NewProxy(cfg, nil)
	enforcer := NewPolicyEnforcer(cfg)
	if err := enforcer.applyPolicyBundleAt(validatedA, time.Unix(1, 0), "test"); err != nil {
		t.Fatal(err)
	}
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	if err := setSystemProxyForPolicy(proxyAddr, dashAddr, caPath, enforcer.SystemProxyPolicy()); err != nil {
		t.Fatalf("install initial routing policy: %v", err)
	}
	if got := host.environment["NO_PROXY"]; got != "old.example,.old.example" {
		t.Fatalf("initial process exclusion = %q", got)
	}

	dashboard := &Dashboard{
		cfg:   cfg,
		proxy: proxy,
		routingHooks: &dashboardRoutingHooks{
			supported:    func() bool { return true },
			isTrusted:    func(string) bool { return true },
			cleanupTrust: func() bool { return false },
		},
	}
	dashboard.bindSystemProxyPolicyReconciler(enforcer)

	bundleB := validDesktopPolicyBundle()
	bundleB.PolicyVersion = "pv_rotation_2"
	bundleB.ApplicationPolicy.Version = bundleB.PolicyVersion + ".apps_0123456789ab"
	bundleB.TrafficModes = map[string]string{clientTrafficOS(): "all_plus_exclusions"}
	bundleB.TrafficExclusions = map[string][]clientTrafficExclusion{clientTrafficOS(): {
		{Type: "host", Value: "new.example"},
	}}
	resealDesktopPolicyBundle(&bundleB)
	signDesktopTestBundle(&bundleB)
	validatedB, err := validateClientPolicyBundle(bundleB)
	if err != nil {
		t.Fatal(err)
	}
	if err := enforcer.applyPolicyBundleAt(validatedB, time.Unix(2, 0), "test"); err != nil {
		t.Fatalf("rotate signed routing policy: %v", err)
	}

	published := enforcer.SystemProxyPolicy()
	if published.TrafficMode != "all_plus_exclusions" || len(published.HostExclusions) != 1 ||
		published.HostExclusions[0].Value != "new.example" {
		t.Fatalf("new policy was not published after routing reconciliation: %+v", published)
	}
	if got := host.environment["NO_PROXY"]; got != "new.example,.new.example" ||
		strings.Contains(got, "old.example") {
		t.Fatalf("process routing did not rotate atomically: %q", got)
	}
	if !host.service(t, "Wi-Fi").pacOn {
		t.Fatal("successful exclusion rotation disabled the exact WCF PAC")
	}
	if health := inspectSystemProxyForPolicy(proxyAddr, dashAddr, published); !health.Ready {
		t.Fatalf("published policy routing is not ready: %+v", health)
	}
	if pending := dashboard.systemProxyPolicySnapshot(); pending.TrafficMode != published.TrafficMode ||
		len(pending.HostExclusions) != 1 || pending.HostExclusions[0].Value != "new.example" {
		t.Fatalf("dashboard did not resolve the newly published policy after reconciliation: %+v", pending)
	}
}

func TestSetSystemProxyDarwinRefusesForeignPACWithoutMutation(t *testing.T) {
	for _, pacURL := range []string{
		"https://config.example/corporate.pac",
		"http://127.0.0.1:7399/proxy.pac",
		"http://localhost:9401/proxy.pac",
	} {
		for _, enabled := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s_enabled_%t", strings.ReplaceAll(pacURL, "/", "_"), enabled), func(t *testing.T) {
				host := newFakeDarwinRoutingHost("Wi-Fi")
				host.service(t, "Wi-Fi").pacURL = pacURL
				host.service(t, "Wi-Fi").pacOn = enabled
				installDarwinRoutingTestHook(t, host)
				before := host.snapshot()

				err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
				requireDarwinSetupErrorCode(t, err, "foreign_pac_deployment_blocked")
				requireDarwinSnapshotEqual(t, host.snapshot(), before)
				if mutations := host.mutationCommands(); len(mutations) != 0 {
					t.Fatalf("foreign PAC preflight issued mutations: %v", mutations)
				}
			})
		}
	}
}

func TestSetSystemProxyDarwinRefusesEveryEnabledForeignManualProxy(t *testing.T) {
	for _, kind := range darwinManualProxyKinds {
		kind := kind
		for _, endpoint := range []struct{ host, port string }{
			{host: "proxy.corp.example", port: "3128"},
			{host: "127.0.0.1", port: "8400"},
		} {
			endpoint := endpoint
			t.Run(kind.name+"_"+endpoint.host+"_"+endpoint.port, func(t *testing.T) {
				host := newFakeDarwinRoutingHost("Wi-Fi")
				host.setManual(t, "Wi-Fi", kind.name, endpoint.host, endpoint.port, true)
				installDarwinRoutingTestHook(t, host)
				before := host.snapshot()

				err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
				requireDarwinSetupErrorCode(t, err, "foreign_manual_proxy_deployment_blocked")
				requireDarwinSnapshotEqual(t, host.snapshot(), before)
				if mutations := host.mutationCommands(); len(mutations) != 0 {
					t.Fatalf("foreign %s proxy preflight issued mutations: %v", kind.name, mutations)
				}
			})
		}
	}
}

func TestSetSystemProxyDarwinPreservesInactiveForeignManualValues(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	host.setManual(t, "Wi-Fi", "http", "historic.example", "8080", false)
	host.setManual(t, "Wi-Fi", "https", "historic.example", "8443", false)
	host.setManual(t, "Wi-Fi", "socks", "historic.example", "1080", false)
	installDarwinRoutingTestHook(t, host)

	if err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem"); err != nil {
		t.Fatal(err)
	}
	for kind, wantPort := range map[string]string{"http": "8080", "https": "8443", "socks": "1080"} {
		manual := host.service(t, "Wi-Fi").manuals[kind]
		if manual.host != "historic.example" || manual.port != wantPort || manual.enabled {
			t.Fatalf("inactive %s proxy changed: %#v", kind, manual)
		}
	}
}

func TestSetSystemProxyDarwinRefusesEveryForeignEnvironmentValue(t *testing.T) {
	for _, name := range darwinEnvironmentNames {
		name := name
		t.Run(name, func(t *testing.T) {
			host := newFakeDarwinRoutingHost("Wi-Fi")
			host.environment[name] = "foreign-value"
			installDarwinRoutingTestHook(t, host)
			before := host.snapshot()

			err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
			requireDarwinSetupErrorCode(t, err, "foreign_environment_deployment_blocked")
			requireDarwinSnapshotEqual(t, host.snapshot(), before)
			if mutations := host.mutationCommands(); len(mutations) != 0 {
				t.Fatalf("foreign %s preflight issued mutations: %v", name, mutations)
			}
		})
	}
}

func newDarwinLegacyMigrationHost(t *testing.T) *fakeDarwinRoutingHost {
	t.Helper()
	const caPath = "/var/db/wcf/ca.pem"
	host := newFakeDarwinRoutingHost("Wi-Fi")
	host.environment["REQUESTS_CA_BUNDLE"] = caPath
	host.environment["SSL_CERT_FILE"] = caPath
	return host
}

func TestSetSystemProxyDarwinRollsBackEveryMutationFailure(t *testing.T) {
	tests := []struct {
		name            string
		match           string
		prepare         func(*testing.T, *fakeDarwinRoutingHost)
		wantInertPACURL bool
	}{
		{name: "HTTP environment", match: "launchctl setenv HTTP_PROXY http://127.0.0.1:8400"},
		{name: "HTTPS environment", match: "launchctl setenv HTTPS_PROXY http://127.0.0.1:8400"},
		{name: "signed host bypass", match: "launchctl setenv NO_PROXY " + darwinTestSignedNoProxy},
		{name: "Node CA environment", match: "launchctl setenv NODE_EXTRA_CA_CERTS /var/db/wcf/ca.pem"},
		{name: "legacy Requests CA environment", match: "launchctl unsetenv REQUESTS_CA_BUNDLE"},
		{name: "legacy SSL CA environment", match: "launchctl unsetenv SSL_CERT_FILE"},
		{
			name: "PAC URL from pristine state", match: "networksetup -setautoproxyurl Wi-Fi http://127.0.0.1:8401/proxy.pac",
			wantInertPACURL: true,
		},
		{
			name: "PAC state", match: "networksetup -setautoproxystate Wi-Fi on",
			prepare: func(t *testing.T, host *fakeDarwinRoutingHost) {
				host.service(t, "Wi-Fi").pacURL = "http://127.0.0.1:8401/proxy.pac"
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := newDarwinLegacyMigrationHost(t)
			if test.prepare != nil {
				test.prepare(t, host)
			}
			host.addOutcome(test.match, fakeDarwinFailAfter)
			installDarwinRoutingTestHook(t, host)
			before := host.snapshot()

			err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
			if err == nil {
				t.Fatal("setup unexpectedly succeeded")
			}
			if !errors.Is(err, errFakeDarwinCommandAfter) {
				t.Fatalf("setup did not surface injected command failure: %v", err)
			}
			want := before
			if test.wantInertPACURL {
				service := want.services["Wi-Fi"]
				service.pacURL = "http://127.0.0.1:8401/proxy.pac"
				service.pacOn = false
				want.services["Wi-Fi"] = service
			}
			requireDarwinSnapshotEqual(t, host.snapshot(), want)
		})
	}
}

func TestSetSystemProxyDarwinSurfacesRollbackFailure(t *testing.T) {
	host := newDarwinLegacyMigrationHost(t)
	host.addOutcome(
		"launchctl setenv HTTPS_PROXY http://127.0.0.1:8400",
		fakeDarwinFailAfter,
	)
	host.addOutcome("launchctl unsetenv HTTP_PROXY", fakeDarwinFailBefore)
	installDarwinRoutingTestHook(t, host)

	err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
	if err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("setup error did not surface rollback failure: %v", err)
	}
	if got := host.environment["HTTP_PROXY"]; got != "http://127.0.0.1:8400" {
		t.Fatalf("expected failed rollback evidence to remain, HTTP_PROXY = %q", got)
	}
}

func TestSetSystemProxyDarwinVerifiesSuccessfulCommandsMutatedState(t *testing.T) {
	tests := []struct {
		name    string
		match   string
		prepare func(*testing.T, *fakeDarwinRoutingHost)
	}{
		{name: "HTTP environment", match: "launchctl setenv HTTP_PROXY http://127.0.0.1:8400"},
		{name: "signed host bypass", match: "launchctl setenv NO_PROXY " + darwinTestSignedNoProxy},
		{name: "PAC URL", match: "networksetup -setautoproxyurl Wi-Fi http://127.0.0.1:8401/proxy.pac"},
		{
			name: "PAC state", match: "networksetup -setautoproxystate Wi-Fi on",
			prepare: func(t *testing.T, host *fakeDarwinRoutingHost) {
				host.service(t, "Wi-Fi").pacURL = "http://127.0.0.1:8401/proxy.pac"
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := newDarwinLegacyMigrationHost(t)
			if test.prepare != nil {
				test.prepare(t, host)
			}
			host.addOutcome(test.match, fakeDarwinIgnoreMutation)
			installDarwinRoutingTestHook(t, host)
			before := host.snapshot()

			err := setDarwinFullSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
			requireDarwinSetupErrorCode(t, err, "routing_configuration_failed")
			requireDarwinSnapshotEqual(t, host.snapshot(), before)
		})
	}
}

func TestClearSystemProxyDarwinRemovesOnlyExactOwnedState(t *testing.T) {
	const (
		proxyAddr     = "127.0.0.1:8400"
		dashboardAddr = "127.0.0.1:8401"
		proxyURL      = "http://127.0.0.1:8400"
		pacURL        = "http://127.0.0.1:8401/proxy.pac"
		caPath        = "/var/db/wcf/ca.pem"
	)
	host := newFakeDarwinRoutingHost("Wi-Fi", "USB LAN", "Ethernet", "Corporate VPN")
	host.service(t, "Wi-Fi").pacURL = pacURL
	host.service(t, "Wi-Fi").pacOn = true
	host.setManual(t, "Wi-Fi", "http", "127.0.0.1", "8400", true)
	host.service(t, "USB LAN").pacURL = "HTTP://127.0.0.1:8401/proxy.pac"
	host.setManual(t, "USB LAN", "https", "127.0.0.1", "8400", true)
	host.service(t, "Ethernet").pacURL = "http://127.0.0.1:9401/proxy.pac"
	host.service(t, "Ethernet").pacOn = true
	host.service(t, "Corporate VPN").pacURL = "https://corp.example/proxy.pac"
	host.service(t, "Corporate VPN").pacOn = true
	host.setManual(t, "Corporate VPN", "socks", "socks.corp.example", "1080", true)
	host.environment["HTTP_PROXY"] = proxyURL
	host.environment["HTTPS_PROXY"] = "HTTP://127.0.0.1:8400"
	host.environment["NO_PROXY"] = darwinTestSignedNoProxy
	host.environment["NODE_EXTRA_CA_CERTS"] = caPath
	host.environment["REQUESTS_CA_BUNDLE"] = caPath
	host.environment["SSL_CERT_FILE"] = caPath
	host.environment["http_proxy"] = "http://foreign.example:3128"
	host.environment["CURL_CA_BUNDLE"] = "/etc/corporate-ca.pem"
	installDarwinRoutingTestHook(t, host)
	persistDarwinTestRoutingOwnership(t, proxyAddr, dashboardAddr, caPath)

	if err := clearSystemProxy(proxyAddr, dashboardAddr, caPath); err != nil {
		t.Fatal(err)
	}
	for serviceName, wantPACURL := range map[string]string{
		"Wi-Fi": pacURL, "USB LAN": "HTTP://127.0.0.1:8401/proxy.pac",
	} {
		service := host.service(t, serviceName)
		if service.pacURL != wantPACURL || service.pacOn {
			t.Errorf("owned PAC cleanup on %s = (%q, %t), want retained inert URL %q",
				serviceName, service.pacURL, service.pacOn, wantPACURL)
		}
	}
	if !host.service(t, "Wi-Fi").manuals["http"].enabled ||
		!host.service(t, "USB LAN").manuals["https"].enabled {
		t.Error("cleanup changed ambiguous loopback manual proxy state")
	}
	if ethernet := host.service(t, "Ethernet"); ethernet.pacURL != "http://127.0.0.1:9401/proxy.pac" || !ethernet.pacOn {
		t.Fatalf("other WCF dashboard PAC changed: %#v", ethernet)
	}
	if corporate := host.service(t, "Corporate VPN"); corporate.pacURL != "https://corp.example/proxy.pac" ||
		!corporate.pacOn || !corporate.manuals["socks"].enabled {
		t.Fatalf("foreign corporate routing changed: %#v", corporate)
	}
	wantEnvironment := map[string]string{
		"http_proxy":     "http://foreign.example:3128",
		"CURL_CA_BUNDLE": "/etc/corporate-ca.pem",
	}
	if !reflect.DeepEqual(host.environment, wantEnvironment) {
		t.Fatalf("environment after exact cleanup = %#v, want %#v", host.environment, wantEnvironment)
	}
}

func TestClearSystemProxyDarwinDefaultsStillUseExactDashboardOwnership(t *testing.T) {
	host := newFakeDarwinRoutingHost("Default", "Other WCF")
	host.service(t, "Default").pacURL = "http://127.0.0.1:8401/proxy.pac"
	host.service(t, "Default").pacOn = true
	host.service(t, "Other WCF").pacURL = "http://127.0.0.1:9401/proxy.pac"
	host.service(t, "Other WCF").pacOn = true
	installDarwinRoutingTestHook(t, host)

	if err := clearSystemProxy("", "", ""); err != nil {
		t.Fatal(err)
	}
	if service := host.service(t, "Default"); service.pacURL != "http://127.0.0.1:8401/proxy.pac" || service.pacOn {
		t.Fatalf("default dashboard PAC was not made inert: %#v", service)
	}
	if service := host.service(t, "Other WCF"); service.pacURL != "http://127.0.0.1:9401/proxy.pac" || !service.pacOn {
		t.Fatalf("cleanup with default addresses changed another dashboard: %#v", service)
	}
}

func TestClearSystemProxyDarwinReturnsMutationErrorEvenWhenCommandChangedState(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	host.environment["HTTP_PROXY"] = "http://127.0.0.1:8400"
	host.addOutcome("launchctl unsetenv HTTP_PROXY", fakeDarwinFailAfter)
	installDarwinRoutingTestHook(t, host)
	persistDarwinTestRoutingOwnership(t, "127.0.0.1:8400", "127.0.0.1:8401", "")

	err := clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "")
	if err == nil || !errors.Is(err, errFakeDarwinCommandAfter) {
		t.Fatalf("cleanup did not return a mutating command failure: %v", err)
	}
	if host.environment["HTTP_PROXY"] != "" {
		t.Fatalf("fake command should have removed HTTP_PROXY before failing: %#v", host.environment)
	}
}

func TestClearSystemProxyDarwinReturnsPACDisableErrorAfterMutation(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	host.service(t, "Wi-Fi").pacURL = "http://127.0.0.1:8401/proxy.pac"
	host.service(t, "Wi-Fi").pacOn = true
	host.addOutcome("networksetup -setautoproxystate Wi-Fi off", fakeDarwinFailAfter)
	installDarwinRoutingTestHook(t, host)

	err := clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "")
	if err == nil || !errors.Is(err, errFakeDarwinCommandAfter) {
		t.Fatalf("cleanup did not return the PAC disable failure: %v", err)
	}
	service := host.service(t, "Wi-Fi")
	if service.pacOn || service.pacURL != "http://127.0.0.1:8401/proxy.pac" {
		t.Fatalf("PAC disable command did not leave the supported inert state: %#v", service)
	}
}

func TestClearSystemProxyDarwinVerifiesOwnedResidue(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, *fakeDarwinRoutingHost)
		match string
	}{
		{
			name: "PAC state",
			setup: func(t *testing.T, host *fakeDarwinRoutingHost) {
				host.service(t, "Wi-Fi").pacURL = "HTTP://127.0.0.1:8401/proxy.pac"
				host.service(t, "Wi-Fi").pacOn = true
			},
			match: "networksetup -setautoproxystate Wi-Fi off",
		},
		{
			name: "environment",
			setup: func(_ *testing.T, host *fakeDarwinRoutingHost) {
				host.environment["HTTP_PROXY"] = "http://127.0.0.1:8400"
			},
			match: "launchctl unsetenv HTTP_PROXY",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := newFakeDarwinRoutingHost("Wi-Fi")
			test.setup(t, host)
			host.addOutcome(test.match, fakeDarwinIgnoreMutation)
			installDarwinRoutingTestHook(t, host)
			persistDarwinTestRoutingOwnership(t, "127.0.0.1:8400", "127.0.0.1:8401", "")

			err := clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "")
			requireDarwinSetupErrorCode(t, err, "routing_cleanup_required")
		})
	}
}

func TestDarwinSystemProxyHealthNeverReportsConflictedRoutingReady(t *testing.T) {
	inputs, err := validateDarwinRoutingInputs(
		"127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem",
	)
	if err != nil {
		t.Fatal(err)
	}
	inputs.processProxy = true
	inputs.noProxy, err = darwinNoProxyForPolicy(darwinTestFullRoutingPolicy())
	if err != nil {
		t.Fatal(err)
	}
	readyEnvironment := darwinDesiredEnvironment(inputs)
	readyIdentity := darwinEnvironmentIdentity(inputs)
	ownership := &darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema, OwnerUID: os.Getuid(),
		Phase: darwinRoutingOwnershipActive,
		Owned: []darwinRoutingEnvironmentIdentity{readyIdentity}, Desired: readyIdentity,
	}
	readyService := func() darwinNetworkServiceState {
		return darwinNetworkServiceState{
			name: "Wi-Fi", pac: darwinPACState{url: inputs.pacURL, enabled: true},
		}
	}
	manual := func(kindName, host, port string, enabled bool) darwinManualProxyState {
		t.Helper()
		for _, kind := range darwinManualProxyKinds {
			if kind.name == kindName {
				return darwinManualProxyState{kind: kind, host: host, port: port, enabled: enabled}
			}
		}
		t.Fatalf("unknown manual kind %q", kindName)
		return darwinManualProxyState{}
	}
	cloneEnvironment := func(source map[string]string) map[string]string {
		clone := make(map[string]string, len(source))
		for name, value := range source {
			clone[name] = value
		}
		return clone
	}

	tests := []struct {
		name      string
		state     darwinRoutingState
		wantState routingCoverageState
		wantCode  string
		wantReady bool
	}{
		{
			name:      "exact PAC and environment",
			state:     darwinRoutingState{services: []darwinNetworkServiceState{readyService()}, environment: cloneEnvironment(readyEnvironment)},
			wantState: routingStateReady, wantCode: "routing_ready", wantReady: true,
		},
		{
			name: "foreign HTTP manual proxy",
			state: func() darwinRoutingState {
				service := readyService()
				service.manuals = []darwinManualProxyState{manual("http", "corp.example", "3128", true)}
				return darwinRoutingState{services: []darwinNetworkServiceState{service}, environment: cloneEnvironment(readyEnvironment)}
			}(),
			wantState: routingStatePartial, wantCode: "foreign_routing_configuration_partial_coverage",
		},
		{
			name: "ambiguous loopback manual proxy",
			state: func() darwinRoutingState {
				service := readyService()
				service.manuals = []darwinManualProxyState{manual("https", "127.0.0.1", "8400", true)}
				return darwinRoutingState{services: []darwinNetworkServiceState{service}, environment: cloneEnvironment(readyEnvironment)}
			}(),
			wantState: routingStatePartial, wantCode: "foreign_routing_configuration_partial_coverage",
		},
		{
			name: "foreign launchd environment",
			state: func() darwinRoutingState {
				environment := cloneEnvironment(readyEnvironment)
				environment["ALL_PROXY"] = "socks5://corp.example:1080"
				return darwinRoutingState{services: []darwinNetworkServiceState{readyService()}, environment: environment}
			}(),
			wantState: routingStatePartial, wantCode: "foreign_routing_configuration_partial_coverage",
		},
		{
			name: "foreign PAC only",
			state: darwinRoutingState{
				services: []darwinNetworkServiceState{{
					name: "Wi-Fi", pac: darwinPACState{url: "https://corp.example/pac", enabled: true},
				}},
				environment: map[string]string{},
			},
			wantState: routingStateDeploymentBlocked, wantCode: "foreign_pac_deployment_blocked",
		},
		{
			name: "disabled foreign PAC still occupies the PAC slot",
			state: darwinRoutingState{
				services: []darwinNetworkServiceState{{
					name: "Wi-Fi", pac: darwinPACState{url: "https://corp.example/pac"},
				}},
				environment: map[string]string{},
			},
			wantState: routingStateDeploymentBlocked, wantCode: "foreign_pac_deployment_blocked",
		},
		{
			name: "different loopback dashboard PAC is foreign",
			state: darwinRoutingState{
				services: []darwinNetworkServiceState{{
					name: "Wi-Fi", pac: darwinPACState{url: "http://127.0.0.1:9401/proxy.pac", enabled: true},
				}},
				environment: map[string]string{},
			},
			wantState: routingStateDeploymentBlocked, wantCode: "foreign_pac_deployment_blocked",
		},
		{
			name: "missing Node CA support",
			state: func() darwinRoutingState {
				environment := cloneEnvironment(readyEnvironment)
				delete(environment, "NODE_EXTRA_CA_CERTS")
				return darwinRoutingState{services: []darwinNetworkServiceState{readyService()}, environment: environment}
			}(),
			wantState: routingStatePartial, wantCode: "routing_partial_coverage",
		},
		{
			name: "disabled foreign manual fields are inert",
			state: func() darwinRoutingState {
				service := readyService()
				service.manuals = []darwinManualProxyState{manual("socks", "historic.example", "1080", false)}
				return darwinRoutingState{services: []darwinNetworkServiceState{service}, environment: cloneEnvironment(readyEnvironment)}
			}(),
			wantState: routingStateReady, wantCode: "routing_ready", wantReady: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			health := darwinSystemProxyHealth(test.state, inputs, ownership)
			if health.State != test.wantState || health.Code != test.wantCode || health.Ready != test.wantReady {
				t.Fatalf("health = %#v, want state=%s code=%q ready=%t",
					health, test.wantState, test.wantCode, test.wantReady)
			}
			if !test.wantReady && health.Ready {
				t.Fatalf("conflicted routing was reported ready: %#v", health)
			}
		})
	}
}

func TestInspectDarwinSystemProxyFailsClosedOnMalformedNativeState(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	previous := darwinRoutingRunCommand
	darwinRoutingRunCommand = func(name string, args ...string) (string, error) {
		if filepath.Base(name) == filepath.Base(darwinNetworkSetupCommand) && len(args) > 0 && args[0] == "-getautoproxyurl" {
			return "URL: http://127.0.0.1:8401/proxy.pac\nEnabled: Maybe\n", nil
		}
		return host.run(name, args...)
	}
	t.Cleanup(func() { darwinRoutingRunCommand = previous })

	health := inspectDarwinSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/var/db/wcf/ca.pem")
	if health.State != routingStateError || health.Code != "routing_inspection_failed" || health.Ready {
		t.Fatalf("malformed native state health = %#v, want inspection error", health)
	}
}

func TestDarwinNativeOutputParsersFailClosed(t *testing.T) {
	tests := []struct {
		name   string
		output string
		call   func() error
	}{
		{
			name: "no services", output: "An asterisk (*) denotes disabled services.\n",
			call: func() error { _, err := activeNetworkServices(); return err },
		},
		{
			name: "duplicate service", output: "Wi-Fi\nWi-Fi\n",
			call: func() error { _, err := activeNetworkServices(); return err },
		},
		{
			name: "PAC missing enabled", output: "URL: http://127.0.0.1:8401/proxy.pac\n",
			call: func() error { _, err := getDarwinAutoProxyURL("Wi-Fi"); return err },
		},
		{
			name: "PAC duplicate URL", output: "URL: one\nURL: two\nEnabled: Yes\n",
			call: func() error { _, err := getDarwinAutoProxyURL("Wi-Fi"); return err },
		},
		{
			name: "PAC invalid state", output: "URL: (null)\nEnabled: Maybe\n",
			call: func() error { _, err := getDarwinAutoProxyURL("Wi-Fi"); return err },
		},
		{
			name: "PAC enabled without URL", output: "URL: (null)\nEnabled: Yes\n",
			call: func() error { _, err := getDarwinAutoProxyURL("Wi-Fi"); return err },
		},
		{
			name: "manual missing server", output: "Enabled: No\nPort: 0\n",
			call: func() error { _, err := getDarwinManualProxy("Wi-Fi", darwinManualProxyKinds[0]); return err },
		},
		{
			name: "manual duplicate enabled", output: "Enabled: No\nEnabled: Yes\nServer: proxy\nPort: 80\n",
			call: func() error { _, err := getDarwinManualProxy("Wi-Fi", darwinManualProxyKinds[0]); return err },
		},
		{
			name: "manual duplicate server", output: "Enabled: Yes\nServer: one\nServer: two\nPort: 80\n",
			call: func() error { _, err := getDarwinManualProxy("Wi-Fi", darwinManualProxyKinds[0]); return err },
		},
		{
			name: "manual duplicate port", output: "Enabled: Yes\nServer: proxy\nPort: 80\nPort: 81\n",
			call: func() error { _, err := getDarwinManualProxy("Wi-Fi", darwinManualProxyKinds[0]); return err },
		},
		{
			name: "manual invalid enabled port", output: "Enabled: Yes\nServer: proxy\nPort: 0\n",
			call: func() error { _, err := getDarwinManualProxy("Wi-Fi", darwinManualProxyKinds[0]); return err },
		},
		{
			name: "launchd multiline value", output: "one\ntwo\n",
			call: func() error { _, err := getDarwinEnvironment("HTTP_PROXY"); return err },
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			previous := darwinRoutingRunCommand
			darwinRoutingRunCommand = func(string, ...string) (string, error) { return test.output, nil }
			t.Cleanup(func() { darwinRoutingRunCommand = previous })
			if err := test.call(); err == nil {
				t.Fatalf("malformed output was accepted: %q", test.output)
			}
		})
	}
}

func TestRunDarwinRoutingCommandBoundsDeadlineAndOutput(t *testing.T) {
	previousTimeout := darwinRoutingCommandTimeout
	darwinRoutingCommandTimeout = 25 * time.Millisecond
	t.Cleanup(func() { darwinRoutingCommandTimeout = previousTimeout })
	if _, err := runDarwinRoutingCommand("/bin/sleep", "2"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("unbounded routing command deadline: %v", err)
	}

	darwinRoutingCommandTimeout = 2 * time.Second
	if _, err := runDarwinRoutingCommand("/bin/dd", "if=/dev/zero", "bs=131073", "count=1"); err == nil ||
		!strings.Contains(err.Error(), "bounded output") {
		t.Fatalf("unbounded routing command output: %v", err)
	}
}

func TestDarwinRoutingMutationsAreSerialized(t *testing.T) {
	host := newFakeDarwinRoutingHost("Wi-Fi")
	t.Setenv("HOME", t.TempDir())
	previous := darwinRoutingRunCommand
	previousDirectPAC := darwinRoutingDirectPACForTests
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})
	var commandCalls atomic.Int32
	darwinRoutingRunCommand = func(name string, args ...string) (string, error) {
		if commandCalls.Add(1) == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		return host.run(name, args...)
	}
	darwinRoutingDirectPACForTests = true
	t.Cleanup(func() {
		darwinRoutingRunCommand = previous
		darwinRoutingDirectPACForTests = previousDirectPAC
	})

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "")
	}()
	select {
	case <-firstEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("first routing operation did not reach the command seam")
	}

	secondStarted := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		close(secondStarted)
		secondDone <- clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "")
	}()
	<-secondStarted
	time.Sleep(25 * time.Millisecond)
	if calls := commandCalls.Load(); calls != 1 {
		t.Fatalf("second routing operation entered native commands while the first held the mutex; calls=%d", calls)
	}
	close(releaseFirst)
	if err := <-firstDone; err != nil {
		t.Fatalf("first serialized operation failed: %v", err)
	}
	if err := <-secondDone; err != nil {
		t.Fatalf("second serialized operation failed: %v", err)
	}
}
