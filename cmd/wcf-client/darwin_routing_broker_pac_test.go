//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	darwinRoutingBrokerTestSetID      = "11111111-1111-1111-1111-111111111111"
	darwinRoutingBrokerTestWiFiID     = "22222222-2222-2222-2222-222222222222"
	darwinRoutingBrokerTestEthernetID = "33333333-3333-3333-3333-333333333333"
	darwinRoutingBrokerTestInactiveID = "44444444-4444-4444-4444-444444444444"
)

type darwinRoutingBrokerFakeCommand struct {
	command string
	args    []string
	stdin   string
}

type darwinRoutingBrokerFakePACRunner struct {
	preferences          map[string]any
	calls                []darwinRoutingBrokerFakeCommand
	mutationCount        int
	failMutation         int
	failInspect          bool
	forbidNativeCalls    bool
	afterMutation        func(*darwinRoutingBrokerFakePACRunner, int)
	beforeAtomicMutation func(*darwinRoutingBrokerFakePACRunner, int)
}

func (runner *darwinRoutingBrokerFakePACRunner) Run(_ context.Context, command string, arguments []string,
	standardInput []byte,
) ([]byte, error) {
	runner.calls = append(runner.calls, darwinRoutingBrokerFakeCommand{
		command: command, args: append([]string(nil), arguments...), stdin: string(standardInput),
	})
	switch command {
	case darwinRoutingBrokerPlutilCommand:
		if runner.failInspect {
			return nil, errors.New("injected inspect failure")
		}
		if len(arguments) != 5 || arguments[0] != "-convert" || arguments[1] != "json" ||
			arguments[2] != "-o" || arguments[3] != "-" {
			return nil, errors.New("unexpected plutil arguments")
		}
		return json.Marshal(runner.preferences)
	case darwinRoutingBrokerMutatorCommand:
		if runner.forbidNativeCalls {
			return nil, errors.New("native mutation forbidden")
		}
		if len(arguments) != 0 || len(standardInput) == 0 {
			return nil, errors.New("unexpected atomic mutator invocation")
		}
		runner.mutationCount++
		if runner.failMutation == runner.mutationCount {
			return nil, errors.New("injected mutation failure")
		}
		if runner.beforeAtomicMutation != nil {
			runner.beforeAtomicMutation(runner, runner.mutationCount)
		}
		var request darwinRoutingBrokerMutationRequest
		if err := json.Unmarshal(standardInput, &request); err != nil {
			return nil, err
		}
		if err := validateDarwinRoutingBrokerMutationRequest(request); err != nil {
			return nil, err
		}
		current, err := parseDarwinRoutingBrokerPreferences(runner.preferences)
		if err != nil {
			return nil, err
		}
		if !darwinRoutingBrokerMutationExpectationMatches(current, request.ExpectedServices) {
			return nil, errors.New("atomic mutator compare failed")
		}
		service, err := runner.serviceByID(request.TargetServiceID)
		if err != nil {
			return nil, err
		}
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		if proxies == nil {
			proxies = make(map[string]any)
			service["Proxies"] = proxies
		}
		if request.Desired.URLPresent {
			proxies["ProxyAutoConfigURLString"] = request.Desired.URL
		} else {
			delete(proxies, "ProxyAutoConfigURLString")
		}
		if request.Desired.EnablePresent {
			value := json.Number("0")
			if request.Desired.Enabled {
				value = json.Number("1")
			}
			proxies["ProxyAutoConfigEnable"] = value
		} else {
			delete(proxies, "ProxyAutoConfigEnable")
		}
		if runner.afterMutation != nil {
			runner.afterMutation(runner, runner.mutationCount)
		}
		return nil, nil
	case darwinNetworkSetupCommand:
		if runner.forbidNativeCalls {
			return nil, errors.New("native mutation forbidden")
		}
		runner.mutationCount++
		if runner.failMutation == runner.mutationCount {
			return nil, errors.New("injected mutation failure")
		}
		if len(arguments) != 3 {
			return nil, errors.New("unexpected networksetup argument count")
		}
		service, err := runner.serviceByName(arguments[1])
		if err != nil {
			return nil, err
		}
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		if proxies == nil {
			proxies = make(map[string]any)
			service["Proxies"] = proxies
		}
		switch arguments[0] {
		case "-setautoproxyurl":
			proxies["ProxyAutoConfigURLString"] = arguments[2]
			proxies["ProxyAutoConfigEnable"] = json.Number("1")
		case "-setautoproxystate":
			if arguments[2] != "on" && arguments[2] != "off" {
				return nil, errors.New("invalid fake PAC state")
			}
			value := json.Number("0")
			if arguments[2] == "on" {
				value = json.Number("1")
			}
			proxies["ProxyAutoConfigEnable"] = value
		default:
			return nil, errors.New("non-PAC networksetup operation attempted")
		}
		if runner.afterMutation != nil {
			runner.afterMutation(runner, runner.mutationCount)
		}
		return nil, nil
	case darwinRoutingBrokerScutilCommand:
		if runner.forbidNativeCalls {
			return nil, errors.New("native mutation forbidden")
		}
		runner.mutationCount++
		if runner.failMutation == runner.mutationCount {
			return nil, errors.New("injected mutation failure")
		}
		if len(arguments) != 1 || arguments[0] != "--prefs" {
			return nil, errors.New("unexpected scutil arguments")
		}
		if err := runner.applyScutilInput(string(standardInput)); err != nil {
			return nil, err
		}
		if runner.afterMutation != nil {
			runner.afterMutation(runner, runner.mutationCount)
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unexpected command %q", command)
	}
}

func darwinRoutingBrokerMutationExpectationMatches(current []darwinRoutingBrokerObservedService,
	expected []darwinRoutingBrokerMutationService,
) bool {
	if len(current) != len(expected) {
		return false
	}
	for index, service := range current {
		want := expected[index]
		if service.id != want.ServiceID || service.name != want.ServiceName ||
			service.urlPresent != want.URLPresent || service.url != want.URL ||
			service.enablePresent != want.EnablePresent || service.enabled != want.Enabled ||
			service.manualEnabled != want.ManualEnabled {
			return false
		}
	}
	return true
}

func (runner *darwinRoutingBrokerFakePACRunner) serviceByName(name string) (map[string]any, error) {
	services, _ := darwinRoutingBrokerJSONObject(runner.preferences["NetworkServices"])
	for _, rawService := range services {
		service, _ := darwinRoutingBrokerJSONObject(rawService)
		candidate, _ := darwinRoutingBrokerJSONString(service["UserDefinedName"])
		if candidate == name {
			return service, nil
		}
	}
	return nil, errors.New("fake service is missing")
}

func (runner *darwinRoutingBrokerFakePACRunner) serviceByID(serviceID string) (map[string]any, error) {
	services, _ := darwinRoutingBrokerJSONObject(runner.preferences["NetworkServices"])
	service, ok := darwinRoutingBrokerJSONObject(services[serviceID])
	if !ok {
		return nil, errors.New("fake service identifier is missing")
	}
	return service, nil
}

func (runner *darwinRoutingBrokerFakePACRunner) applyScutilInput(input string) error {
	lines := strings.Split(strings.TrimSuffix(input, "\n"), "\n")
	if len(lines) < 6 || !strings.HasPrefix(lines[0], "get /NetworkServices/") {
		return errors.New("scutil transaction is not bounded")
	}
	path := strings.TrimPrefix(lines[0], "get ")
	parts := strings.Split(path, "/")
	if len(parts) != 4 || parts[1] != "NetworkServices" || parts[3] != "Proxies" ||
		!darwinRoutingBrokerServiceIDPattern.MatchString(parts[2]) {
		return errors.New("scutil preference path is invalid")
	}
	if lines[len(lines)-4] != "set "+path || lines[len(lines)-3] != "commit" ||
		lines[len(lines)-2] != "apply" || lines[len(lines)-1] != "quit" {
		return errors.New("scutil transaction tail is invalid")
	}
	service, err := runner.serviceByID(parts[2])
	if err != nil {
		return err
	}
	proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
	for _, line := range lines[1 : len(lines)-4] {
		key := strings.TrimPrefix(line, "d.remove ")
		if line != "d.remove "+key || (key != "ProxyAutoConfigURLString" && key != "ProxyAutoConfigEnable") {
			return errors.New("scutil attempted a non-PAC removal")
		}
		delete(proxies, key)
	}
	return nil
}

func darwinRoutingBrokerFakePreferences() map[string]any {
	links := map[string]any{
		darwinRoutingBrokerTestWiFiID: map[string]any{
			"__LINK__": "/NetworkServices/" + darwinRoutingBrokerTestWiFiID,
		},
		darwinRoutingBrokerTestEthernetID: map[string]any{
			"__LINK__": "/NetworkServices/" + darwinRoutingBrokerTestEthernetID,
		},
		darwinRoutingBrokerTestInactiveID: map[string]any{
			"__LINK__": "/NetworkServices/" + darwinRoutingBrokerTestInactiveID,
		},
	}
	return map[string]any{
		"CurrentSet": "/Sets/" + darwinRoutingBrokerTestSetID,
		"Sets": map[string]any{
			darwinRoutingBrokerTestSetID: map[string]any{
				"Network": map[string]any{"Service": links},
			},
		},
		"NetworkServices": map[string]any{
			darwinRoutingBrokerTestWiFiID: map[string]any{
				"UserDefinedName": "Wi-Fi",
				"Proxies":         map[string]any{"FTPPassive": json.Number("1")},
			},
			darwinRoutingBrokerTestEthernetID: map[string]any{
				"UserDefinedName": "Ethernet",
				"Proxies":         map[string]any{"ExceptionsList": []any{"*.local"}},
			},
			darwinRoutingBrokerTestInactiveID: map[string]any{
				"UserDefinedName": "Inactive VPN", "__INACTIVE__": json.Number("1"),
				"Proxies": map[string]any{"ProxyAutoConfigURLString": "https://inactive.example/pac"},
			},
		},
	}
}

func newDarwinRoutingBrokerFakeController() (*darwinRoutingBrokerNativePACController,
	*darwinRoutingBrokerFakePACRunner,
) {
	runner := &darwinRoutingBrokerFakePACRunner{preferences: darwinRoutingBrokerFakePreferences()}
	return &darwinRoutingBrokerNativePACController{
		runner: runner, preferencesPath: "/fixture/preferences.plist",
	}, runner
}

func TestDarwinRoutingBrokerPACControllerRestoresExactAbsentKeys(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != 2 {
		t.Fatalf("active snapshots = %+v", snapshots)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	if err := controller.Activate(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	if err := controller.VerifyActive(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	if err := controller.Restore(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	for _, serviceID := range []string{darwinRoutingBrokerTestWiFiID, darwinRoutingBrokerTestEthernetID} {
		service, err := runner.serviceByID(serviceID)
		if err != nil {
			t.Fatal(err)
		}
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		if _, exists := proxies["ProxyAutoConfigURLString"]; exists {
			t.Fatalf("PAC URL key remains for %s: %+v", serviceID, proxies)
		}
		if _, exists := proxies["ProxyAutoConfigEnable"]; exists {
			t.Fatalf("PAC enable key remains for %s: %+v", serviceID, proxies)
		}
	}
	if runner.mutationCount != 4 {
		t.Fatalf("mutation count = %d, calls = %+v", runner.mutationCount, runner.calls)
	}
}

func TestDarwinRoutingBrokerPACControllerRestoresPriorDisabledWCFMetadata(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://localhost:18401/proxy.pac"
	service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
	proxies["ProxyAutoConfigURLString"] = pacURL
	// The enable key was absent before activation and must be absent after restore.
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	if err := controller.Activate(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	if err := controller.Restore(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	if got := proxies["ProxyAutoConfigURLString"]; got != pacURL {
		t.Fatalf("prior URL = %v", got)
	}
	if _, exists := proxies["ProxyAutoConfigEnable"]; exists {
		t.Fatalf("absent prior enable key was not restored: %+v", proxies)
	}
}

func TestDarwinRoutingBrokerPACRevisionRestoresExactDisabledPriorRevision(t *testing.T) {
	for _, prior := range []string{"http://localhost:18401/proxy.pac", "http://localhost:18401/proxy.pac?v=" + strings.Repeat("a", 64)} {
		for _, enablePresent := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/enable_present_%v", prior, enablePresent), func(t *testing.T) {
				controller, runner := newDarwinRoutingBrokerFakeController()
				service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
				proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
				proxies["ProxyAutoConfigURLString"] = prior
				if enablePresent {
					proxies["ProxyAutoConfigEnable"] = json.Number("0")
				}
				pacURL := "http://localhost:18401/proxy.pac?v=" + strings.Repeat("b", 64)
				snapshots, err := controller.Prepare(context.Background(), pacURL)
				if err != nil {
					t.Fatal(err)
				}
				journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
				if err := validateDarwinRoutingBrokerJournal(journal); err != nil {
					t.Fatal(err)
				}
				if err := controller.Activate(context.Background(), journal); err != nil {
					t.Fatal(err)
				}
				if err := controller.VerifyActive(context.Background(), journal); err != nil {
					t.Fatal(err)
				}
				if err := controller.Restore(context.Background(), journal); err != nil {
					t.Fatal(err)
				}
				mutations := runner.mutationCount
				if err := controller.Restore(context.Background(), journal); err != nil {
					t.Fatal(err)
				}
				if runner.mutationCount != mutations {
					t.Fatal("idempotent revision restore mutated native state")
				}
				if proxies["ProxyAutoConfigURLString"] != prior {
					t.Fatal("prior PAC revision changed during restore")
				}
				value, present := proxies["ProxyAutoConfigEnable"]
				if present != enablePresent || (present && value != json.Number("0")) {
					t.Fatal("prior disabled enable metadata changed")
				}
			})
		}
	}
}

func TestDarwinRoutingBrokerPACRevisionPreservesForeignPriorEndpoints(t *testing.T) {
	base := "http://127.0.0.1:8401/proxy.pac"
	for _, prior := range []string{
		"http://localhost:8401/proxy.pac?v=" + strings.Repeat("a", 64),
		"http://127.0.0.1:9401/proxy.pac?v=" + strings.Repeat("a", 64),
		base + "?unowned=1", base + "?v=" + strings.Repeat("A", 64),
	} {
		controller, runner := newDarwinRoutingBrokerFakeController()
		service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		proxies["ProxyAutoConfigURLString"] = prior
		if _, err := controller.Prepare(context.Background(), base+"?v="+strings.Repeat("b", 64)); err == nil {
			t.Fatalf("accepted foreign prior endpoint %q", prior)
		}
		if runner.mutationCount != 0 || proxies["ProxyAutoConfigURLString"] != prior {
			t.Fatal("foreign prior PAC was mutated")
		}
	}
}

func TestDarwinRoutingBrokerPACControllerRefusesForeignRoutingBeforeMutation(t *testing.T) {
	tests := map[string]func(map[string]any){
		"foreign pac": func(proxies map[string]any) {
			proxies["ProxyAutoConfigURLString"] = "https://enterprise.example/proxy.pac"
			proxies["ProxyAutoConfigEnable"] = json.Number("0")
		},
		"manual http":    func(proxies map[string]any) { proxies["HTTPEnable"] = json.Number("1") },
		"auto discovery": func(proxies map[string]any) { proxies["ProxyAutoDiscoveryEnable"] = true },
	}
	for name, configure := range tests {
		name, configure := name, configure
		t.Run(name, func(t *testing.T) {
			controller, runner := newDarwinRoutingBrokerFakeController()
			service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
			proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
			configure(proxies)
			if _, err := controller.Prepare(context.Background(), "http://127.0.0.1:8401/proxy.pac"); err == nil {
				t.Fatal("foreign routing accepted")
			}
			if runner.mutationCount != 0 {
				t.Fatalf("foreign routing caused mutation: %+v", runner.calls)
			}
		})
	}
}

func TestDarwinRoutingBrokerPACControllerRefusesPreexistingEnabledExactPAC(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
	proxies["ProxyAutoConfigURLString"] = pacURL
	proxies["ProxyAutoConfigEnable"] = json.Number("1")
	if _, err := controller.Prepare(context.Background(), pacURL); err == nil {
		t.Fatal("broker adopted an unowned pre-existing enabled WCF PAC")
	}
	if runner.mutationCount != 0 || proxies["ProxyAutoConfigEnable"] != json.Number("1") {
		t.Fatalf("rejected enabled PAC was mutated: mutations=%d proxies=%+v", runner.mutationCount, proxies)
	}
}

func TestDarwinRoutingBrokerPACControllerRecoversPartialActivation(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://[::1]:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	runner.failMutation = 2
	if err := controller.Activate(context.Background(), journal); err == nil {
		t.Fatal("injected partial activation succeeded")
	}
	runner.failMutation = 0
	if err := controller.Restore(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	for _, serviceID := range []string{darwinRoutingBrokerTestWiFiID, darwinRoutingBrokerTestEthernetID} {
		service, _ := runner.serviceByID(serviceID)
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		if _, exists := proxies["ProxyAutoConfigURLString"]; exists {
			t.Fatalf("partial activation residue remains: %+v", proxies)
		}
	}
}

func TestDarwinRoutingBrokerPACControllerActivationRaceNeverOverwritesLaterService(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	runner.afterMutation = func(runner *darwinRoutingBrokerFakePACRunner, count int) {
		if count != 1 {
			return
		}
		service, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		proxies["ProxyAutoConfigURLString"] = "https://mdm.example/raced.pac"
		proxies["ProxyAutoConfigEnable"] = json.Number("1")
	}
	if err := controller.Activate(context.Background(), journal); err == nil {
		t.Fatal("activation overwrote a foreign change between service mutations")
	}
	if runner.mutationCount != 1 {
		t.Fatalf("activation reached the raced service: mutations=%d calls=%+v", runner.mutationCount, runner.calls)
	}
	ethernet, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
	ethernetProxies, _ := darwinRoutingBrokerJSONObject(ethernet["Proxies"])
	if ethernetProxies["ProxyAutoConfigURLString"] != "https://mdm.example/raced.pac" {
		t.Fatalf("raced service was overwritten: %+v", ethernetProxies)
	}
	runner.afterMutation = nil
	if err := controller.Restore(context.Background(), journal); err == nil {
		t.Fatal("foreign raced service did not keep recovery unresolved")
	}
	wifi, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	wifiProxies, _ := darwinRoutingBrokerJSONObject(wifi["Proxies"])
	if _, exists := wifiProxies["ProxyAutoConfigURLString"]; exists {
		t.Fatalf("safe activated prefix was not rolled back: %+v", wifiProxies)
	}
	if ethernetProxies["ProxyAutoConfigURLString"] != "https://mdm.example/raced.pac" {
		t.Fatalf("rollback overwrote the raced service: %+v", ethernetProxies)
	}
}

func TestDarwinRoutingBrokerAtomicMutatorComparesAfterTakingPreferencesLock(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	runner.beforeAtomicMutation = func(runner *darwinRoutingBrokerFakePACRunner, count int) {
		if count != 1 {
			return
		}
		service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		proxies["ProxyAutoConfigURLString"] = "https://mdm.example/inside-lock-window.pac"
		proxies["ProxyAutoConfigEnable"] = json.Number("1")
	}
	if err := controller.Activate(context.Background(), journal); err == nil {
		t.Fatal("atomic helper overwrote state changed after the Go pre-inspection")
	}
	wifi, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	proxies, _ := darwinRoutingBrokerJSONObject(wifi["Proxies"])
	if proxies["ProxyAutoConfigURLString"] != "https://mdm.example/inside-lock-window.pac" {
		t.Fatalf("locked compare did not preserve the raced PAC: %+v", proxies)
	}
	ethernet, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
	ethernetProxies, _ := darwinRoutingBrokerJSONObject(ethernet["Proxies"])
	if _, exists := ethernetProxies["ProxyAutoConfigURLString"]; exists {
		t.Fatalf("activation continued after locked compare failure: %+v", ethernetProxies)
	}
}

func TestDarwinRoutingBrokerAtomicMutatorRejectsRacedNoncanonicalFlags(t *testing.T) {
	for name, key := range map[string]string{
		"pac enable":    "ProxyAutoConfigEnable",
		"manual enable": "HTTPEnable",
	} {
		name, key := name, key
		t.Run(name, func(t *testing.T) {
			controller, runner := newDarwinRoutingBrokerFakeController()
			pacURL := "http://127.0.0.1:8401/proxy.pac"
			snapshots, err := controller.Prepare(context.Background(), pacURL)
			if err != nil {
				t.Fatal(err)
			}
			journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
			runner.beforeAtomicMutation = func(runner *darwinRoutingBrokerFakePACRunner, count int) {
				if count != 1 {
					return
				}
				service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
				proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
				proxies[key] = json.Number("0.5")
			}
			if err := controller.Activate(context.Background(), journal); err == nil {
				t.Fatal("atomic helper accepted a raced noncanonical proxy flag")
			}
			service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
			proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
			if proxies[key] != json.Number("0.5") {
				t.Fatalf("atomic helper overwrote raced noncanonical flag: %+v", proxies)
			}
		})
	}
}

func TestDarwinRoutingBrokerPACControllerRestoreRaceNeverOverwritesLaterService(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	if err := controller.Activate(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	firstRestoreMutation := runner.mutationCount + 1
	runner.afterMutation = func(runner *darwinRoutingBrokerFakePACRunner, count int) {
		if count != firstRestoreMutation {
			return
		}
		service, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		proxies["ProxyAutoConfigURLString"] = "https://admin.example/restore-race.pac"
		proxies["ProxyAutoConfigEnable"] = json.Number("0")
	}
	if err := controller.Restore(context.Background(), journal); err == nil {
		t.Fatal("restore overwrote a foreign change between service mutations")
	}
	ethernet, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
	ethernetProxies, _ := darwinRoutingBrokerJSONObject(ethernet["Proxies"])
	if ethernetProxies["ProxyAutoConfigURLString"] != "https://admin.example/restore-race.pac" {
		t.Fatalf("restore overwrote the raced service: %+v", ethernetProxies)
	}
	wifi, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	wifiProxies, _ := darwinRoutingBrokerJSONObject(wifi["Proxies"])
	if _, exists := wifiProxies["ProxyAutoConfigURLString"]; exists {
		t.Fatalf("restore did not finish the independently safe service: %+v", wifiProxies)
	}
}

func TestDarwinRoutingBrokerPACControllerRestoresSafeServiceWhenPeerDisappears(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	if err := controller.Activate(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	sets, _ := darwinRoutingBrokerJSONObject(runner.preferences["Sets"])
	set, _ := darwinRoutingBrokerJSONObject(sets[darwinRoutingBrokerTestSetID])
	network, _ := darwinRoutingBrokerJSONObject(set["Network"])
	links, _ := darwinRoutingBrokerJSONObject(network["Service"])
	delete(links, darwinRoutingBrokerTestWiFiID)
	if err := controller.Restore(context.Background(), journal); err == nil {
		t.Fatal("missing service did not keep recovery unresolved")
	}
	ethernet, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
	ethernetProxies, _ := darwinRoutingBrokerJSONObject(ethernet["Proxies"])
	if _, exists := ethernetProxies["ProxyAutoConfigURLString"]; exists {
		t.Fatalf("remaining safe service was stranded on WCF: %+v", ethernetProxies)
	}
	wifi, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	wifiProxies, _ := darwinRoutingBrokerJSONObject(wifi["Proxies"])
	if wifiProxies["ProxyAutoConfigURLString"] != pacURL {
		t.Fatalf("inactive unresolved service lost recovery evidence: %+v", wifiProxies)
	}
	mutations := runner.mutationCount
	if err := controller.Restore(context.Background(), journal); err == nil {
		t.Fatal("retry unexpectedly resolved the missing service")
	}
	if runner.mutationCount != mutations {
		t.Fatalf("idempotent retry remutated the restored service: before=%d after=%d", mutations, runner.mutationCount)
	}
}

func TestDarwinRoutingBrokerPACControllerFinalRestoreRejectsNewUnsnapshottedWCFService(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	if err := controller.Activate(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	firstRestoreMutation := runner.mutationCount + 1
	runner.afterMutation = func(runner *darwinRoutingBrokerFakePACRunner, count int) {
		if count != firstRestoreMutation {
			return
		}
		service, _ := runner.serviceByID(darwinRoutingBrokerTestInactiveID)
		delete(service, "__INACTIVE__")
		proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
		proxies["ProxyAutoConfigURLString"] = pacURL
		proxies["ProxyAutoConfigEnable"] = json.Number("1")
	}
	if err := controller.Restore(context.Background(), journal); err == nil {
		t.Fatal("restore accepted a newly active unsnapshotted service using the WCF PAC")
	}
	service, _ := runner.serviceByID(darwinRoutingBrokerTestInactiveID)
	proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
	if proxies["ProxyAutoConfigURLString"] != pacURL || proxies["ProxyAutoConfigEnable"] != json.Number("1") {
		t.Fatalf("restore rewrote unsnapshotted WCF service instead of retaining recovery: %+v", proxies)
	}
}

func TestDarwinRoutingBrokerPACControllerRefusesForeignRestoreWithoutMutation(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	pacURL := "http://127.0.0.1:8401/proxy.pac"
	snapshots, err := controller.Prepare(context.Background(), pacURL)
	if err != nil {
		t.Fatal(err)
	}
	journal := darwinRoutingBrokerTestJournalForServices(snapshots, pacURL)
	if err := controller.Activate(context.Background(), journal); err != nil {
		t.Fatal(err)
	}
	service, _ := runner.serviceByID(darwinRoutingBrokerTestWiFiID)
	proxies, _ := darwinRoutingBrokerJSONObject(service["Proxies"])
	proxies["ProxyAutoConfigURLString"] = "https://foreign.example/proxy.pac"
	if err := controller.Restore(context.Background(), journal); err == nil {
		t.Fatal("foreign restore state was overwritten")
	}
	if proxies["ProxyAutoConfigURLString"] != "https://foreign.example/proxy.pac" {
		t.Fatalf("restore overwrote foreign PAC: %+v", proxies)
	}
	other, _ := runner.serviceByID(darwinRoutingBrokerTestEthernetID)
	otherProxies, _ := darwinRoutingBrokerJSONObject(other["Proxies"])
	if _, exists := otherProxies["ProxyAutoConfigURLString"]; exists {
		t.Fatalf("restore stranded an independently safe service: %+v", otherProxies)
	}
}

func TestDarwinRoutingBrokerScutilRemovalIsClosedToPACKeys(t *testing.T) {
	controller, runner := newDarwinRoutingBrokerFakeController()
	runner.forbidNativeCalls = true
	for _, test := range []struct {
		serviceID string
		keys      []string
	}{
		{"../../System", []string{"ProxyAutoConfigURLString"}},
		{darwinRoutingBrokerTestWiFiID, []string{"HTTPEnable"}},
		{darwinRoutingBrokerTestWiFiID, []string{"ProxyAutoConfigEnable", "ProxyAutoConfigEnable"}},
		{darwinRoutingBrokerTestWiFiID, nil},
	} {
		if err := controller.removePACPreferenceKeys(context.Background(), test.serviceID, test.keys); err == nil {
			t.Fatalf("invalid preference removal accepted: %+v", test)
		}
	}
	if runner.mutationCount != 0 {
		t.Fatalf("invalid preference removal reached native runner: %+v", runner.calls)
	}
}

func TestDarwinRoutingBrokerPreferencesRejectAmbiguousServiceAuthority(t *testing.T) {
	for name, mutate := range map[string]func(map[string]any){
		"current set": func(root map[string]any) { root["CurrentSet"] = "/Sets/../../foreign" },
		"link": func(root map[string]any) {
			sets, _ := darwinRoutingBrokerJSONObject(root["Sets"])
			set, _ := darwinRoutingBrokerJSONObject(sets[darwinRoutingBrokerTestSetID])
			network, _ := darwinRoutingBrokerJSONObject(set["Network"])
			links, _ := darwinRoutingBrokerJSONObject(network["Service"])
			link, _ := darwinRoutingBrokerJSONObject(links[darwinRoutingBrokerTestWiFiID])
			link["__LINK__"] = "/NetworkServices/FOREIGN"
		},
		"duplicate name": func(root map[string]any) {
			services, _ := darwinRoutingBrokerJSONObject(root["NetworkServices"])
			service, _ := darwinRoutingBrokerJSONObject(services[darwinRoutingBrokerTestEthernetID])
			service["UserDefinedName"] = "Wi-Fi"
		},
		"name injection": func(root map[string]any) {
			services, _ := darwinRoutingBrokerJSONObject(root["NetworkServices"])
			service, _ := darwinRoutingBrokerJSONObject(services[darwinRoutingBrokerTestWiFiID])
			service["UserDefinedName"] = "Wi-Fi\ncommit"
		},
	} {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			root := darwinRoutingBrokerFakePreferences()
			mutate(root)
			if services, err := parseDarwinRoutingBrokerPreferences(root); err == nil {
				t.Fatalf("ambiguous preferences accepted: %+v", services)
			}
		})
	}
}

func darwinRoutingBrokerTestJournalForServices(services []darwinRoutingBrokerServiceSnapshot,
	pacURL string,
) darwinRoutingBrokerJournal {
	return darwinRoutingBrokerJournal{
		SchemaVersion: darwinRoutingBrokerJournalSchema,
		OwnerUID:      501,
		Phase:         darwinRoutingBrokerJournalPrepared,
		SessionID:     darwinRoutingBrokerTestSession,
		PACURL:        pacURL,
		Services:      append([]darwinRoutingBrokerServiceSnapshot(nil), services...),
	}
}
