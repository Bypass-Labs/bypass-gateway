package main

import (
	"encoding/xml"
	"os"
	"strings"
	"testing"
)

type wixDirectoryContract struct {
	ID          string                 `xml:"Id,attr"`
	Directories []wixDirectoryContract `xml:"Directory"`
	Components  []wixComponentContract `xml:"Component"`
}

type wixComponentContract struct {
	ID             string     `xml:"Id,attr"`
	GUID           string     `xml:"Guid,attr"`
	Shortcuts      []struct{} `xml:"Shortcut"`
	RegistryValues []struct {
		Root    string `xml:"Root,attr"`
		Key     string `xml:"Key,attr"`
		Name    string `xml:"Name,attr"`
		KeyPath string `xml:"KeyPath,attr"`
	} `xml:"RegistryValue"`
}

func TestMSIUserContextRulesRejectNonInteractiveAndServiceContexts(t *testing.T) {
	valid := msiUserContextFacts{interactiveGroup: true, sessionID: 1}
	if err := validateMSIUserContextFacts(valid); err != nil {
		t.Fatalf("interactive user context rejected: %v", err)
	}
	for name, facts := range map[string]msiUserContextFacts{
		"system account":  {serviceAccount: true, interactiveGroup: true, sessionID: 1},
		"service token":   {interactiveGroup: true, serviceGroup: true, sessionID: 1},
		"no interactive":  {sessionID: 1},
		"session zero":    {interactiveGroup: true, sessionID: 0},
		"invalid session": {interactiveGroup: true, sessionID: invalidWindowsSessionID},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateMSIUserContextFacts(facts); err == nil {
				t.Fatal("unsafe MSI user context was accepted")
			} else if !strings.Contains(err.Error(), "signed-in WCF user's interactive Windows session") {
				t.Fatalf("MSI context error is not actionable: %v", err)
			}
		})
	}
}

func TestMSIAndRuntimeOwnerRulesFailClosed(t *testing.T) {
	const sid = "S-1-5-21-1000"
	if err := validateExpectedMSIUserSID(sid, sid); err != nil {
		t.Fatalf("matching MSI SID rejected: %v", err)
	}
	if err := validateExpectedMSIUserSID(sid, "S-1-5-21-2000"); err == nil {
		t.Fatal("mismatched MSI SID accepted")
	}
	if err := validateRuntimeOwnerState(sid, "", false, true); err == nil {
		t.Fatal("current MSI with missing OwnerSID was allowed to route")
	}
	if err := validateRuntimeOwnerState(sid, "", false, false); err != nil {
		t.Fatalf("portable/legacy binary without MSI marker rejected: %v", err)
	}
	if err := validateRuntimeOwnerState(sid, sid, true, false); err == nil {
		t.Fatal("OwnerSID without the current MSI marker was allowed to route")
	}
	if err := validateRuntimeOwnerState(sid, sid, true, true); err != nil {
		t.Fatalf("matching installed owner rejected: %v", err)
	}
	if err := validateRuntimeOwnerState(sid, "S-1-5-21-2000", true, true); err == nil {
		t.Fatal("different installed owner was allowed to route")
	}
}

func TestFinalWindowsMSIStateKeyMustBeEmpty(t *testing.T) {
	if err := validateFinalWindowsMSIStateKey(nil, nil); err != nil {
		t.Fatalf("empty final MSI state rejected: %v", err)
	}
	for name, state := range map[string]struct {
		subkeys []string
		values  []string
	}{
		"trust recovery subkey": {subkeys: []string{"CATrust"}},
		"installer value":       {values: []string{"OwnerSID"}},
		"mixed unknown state":   {subkeys: []string{"Other"}, values: []string{"Foreign"}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateFinalWindowsMSIStateKey(state.subkeys, state.values); err == nil {
				t.Fatal("non-empty final MSI state was accepted")
			}
		})
	}
}

func TestMSIUserContextGuardPrecedesPerUserMaintenance(t *testing.T) {
	msi, err := os.ReadFile("../../deployments/msi/wcf-client.wxs")
	if err != nil {
		t.Fatal(err)
	}
	source := string(msi)
	for _, serviceSID := range []string{"S-1-5-18", "S-1-5-19", "S-1-5-20"} {
		if !strings.Contains(source, `UserSID &lt;&gt; "`+serviceSID+`"`) {
			t.Errorf("MSI launch condition does not reject service identity %s", serviceSID)
		}
	}
	if strings.Contains(source, "WcfOwnerSid") {
		t.Fatal("MSI still references the invalid mixed-case AppSearch property WcfOwnerSid")
	}
	for _, required := range []string{
		`CustomAction Id="ValidateInstallUserContext"`,
		`CustomAction Id="ValidateCleanupUserContext"`,
		`--validate-msi-user-context --expected-msi-user-sid=`,
		`Custom Action="ValidateInstallUserContext" Before="ValidateLegacyUpgradeOwner"`,
		`Custom Action="ValidateCleanupUserContext" Before="WixCloseApplications"`,
		`Property Id="WCFOWNERSID" Secure="yes"`,
		`(WCFOWNERSID AND (WCFOWNERSID = UserSID))`,
		`WIX_UPGRADE_DETECTED AND (NOT WCFOWNERSID)`,
		`Name="CurrentMSIInstalled"`,
		`Name="OwnerSID"`,
		`(NOT (REMOVE~="ALL")) OR UPGRADINGPRODUCTCODE OR (NOT RollbackDisabled)`,
		`Execute="deferred"`,
		`Execute="rollback"`,
		`Execute="commit"`,
		`CustomAction Id="FinalizeMachineStateKey"`,
		`ExeCommand="--msi-machine-state-finalize"`,
		`Custom Action="FinalizeMachineStateKey" After="RemoveRegistryValues"`,
	} {
		if !strings.Contains(source, required) {
			t.Errorf("MSI context guard is missing %q", required)
		}
	}

	mainSource, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	mainText := string(mainSource)
	guard := strings.Index(mainText, "if *validateMSIContext")
	logging := strings.Index(mainText, "logWriter = setupLogFile()")
	if guard < 0 || logging < 0 || guard > logging {
		t.Fatal("MSI context validation does not run before profile-based logging")
	}
	if !strings.Contains(mainText, "if !*finalizeUninstall {\n\t\tlogWriter = setupLogFile()") {
		t.Fatal("committed uninstall finalizer still recreates profile-based logging state")
	}

	windowsSource, err := os.ReadFile("msi_context_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"WinLocalSystemSid", "WinLocalServiceSid", "WinNetworkServiceSid",
		"WinInteractiveSid", "WinServiceSid", "ProcessIdToSessionId",
	} {
		if !strings.Contains(string(windowsSource), required) {
			t.Errorf("Windows MSI context validation is missing %s", required)
		}
	}
}

func TestMSIPerMachinePackageIsolatesPerUserShortcut(t *testing.T) {
	msi, err := os.ReadFile("../../deployments/msi/wcf-client.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Product struct {
			Package struct {
				InstallScope string `xml:"InstallScope,attr"`
			} `xml:"Package"`
			Directory wixDirectoryContract `xml:"Directory"`
		} `xml:"Product"`
	}
	if err := xml.Unmarshal(msi, &document); err != nil {
		t.Fatalf("parse MSI source: %v", err)
	}
	if document.Product.Package.InstallScope != "perMachine" {
		t.Fatalf("MSI InstallScope=%q, want perMachine", document.Product.Package.InstallScope)
	}

	var found int
	var shortcutPath []string
	var shortcutComponent wixComponentContract
	var unexpectedHKCUComponents []string
	var walk func(wixDirectoryContract, []string)
	walk = func(directory wixDirectoryContract, parents []string) {
		path := append(append([]string(nil), parents...), directory.ID)
		for _, component := range directory.Components {
			if component.ID == "StartMenuShortcuts" {
				found++
				shortcutPath = path
				shortcutComponent = component
				continue
			}
			for _, registryValue := range component.RegistryValues {
				if registryValue.Root == "HKCU" {
					unexpectedHKCUComponents = append(unexpectedHKCUComponents, component.ID)
				}
			}
		}
		for _, child := range directory.Directories {
			walk(child, path)
		}
	}
	walk(document.Product.Directory, nil)
	if found != 1 {
		t.Fatalf("StartMenuShortcuts component count=%d, want 1", found)
	}
	if len(unexpectedHKCUComponents) != 0 {
		t.Fatalf("per-machine MSI has unexpected HKCU components: %v", unexpectedHKCUComponents)
	}

	pathContains := func(id string) bool {
		for _, directoryID := range shortcutPath {
			if directoryID == id {
				return true
			}
		}
		return false
	}
	if !pathContains("ProgramMenuFolder") {
		t.Fatalf("per-user StartMenuShortcuts path=%v, want ProgramMenuFolder", shortcutPath)
	}
	if len(shortcutComponent.Shortcuts) == 0 {
		t.Fatal("StartMenuShortcuts component contains no shortcut")
	}
	const shortcutComponentGUID = "4D4FBCA5-EDCC-43F6-B169-AF73BA48D3FB"
	if !strings.EqualFold(shortcutComponent.GUID, shortcutComponentGUID) {
		t.Fatalf("StartMenuShortcuts GUID=%q, want stable WebCook Client identity %s", shortcutComponent.GUID, shortcutComponentGUID)
	}
	var keyPaths int
	for _, registryValue := range shortcutComponent.RegistryValues {
		if registryValue.Root != "HKCU" {
			t.Fatalf("StartMenuShortcuts registry root=%q, want isolated per-user HKCU state", registryValue.Root)
		}
		if registryValue.KeyPath == "yes" {
			keyPaths++
			if registryValue.Key != `Software\WCF` || registryValue.Name != "start_menu_v2_installed" {
				t.Fatalf("StartMenuShortcuts key path=%s\\%s, want the WebCook Client presentation marker", registryValue.Key, registryValue.Name)
			}
		}
	}
	if keyPaths != 1 {
		t.Fatalf("StartMenuShortcuts HKCU registry key path count=%d, want 1", keyPaths)
	}
}

func TestMSIRejectsRollbackDisabledTrueUninstallOnly(t *testing.T) {
	msi, err := os.ReadFile("../../deployments/msi/wcf-client.wxs")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Product struct {
			Conditions []struct {
				Message    string `xml:"Message,attr"`
				Expression string `xml:",chardata"`
			} `xml:"Condition"`
		} `xml:"Product"`
	}
	if err := xml.Unmarshal(msi, &document); err != nil {
		t.Fatalf("parse MSI source: %v", err)
	}
	want := `(NOT (REMOVE~="ALL")) OR UPGRADINGPRODUCTCODE OR (NOT RollbackDisabled)`
	found := 0
	for _, condition := range document.Product.Conditions {
		expression := strings.Join(strings.Fields(condition.Expression), " ")
		if !strings.Contains(expression, "RollbackDisabled") {
			continue
		}
		found++
		if expression != want {
			t.Fatalf("rollback launch condition = %q, want %q", expression, want)
		}
		if !strings.Contains(condition.Message, "cannot be removed") ||
			!strings.Contains(condition.Message, "restore routing, trust, and enrollment") {
			t.Fatalf("rollback-disabled message is not actionable: %q", condition.Message)
		}
	}
	if found != 1 {
		t.Fatalf("rollback-disabled launch condition count = %d, want 1", found)
	}
}
