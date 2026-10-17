package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCACertificateIdentityDistinguishesSameNameCertificates(t *testing.T) {
	first, err := LoadOrCreateCA(filepath.Join(t.TempDir(), "first"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateCA(filepath.Join(t.TempDir(), "second"))
	if err != nil {
		t.Fatal(err)
	}
	firstIdentity, err := loadCACertificateIdentity(first.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	secondIdentity, err := loadCACertificateIdentity(second.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	if firstIdentity == secondIdentity {
		t.Fatal("independently generated same-name CAs received the same trust-store identity")
	}
	if len(firstIdentity.SHA1) != 40 || len(firstIdentity.SHA256) != 64 {
		t.Fatalf("unexpected fingerprint lengths: %+v", firstIdentity)
	}
	if firstIdentity.SHA1 != strings.ToUpper(firstIdentity.SHA1) ||
		firstIdentity.SHA256 != strings.ToUpper(firstIdentity.SHA256) {
		t.Fatalf("fingerprints are not in trust-store canonical form: %+v", firstIdentity)
	}
}

func TestCACertificateIdentityRejectsAmbiguousPEM(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "ambiguous.pem")
	if err := os.WriteFile(path, append(contents, contents...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCACertificateIdentity(path); err == nil {
		t.Fatal("multiple certificates were accepted as one trust-store identity")
	}
}

func TestPersistedCATrustIdentityRoundTripAndMismatchProtection(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	identity, err := loadCACertificateIdentity(ca.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), caTrustIdentityFileName)
	if err := ensurePersistedCATrustIdentity(path, identity); err != nil {
		t.Fatalf("persist trust identity: %v", err)
	}
	loaded, err := loadPersistedCATrustIdentity(path)
	if err != nil || loaded != identity {
		t.Fatalf("loaded trust identity = (%+v, %v), want %+v", loaded, err, identity)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows mode bits do not represent Unix group/other permissions.
	if got := info.Mode().Perm(); runtime.GOOS != "windows" && got&0o077 != 0 {
		t.Fatalf("trust identity permissions = %o, want no group/other access", got)
	}

	other, err := LoadOrCreateCA(filepath.Join(t.TempDir(), "other"))
	if err != nil {
		t.Fatal(err)
	}
	otherIdentity, err := loadCACertificateIdentity(other.CertPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := ensurePersistedCATrustIdentity(path, otherIdentity); err == nil {
		t.Fatal("mismatched active CA replaced durable cleanup identity")
	}
	loaded, err = loadPersistedCATrustIdentity(path)
	if err != nil || loaded != identity {
		t.Fatalf("mismatch changed trust identity = (%+v, %v), want %+v", loaded, err, identity)
	}
}

func TestPersistedCATrustIdentityRejectsAmbiguousOrInvalidEvidence(t *testing.T) {
	validSHA1 := strings.Repeat("A", 40)
	validSHA256 := strings.Repeat("B", 64)
	for name, contents := range map[string]string{
		"unknown field": `{"schema_version":1,"sha1":"` + validSHA1 + `","sha256":"` + validSHA256 + `","extra":true}`,
		"trailing JSON": `{"schema_version":1,"sha1":"` + validSHA1 + `","sha256":"` + validSHA256 + `"}{}`,
		"lowercase":     `{"schema_version":1,"sha1":"` + strings.ToLower(validSHA1) + `","sha256":"` + validSHA256 + `"}`,
		"bad hex":       `{"schema_version":1,"sha1":"` + strings.Repeat("Z", 40) + `","sha256":"` + validSHA256 + `"}`,
		"bad schema":    `{"schema_version":2,"sha1":"` + validSHA1 + `","sha256":"` + validSHA256 + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), caTrustIdentityFileName)
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadPersistedCATrustIdentity(path); err == nil {
				t.Fatal("invalid durable cleanup identity was accepted")
			}
		})
	}

	t.Run("oversized", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), caTrustIdentityFileName)
		if err := os.WriteFile(path, []byte(strings.Repeat("x", maxCATrustIdentityBytes+1)), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadPersistedCATrustIdentity(path); err == nil {
			t.Fatal("oversized durable cleanup identity was accepted")
		}
	})

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, caTrustIdentityFileName)
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := loadPersistedCATrustIdentity(path); err == nil {
			t.Fatal("symlinked durable cleanup identity was accepted")
		}
	})
}

func TestCACleanupIdentityFallsBackToDurableEvidence(t *testing.T) {
	identity := caCertificateIdentity{SHA1: strings.Repeat("A", 40), SHA256: strings.Repeat("B", 64)}
	got, found, err := selectCACleanupIdentity(nil, &identity)
	if err != nil || !found || got != identity {
		t.Fatalf("missing-certificate fallback = (%+v, %t, %v), want durable identity", got, found, err)
	}
	if _, found, err := selectCACleanupIdentity(nil, nil); err != nil || found {
		t.Fatalf("empty cleanup evidence = (found=%t, err=%v), want no identity", found, err)
	}
	other := caCertificateIdentity{SHA1: strings.Repeat("C", 40), SHA256: strings.Repeat("D", 64)}
	if _, _, err := selectCACleanupIdentity(&identity, &other); err == nil {
		t.Fatal("conflicting local and durable cleanup identities were accepted")
	}
}

func TestWindowsTrustStoreUsesNativeExactCertificateAPIs(t *testing.T) {
	source, err := os.ReadFile("truststore_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, forbidden := range []string{
		"certutil",
		"exec.Command",
		"CERT_SYSTEM_STORE_UNPROTECTED_FLAG",
		`"-verifystore", "Root", "WebCook Firewall CA"`,
		`"-delstore", "Root", "WebCook Firewall CA"`,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Windows trust command still selects certificates by common name: %s", forbidden)
		}
	}
	for _, required := range []string{
		"ensurePersistedCATrustIdentity(localCATrustIdentityPath(), identity)",
		"loadPersistedCATrustIdentity(localCATrustIdentityPath())",
		"uniqueCAIdentities(certIdentity, persistedIdentity, markerIdentity)",
		"invokeWindowsCATrustHelper(windowsCATrustActionInstall)",
		"deleteCAIdentityFromMachineRoot",
		"windows.CertCreateCertificateContext",
		"windows.CertAddCertificateContextToStore",
		"windows.CERT_STORE_ADD_USE_EXISTING",
		"windows.CertOpenStore",
		"windows.CERT_STORE_PROV_SYSTEM_W",
		"windows.CERT_SYSTEM_STORE_LOCAL_MACHINE",
		"windows.CERT_STORE_OPEN_EXISTING_FLAG",
		"store, err := openLocalMachineRootStore()",
		"alreadyInstalled, err := isCAIdentityInMachineRoot(identity)",
		"verifyWindowsSystemCATrust(configDir())",
		"caTrustCleanupMarkerFileName",
		"mutationAttempted = true",
		"roll back incomplete machine CA trust installation",
		"bytes.Equal(storedDER, certificate.Raw)",
		"certificateContextIdentity(storedContext)",
		"findCertificateByIdentity(store, identity)",
		"windows.CertDeleteCertificateFromStore(context)",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("Windows exact-certificate trust flow is missing %s", required)
		}
	}
}

func TestWindowsTrustHelperRequiresElevationAndRunsBeforeProfileSetup(t *testing.T) {
	helperSource, err := os.ReadFile("ca_trust_helper_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	helperText := string(helperSource)
	for _, required := range []string{
		"currentWindowsProcessIsElevated()",
		"validateElevatedWindowsCATrustRequest(request)",
		"validateWindowsCATrustRequestAuthorization(request)",
		"windowsCATrustRequestSchemaVersion",
		"OwnerSID",
		"StateDir",
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`,
		`windows.UTF16PtrFromString("runas")`,
		`"--windows-ca-trust-helper="`,
		"windowsCATrustMutationTimeout",
		"seeMaskFlagNoUI",
		"shellExecuteExW.Call",
		"windows.TerminateProcess",
		"confirm elevated helper stopped",
	} {
		if !strings.Contains(helperText, required) {
			t.Errorf("Windows elevated trust helper is missing %s", required)
		}
	}

	mainSource, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	mainText := string(mainSource)
	dispatch := strings.Index(mainText, `if *windowsCATrustHelper != "" || *windowsCATrustLauncher != ""`)
	profileSetup := strings.Index(mainText, "logWriter := setupLogFile()")
	if dispatch < 0 || profileSetup < 0 || dispatch > profileSetup {
		t.Fatal("Windows internal trust modes must dispatch before logging or profile setup")
	}
}

func TestWindowsProxyOwnershipChecksPrecedeMutation(t *testing.T) {
	source, err := os.ReadFile("proxyenv_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	conflictCheck := strings.Index(text, "registryEnvironmentValueConflicts(value.value, envVars[name])")
	firstEnvironmentWrite := strings.Index(text, "for name, val := range envVars")
	if conflictCheck < 0 || firstEnvironmentWrite < 0 || conflictCheck > firstEnvironmentWrite {
		t.Fatal("Windows proxy setup can write environment values before completing ownership preflight")
	}
	for _, forbidden := range []string{
		`strings.Contains(strings.ToLower(val), "wcf")`,
		`strings.Contains(strings.ToLower(val), "wfca")`,
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("Windows cleanup still claims registry values through a path substring: %s", forbidden)
		}
	}
	for _, required := range []string{
		"foreignManualProxySetupError()",
		"foreignEnvironmentSetupError(name)",
		"manualProxyOwnership(proxyEnable.value != 0, proxyServer.value, proxyAddr)",
		"strings.EqualFold(val.value, caCertPath)",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("Windows routing ownership guard is missing %q", required)
		}
	}
	for _, required := range []string{
		"settingChangeBroadcastLimit = 2 * time.Second",
		"settingChangeWindowLimit    = 200 * time.Millisecond",
		"windows.EnumWindows(settingChangeEnumCallback",
		"remaining := time.Until(state.deadline)",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("Windows environment notification is missing bounded broadcast contract %q", required)
		}
	}
	if strings.Contains(text, "HWND_BROADCAST = 0xFFFF") || strings.Contains(text, "uintptr(5000)") {
		t.Fatal("Windows environment notification still has an N-times-five-second HWND_BROADCAST stall")
	}
}
