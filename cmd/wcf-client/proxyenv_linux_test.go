//go:build linux

package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

type fakeLinuxRoutingHost struct {
	available map[string]bool
	manager   map[string]string
	gnomeMode string
	gnomePAC  string
	kdeType   string
	kdePAC    string
	commands  []string
	failMatch string
	failCount int
}

func TestHeadlessMissingSystemdUserManagerIsConclusiveUnsupported(t *testing.T) {
	oldRun := linuxRoutingRunCommand
	oldLookPath := linuxRoutingLookPath
	oldGetenv := linuxRoutingGetenv
	oldConfigDir := linuxRoutingUserConfigDir
	t.Cleanup(func() {
		linuxRoutingRunCommand = oldRun
		linuxRoutingLookPath = oldLookPath
		linuxRoutingGetenv = oldGetenv
		linuxRoutingUserConfigDir = oldConfigDir
	})

	linuxRoutingGetenv = func(string) string { return "" }
	linuxRoutingLookPath = func(name string) (string, error) {
		if name == "systemctl" {
			return "/usr/bin/systemctl", nil
		}
		return "", errors.New("not found")
	}
	linuxRoutingRunCommand = func(string, ...string) (string, error) {
		return "", errors.New("Failed to connect to bus: No medium found")
	}
	linuxRoutingUserConfigDir = func() (string, error) { return t.TempDir(), nil }

	health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", "/tmp/wfca.crt")
	if health.State != routingStateUnsupported || health.Ready || health.Partial {
		t.Fatalf("headless health = %+v, want conclusive unsupported", health)
	}
}

func newFakeLinuxRoutingHost(commands ...string) *fakeLinuxRoutingHost {
	available := make(map[string]bool, len(commands))
	for _, command := range commands {
		available[command] = true
	}
	return &fakeLinuxRoutingHost{
		available: available,
		manager:   make(map[string]string),
		gnomeMode: "none",
		kdeType:   "0",
	}
}

func (f *fakeLinuxRoutingHost) lookPath(name string) (string, error) {
	if !f.available[name] {
		return "", fmt.Errorf("%s is unavailable", name)
	}
	return "/mock/bin/" + name, nil
}

func (f *fakeLinuxRoutingHost) run(name string, args ...string) (string, error) {
	command := filepath.Base(name) + " " + strings.Join(args, " ")
	f.commands = append(f.commands, command)
	if f.failCount > 0 && strings.Contains(command, f.failMatch) {
		f.failCount--
		return "", errors.New("injected command failure")
	}

	switch filepath.Base(name) {
	case "gsettings":
		if len(args) != 3 && len(args) != 4 {
			return "", fmt.Errorf("unexpected gsettings arguments: %v", args)
		}
		if args[0] == "get" {
			switch args[2] {
			case "mode":
				return strconv.Quote(f.gnomeMode) + "\n", nil
			case "autoconfig-url":
				return strconv.Quote(f.gnomePAC) + "\n", nil
			}
		}
		if args[0] == "set" && len(args) == 4 {
			switch args[2] {
			case "mode":
				f.gnomeMode = args[3]
			case "autoconfig-url":
				f.gnomePAC = args[3]
			default:
				return "", fmt.Errorf("unknown GNOME key %q", args[2])
			}
			return "", nil
		}
	case "kreadconfig5", "kreadconfig6":
		key := fakeLinuxFlagValue(args, "--key")
		switch key {
		case linuxKDEProxyTypeKey:
			return f.kdeType + "\n", nil
		case linuxKDEPACKey:
			return f.kdePAC + "\n", nil
		}
	case "kwriteconfig5", "kwriteconfig6":
		keyIndex := fakeLinuxFlagIndex(args, "--key")
		if keyIndex < 0 || keyIndex+2 >= len(args) {
			return "", fmt.Errorf("unexpected kwriteconfig arguments: %v", args)
		}
		key := args[keyIndex+1]
		if args[keyIndex+2] == "--delete" {
			switch key {
			case linuxKDEProxyTypeKey:
				f.kdeType = ""
			case linuxKDEPACKey:
				f.kdePAC = ""
			}
			return "", nil
		}
		value := args[keyIndex+2]
		switch key {
		case linuxKDEProxyTypeKey:
			f.kdeType = value
		case linuxKDEPACKey:
			f.kdePAC = value
		default:
			return "", fmt.Errorf("unknown KDE key %q", key)
		}
		return "", nil
	case "systemctl":
		if len(args) < 2 || args[0] != "--user" {
			return "", fmt.Errorf("unexpected systemctl arguments: %v", args)
		}
		switch args[1] {
		case "show-environment":
			lines := make([]string, 0, len(f.manager))
			for name, value := range f.manager {
				lines = append(lines, name+"="+value)
			}
			sort.Strings(lines)
			return strings.Join(lines, "\n") + "\n", nil
		case "set-environment":
			for _, assignment := range args[2:] {
				name, value, ok := strings.Cut(assignment, "=")
				if !ok {
					return "", fmt.Errorf("invalid environment assignment %q", assignment)
				}
				f.manager[name] = value
			}
			return "", nil
		case "unset-environment":
			for _, name := range args[2:] {
				delete(f.manager, name)
			}
			return "", nil
		}
	}
	return "", fmt.Errorf("unexpected command: %s", command)
}

func fakeLinuxFlagIndex(args []string, name string) int {
	for index, arg := range args {
		if arg == name {
			return index
		}
	}
	return -1
}

func fakeLinuxFlagValue(args []string, name string) string {
	index := fakeLinuxFlagIndex(args, name)
	if index < 0 || index+1 >= len(args) {
		return ""
	}
	return args[index+1]
}

func installLinuxRoutingTestHooks(t *testing.T, host *fakeLinuxRoutingHost, desktop string) string {
	t.Helper()
	configRoot := t.TempDir()
	oldRun := linuxRoutingRunCommand
	oldLookPath := linuxRoutingLookPath
	oldGetenv := linuxRoutingGetenv
	oldConfigDir := linuxRoutingUserConfigDir
	oldHomeDir := linuxRoutingUserHomeDir
	oldBundlePath := linuxRoutingCABundlePath
	oldValidateTrust := linuxRoutingValidateTrust
	linuxRoutingRunCommand = host.run
	linuxRoutingLookPath = host.lookPath
	linuxRoutingGetenv = func(name string) string {
		if name == "XDG_CURRENT_DESKTOP" {
			return desktop
		}
		if name == "KDE_SESSION_VERSION" && strings.Contains(strings.ToLower(desktop), "kde") {
			return "6"
		}
		return ""
	}
	linuxRoutingUserConfigDir = func() (string, error) { return configRoot, nil }
	linuxRoutingUserHomeDir = func() (string, error) { return filepath.Dir(configRoot), nil }
	bundlePath := filepath.Join(configRoot, "distro-ca-bundle.pem")
	linuxRoutingCABundlePath = func() (string, error) { return bundlePath, nil }
	linuxRoutingValidateTrust = func(gotBundle, caCertPath string) error {
		if gotBundle != bundlePath || caCertPath == "" {
			return fmt.Errorf("unexpected trust validation bundle=%q CA=%q", gotBundle, caCertPath)
		}
		return nil
	}
	t.Cleanup(func() {
		linuxRoutingRunCommand = oldRun
		linuxRoutingLookPath = oldLookPath
		linuxRoutingGetenv = oldGetenv
		linuxRoutingUserConfigDir = oldConfigDir
		linuxRoutingUserHomeDir = oldHomeDir
		linuxRoutingCABundlePath = oldBundlePath
		linuxRoutingValidateTrust = oldValidateTrust
	})
	return configRoot
}

func installNativeLinuxRoutingTrustBundle(t *testing.T, configRoot string) (*WFCA, string) {
	t.Helper()
	systemBundlePath, err := resolveLinuxRoutingCABundlePath()
	if err != nil {
		t.Fatal(err)
	}
	systemBundle, err := os.ReadFile(systemBundlePath)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreateCA(filepath.Join(configRoot, "wcf-state"))
	if err != nil {
		t.Fatal(err)
	}
	aggregatePath := filepath.Join(configRoot, "wcf-system-ca-bundle.pem")
	aggregate := append(append([]byte(nil), systemBundle...), '\n')
	aggregate = append(aggregate, ca.CertPEM()...)
	if err := os.WriteFile(aggregatePath, aggregate, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateLinuxRoutingCABundle(aggregatePath, ca.CertPath()); err != nil {
		t.Fatalf("combined Linux trust bundle does not trust WCF: %v", err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(aggregate) {
		t.Fatal("combined Linux trust bundle did not contain certificates")
	}
	wcfLeaf, err := ca.LeafCert("api.openai.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wcfLeaf.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "api.openai.com"}); err != nil {
		t.Fatalf("combined Linux trust bundle rejected a WCF MITM leaf: %v", err)
	}
	publicRootVerified := false
	for remaining := systemBundle; len(strings.TrimSpace(string(remaining))) > 0; {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil || !certificate.IsCA {
			continue
		}
		if _, verifyErr := certificate.Verify(x509.VerifyOptions{
			Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); verifyErr == nil {
			publicRootVerified = true
			break
		}
	}
	if !publicRootVerified {
		t.Fatal("combined Linux trust bundle did not retain a verifiable distro public root")
	}

	oldBundlePath := linuxRoutingCABundlePath
	linuxRoutingCABundlePath = func() (string, error) { return aggregatePath, nil }
	t.Cleanup(func() { linuxRoutingCABundlePath = oldBundlePath })
	return ca, aggregatePath
}

func linuxRoutingCommandEnvironment(values map[string]string) []string {
	environment := os.Environ()
	for _, name := range append(append([]string(nil), linuxEnvironmentNames...), "ALL_PROXY", "all_proxy") {
		environment = replaceLinuxCommandEnvironment(environment, name, "")
	}
	for name, value := range values {
		environment = replaceLinuxCommandEnvironment(environment, name, value)
	}
	return environment
}

func TestLinuxGNOMERoutingLifecycle(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "ubuntu:GNOME")
	caPath := filepath.Join(configRoot, "CA material", "wfca.crt")

	if !systemProxySupported() {
		t.Fatal("GNOME plus a systemd user manager should support automatic routing")
	}
	if err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err != nil {
		t.Fatal(err)
	}
	if host.gnomeMode != "auto" || host.gnomePAC != "http://127.0.0.1:8401/proxy.pac" {
		t.Fatalf("GNOME routing = mode %q PAC %q", host.gnomeMode, host.gnomePAC)
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if host.manager[name] != "http://127.0.0.1:8400" {
			t.Fatalf("%s = %q", name, host.manager[name])
		}
	}
	if host.manager["NODE_EXTRA_CA_CERTS"] != caPath {
		t.Fatalf("NODE_EXTRA_CA_CERTS = %q", host.manager["NODE_EXTRA_CA_CERTS"])
	}
	bundlePath := filepath.Join(configRoot, "distro-ca-bundle.pem")
	for _, name := range []string{"REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
		if host.manager[name] != bundlePath {
			t.Fatalf("%s = %q", name, host.manager[name])
		}
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		if host.manager[name] != linuxLoopbackNoProxy {
			t.Fatalf("%s = %q", name, host.manager[name])
		}
	}
	if health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); !health.Ready || health.State != routingStateReady {
		t.Fatalf("routing health = %+v", health)
	}

	environmentPath := filepath.Join(configRoot, "environment.d", linuxEnvironmentFileName)
	_, values, owned, err := readLinuxEnvironmentFile(environmentPath)
	if err != nil || !owned || values["HTTP_PROXY"] != "http://127.0.0.1:8400" || values["SSL_CERT_FILE"] != bundlePath {
		t.Fatalf("managed environment file: owned=%v values=%v err=%v", owned, values, err)
	}

	if err := clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err != nil {
		t.Fatal(err)
	}
	if host.gnomeMode != "none" || host.gnomePAC != "" {
		t.Fatalf("GNOME routing survived cleanup: mode %q PAC %q", host.gnomeMode, host.gnomePAC)
	}
	for _, name := range linuxEnvironmentNames {
		if host.manager[name] != "" {
			t.Fatalf("%s survived cleanup: %q", name, host.manager[name])
		}
	}
	if _, err := os.Stat(environmentPath); !os.IsNotExist(err) {
		t.Fatalf("managed environment file survived cleanup: %v", err)
	}
}

func TestLinuxKDERoutingLifecycle(t *testing.T) {
	host := newFakeLinuxRoutingHost("kreadconfig6", "kwriteconfig6", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "KDE:Plasma")
	caPath := filepath.Join(configRoot, "ca", "wfca.crt")

	if err := setSystemProxy("localhost:8400", "localhost:8401", caPath); err != nil {
		t.Fatal(err)
	}
	if host.kdeType != "2" || host.kdePAC != "http://localhost:8401/proxy.pac" {
		t.Fatalf("KDE routing = type %q PAC %q", host.kdeType, host.kdePAC)
	}
	if health := inspectLinuxSystemProxy("localhost:8400", "localhost:8401", caPath); !health.Ready {
		t.Fatalf("routing health = %+v", health)
	}
	if err := clearSystemProxy("localhost:8400", "localhost:8401", caPath); err != nil {
		t.Fatal(err)
	}
	if host.kdeType != "0" || host.kdePAC != "" {
		t.Fatalf("KDE routing survived cleanup: type %q PAC %q", host.kdeType, host.kdePAC)
	}
}

func TestLinuxKDERoutingRequiresMatchingSessionVersion(t *testing.T) {
	host := newFakeLinuxRoutingHost("kreadconfig5", "kwriteconfig5", "kreadconfig6", "kwriteconfig6", "systemctl")
	installLinuxRoutingTestHooks(t, host, "KDE:Plasma")

	linuxRoutingGetenv = func(name string) string {
		if name == "XDG_CURRENT_DESKTOP" {
			return "KDE"
		}
		return ""
	}
	if systemProxySupported() {
		t.Fatal("KDE without KDE_SESSION_VERSION was treated as supported")
	}

	linuxRoutingGetenv = func(name string) string {
		switch name {
		case "XDG_CURRENT_DESKTOP":
			return "KDE"
		case "KDE_SESSION_VERSION":
			return "5"
		default:
			return ""
		}
	}
	desktop, ok := detectLinuxDesktopBackend()
	if !ok || filepath.Base(desktop.readCommand) != "kreadconfig5" || filepath.Base(desktop.writeCommand) != "kwriteconfig5" {
		t.Fatalf("KDE 5 backend = %+v, supported=%v", desktop, ok)
	}
}

func TestLinuxRoutingRefusesForeignDesktopAndEnvironmentState(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*fakeLinuxRoutingHost)
		wantCode  string
	}{
		{
			name: "foreign PAC",
			configure: func(host *fakeLinuxRoutingHost) {
				host.gnomeMode = "auto"
				host.gnomePAC = "https://corp.example/proxy.pac"
			},
			wantCode: "foreign_pac_deployment_blocked",
		},
		{
			name: "manual desktop proxy",
			configure: func(host *fakeLinuxRoutingHost) {
				host.gnomeMode = "manual"
			},
			wantCode: "foreign_manual_proxy_deployment_blocked",
		},
		{
			name: "systemd environment",
			configure: func(host *fakeLinuxRoutingHost) {
				host.manager["HTTPS_PROXY"] = "http://corp-proxy.example:3128"
			},
			wantCode: "foreign_environment_deployment_blocked",
		},
		{
			name: "lowercase systemd environment",
			configure: func(host *fakeLinuxRoutingHost) {
				host.manager["http_proxy"] = "http://corp-proxy.example:3128"
			},
			wantCode: "foreign_environment_deployment_blocked",
		},
		{
			name: "no proxy environment",
			configure: func(host *fakeLinuxRoutingHost) {
				host.manager["NO_PROXY"] = "localhost,127.0.0.1,corp.example"
			},
			wantCode: "foreign_environment_deployment_blocked",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host := newFakeLinuxRoutingHost("gsettings", "systemctl")
			configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
			test.configure(host)
			err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", filepath.Join(configRoot, "ca.crt"))
			var setupErr *systemProxySetupError
			if !errors.As(err, &setupErr) || setupErr.Code != test.wantCode {
				t.Fatalf("error = %v, want code %s", err, test.wantCode)
			}
			if _, statErr := os.Stat(filepath.Join(configRoot, "environment.d", linuxEnvironmentFileName)); !os.IsNotExist(statErr) {
				t.Fatalf("foreign-state refusal wrote an environment file: %v", statErr)
			}
		})
	}
}

func TestLinuxRoutingRefusesForeignReservedEnvironmentFile(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
	environmentPath := filepath.Join(configRoot, "environment.d", linuxEnvironmentFileName)
	if err := os.MkdirAll(filepath.Dir(environmentPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(environmentPath, []byte("HTTP_PROXY=http://corp.example:3128\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", filepath.Join(configRoot, "ca.crt"))
	var setupErr *systemProxySetupError
	if !errors.As(err, &setupErr) || setupErr.Code != "foreign_environment_deployment_blocked" {
		t.Fatalf("error = %v", err)
	}
	data, readErr := os.ReadFile(environmentPath)
	if readErr != nil || string(data) != "HTTP_PROXY=http://corp.example:3128\n" {
		t.Fatalf("foreign environment file changed: data=%q err=%v", data, readErr)
	}
}

func TestLinuxRoutingRollsBackEveryLayerWhenDesktopCommitFails(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
	host.failMatch = "gsettings set org.gnome.system.proxy mode auto"
	host.failCount = 1
	caPath := filepath.Join(configRoot, "CA path with spaces", "wfca.crt")

	if err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err == nil {
		t.Fatal("injected desktop failure succeeded")
	}
	if host.gnomeMode != "none" || host.gnomePAC != "" {
		t.Fatalf("desktop rollback = mode %q PAC %q", host.gnomeMode, host.gnomePAC)
	}
	for _, name := range linuxEnvironmentNames {
		if host.manager[name] != "" {
			t.Fatalf("systemd rollback left %s=%q", name, host.manager[name])
		}
	}
	environmentPath := filepath.Join(configRoot, "environment.d", linuxEnvironmentFileName)
	if _, err := os.Stat(environmentPath); !os.IsNotExist(err) {
		t.Fatalf("environment-file rollback failed: %v", err)
	}
	for _, command := range host.commands {
		if strings.Contains(command, "sh -c") || strings.HasPrefix(command, "sh ") {
			t.Fatalf("routing used a command shell: %s", command)
		}
	}
}

func TestLinuxRoutingCleanupLeavesSubsequentForeignChangesAlone(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
	caPath := filepath.Join(configRoot, "ca", "wfca.crt")
	if err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err != nil {
		t.Fatal(err)
	}

	host.gnomePAC = "https://corp.example/proxy.pac"
	host.manager["HTTP_PROXY"] = "http://corp-proxy.example:3128"
	environmentPath := filepath.Join(configRoot, "environment.d", linuxEnvironmentFileName)
	_, fileValues, owned, err := readLinuxEnvironmentFile(environmentPath)
	if err != nil || !owned {
		t.Fatalf("read managed environment before user change: owned=%v err=%v", owned, err)
	}
	fileValues["REQUESTS_CA_BUNDLE"] = "/etc/corp/public-and-private-roots.pem"
	fileValues["SSL_CERT_FILE"] = "/etc/corp/public-and-private-roots.pem"
	if err := writeLinuxEnvironmentFile(environmentPath, renderLinuxEnvironmentFile(fileValues)); err != nil {
		t.Fatal(err)
	}
	if err := clearSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err == nil {
		t.Fatal("cleanup reported success with retained WCF environment values")
	}
	if host.gnomeMode != "auto" || host.gnomePAC != "https://corp.example/proxy.pac" {
		t.Fatalf("cleanup changed the foreign desktop PAC: mode=%q PAC=%q", host.gnomeMode, host.gnomePAC)
	}
	if host.manager["HTTP_PROXY"] != "http://corp-proxy.example:3128" {
		t.Fatalf("cleanup changed foreign HTTP_PROXY: %q", host.manager["HTTP_PROXY"])
	}
	if host.manager["HTTPS_PROXY"] != "" {
		t.Fatalf("cleanup retained owned HTTPS_PROXY: %q", host.manager["HTTPS_PROXY"])
	}
	if host.manager["REQUESTS_CA_BUNDLE"] == "" || host.manager["SSL_CERT_FILE"] == "" ||
		host.manager["NO_PROXY"] == "" || host.manager["no_proxy"] == "" {
		t.Fatalf("cleanup claimed generic environment values without exact file ownership: %v", host.manager)
	}
	_, afterValues, afterOwned, err := readLinuxEnvironmentFile(environmentPath)
	if err != nil || !afterOwned || afterValues["SSL_CERT_FILE"] != "/etc/corp/public-and-private-roots.pem" {
		t.Fatalf("cleanup changed subsequently edited environment file: owned=%v values=%v err=%v", afterOwned, afterValues, err)
	}
	health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath)
	if health.State != routingStatePartial || !health.Partial || health.Ready {
		t.Fatalf("retained mixed WCF environment was not classified partial: %+v", health)
	}
}

func TestLinuxRoutingInspectionTreatsEitherDurableEnvironmentLayerAsPartial(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*testing.T, *fakeLinuxRoutingHost, string)
	}{
		{
			name: "environment file remains after manager cleanup",
			mutate: func(_ *testing.T, host *fakeLinuxRoutingHost, _ string) {
				host.manager = make(map[string]string)
			},
		},
		{
			name: "manager remains after environment file cleanup",
			mutate: func(t *testing.T, _ *fakeLinuxRoutingHost, environmentPath string) {
				if err := os.Remove(environmentPath); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "environment file remains after ownership marker removal",
			mutate: func(t *testing.T, host *fakeLinuxRoutingHost, environmentPath string) {
				host.manager = make(map[string]string)
				contents, err := os.ReadFile(environmentPath)
				if err != nil {
					t.Fatal(err)
				}
				withoutMarker := strings.TrimPrefix(string(contents), linuxEnvironmentFileHeader)
				if withoutMarker == string(contents) {
					t.Fatal("managed environment fixture lacked its ownership marker")
				}
				if err := os.WriteFile(environmentPath, []byte(withoutMarker), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			host := newFakeLinuxRoutingHost("gsettings", "systemctl")
			configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
			caPath := filepath.Join(configRoot, "ca", "wfca.crt")
			if err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err != nil {
				t.Fatal(err)
			}
			host.gnomeMode = "none"
			host.gnomePAC = ""
			environmentPath := filepath.Join(configRoot, "environment.d", linuxEnvironmentFileName)
			test.mutate(t, host, environmentPath)

			health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath)
			if health.State != routingStatePartial || !health.Partial || health.Ready {
				t.Fatalf("retained WCF environment was not classified partial: %+v", health)
			}
		})
	}
}

func TestLinuxRoutingInspectionDoesNotHideManagerResidueWithoutDesktop(t *testing.T) {
	host := newFakeLinuxRoutingHost("systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "")
	caPath := filepath.Join(configRoot, "ca", "wfca.crt")
	host.manager["HTTP_PROXY"] = "http://127.0.0.1:8400"

	health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath)
	if health.State != routingStatePartial || !health.Partial || health.Ready {
		t.Fatalf("desktop-less WCF manager residue was not classified partial: %+v", health)
	}
}

func TestLinuxRoutingRejectsSystemBundleWithoutExactWCFRoot(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
	wcf, err := LoadOrCreateCA(filepath.Join(configRoot, "wcf"))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := LoadOrCreateCA(filepath.Join(configRoot, "foreign"))
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(configRoot, "distro-ca-bundle.pem")
	if err := os.WriteFile(bundlePath, foreign.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	linuxRoutingValidateTrust = validateLinuxRoutingCABundle
	if err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", wcf.CertPath()); err == nil {
		t.Fatal("routing accepted a distro aggregate without the exact WCF CA")
	}
	if len(host.commands) != 2 { // the read-only GNOME preflight only
		t.Fatalf("failed trust preflight mutated routing: %v", host.commands)
	}
}

func TestLinuxRoutingInspectionFailsClosedWhenAggregateLosesWCFRoot(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl")
	configRoot := installLinuxRoutingTestHooks(t, host, "GNOME")
	caPath := filepath.Join(configRoot, "ca", "wfca.crt")
	if err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath); err != nil {
		t.Fatal(err)
	}
	linuxRoutingValidateTrust = func(_, _ string) error { return errors.New("injected missing WCF root") }
	health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", caPath)
	if health.State != routingStateError || health.Code != "routing_inspection_failed" || health.Ready {
		t.Fatalf("routing remained ready after aggregate trust loss: %+v", health)
	}
}

func TestLinuxRoutingRequiresUnambiguousSupportedDesktop(t *testing.T) {
	host := newFakeLinuxRoutingHost("gsettings", "systemctl", "kreadconfig6", "kwriteconfig6")
	configRoot := installLinuxRoutingTestHooks(t, host, "GNOME:KDE")
	if systemProxySupported() {
		t.Fatal("ambiguous desktop session was treated as supported")
	}
	health := inspectLinuxSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", filepath.Join(configRoot, "ca.crt"))
	if health.State != routingStateUnsupported {
		t.Fatalf("health = %+v", health)
	}
	err := setSystemProxy("127.0.0.1:8400", "127.0.0.1:8401", filepath.Join(configRoot, "ca.crt"))
	var setupErr *systemProxySetupError
	if !errors.As(err, &setupErr) || setupErr.Code != "routing_unsupported" {
		t.Fatalf("error = %v", err)
	}
}

func TestLinuxNativeGNOMERoutingLifecycle(t *testing.T) {
	if os.Getenv("WCF_TEST_NATIVE_LINUX_ROUTING") != "1" {
		t.Skip("set WCF_TEST_NATIVE_LINUX_ROUTING=1 in a disposable GNOME/systemd user session")
	}
	configRoot := t.TempDir()
	t.Setenv("XDG_CURRENT_DESKTOP", "GNOME")
	t.Setenv("DESKTOP_SESSION", "gnome")
	for _, name := range linuxEnvironmentNames {
		t.Setenv(name, "")
	}

	desktop, ok := detectLinuxDesktopBackend()
	if !ok || desktop.kind != linuxDesktopGNOME {
		t.Fatal("native GNOME routing dependencies are unavailable")
	}
	systemctl, err := linuxRoutingLookPath("systemctl")
	if err != nil {
		t.Fatal(err)
	}
	desktopBefore, observation, err := inspectLinuxDesktop(desktop, "127.0.0.1:18401")
	if err != nil {
		t.Fatal(err)
	}
	if observation.foreignPAC || observation.foreignManual {
		t.Fatalf("disposable native test session has foreign routing: %+v", observation)
	}
	managerBefore, err := readLinuxSystemdEnvironment(systemctl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = restoreLinuxDesktop(desktop, desktopBefore)
		_ = restoreLinuxSystemdEnvironment(systemctl, managerBefore)
	})
	oldConfigDir := linuxRoutingUserConfigDir
	linuxRoutingUserConfigDir = func() (string, error) { return configRoot, nil }
	t.Cleanup(func() { linuxRoutingUserConfigDir = oldConfigDir })

	ca, aggregatePath := installNativeLinuxRoutingTrustBundle(t, configRoot)
	caPath := ca.CertPath()
	var proxyRequests atomic.Int32
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyRequests.Add(1)
		_, _ = w.Write([]byte("through-wcf-proxy"))
	}))
	defer proxyServer.Close()
	parsedProxy, err := url.Parse(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := parsedProxy.Host
	if err := setSystemProxy(proxyAddr, "127.0.0.1:18401", caPath); err != nil {
		t.Fatal(err)
	}
	if health := inspectLinuxSystemProxy(proxyAddr, "127.0.0.1:18401", caPath); !health.Ready {
		t.Fatalf("native routing health = %+v", health)
	}
	manager, err := readLinuxSystemdEnvironment(systemctl)
	if err != nil {
		t.Fatal(err)
	}
	if manager["NODE_EXTRA_CA_CERTS"] != caPath || manager["REQUESTS_CA_BUNDLE"] != aggregatePath ||
		manager["SSL_CERT_FILE"] != aggregatePath || manager["http_proxy"] != "http://"+proxyAddr ||
		manager["https_proxy"] != "http://"+proxyAddr || manager["NO_PROXY"] != linuxLoopbackNoProxy ||
		manager["no_proxy"] != linuxLoopbackNoProxy {
		t.Fatalf("native systemd routing environment is incomplete: %v", manager)
	}
	if curl, lookErr := exec.LookPath("curl"); lookErr == nil {
		curlEnvironment := linuxRoutingCommandEnvironment(manager)
		// curl deliberately ignores uppercase HTTP_PROXY. A broken uppercase
		// value proves that this request succeeds through owned http_proxy.
		curlEnvironment = replaceLinuxCommandEnvironment(curlEnvironment, "HTTP_PROXY", "http://127.0.0.1:1")
		command := exec.Command(curl, "--fail", "--silent", "--show-error", "--max-time", "5",
			"http://routing-proof.invalid/through-env")
		command.Env = curlEnvironment
		out, curlErr := command.CombinedOutput()
		if curlErr != nil || string(out) != "through-wcf-proxy" || proxyRequests.Load() != 1 {
			t.Fatalf("curl did not use lowercase proxy environment: output=%q requests=%d err=%v", out, proxyRequests.Load(), curlErr)
		}

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("direct-loopback"))
		}))
		defer origin.Close()
		command = exec.Command(curl, "--fail", "--silent", "--show-error", "--max-time", "5", origin.URL)
		command.Env = curlEnvironment
		out, curlErr = command.CombinedOutput()
		if curlErr != nil || string(out) != "direct-loopback" || proxyRequests.Load() != 1 {
			t.Fatalf("curl did not honor loopback no_proxy: output=%q proxy_requests=%d err=%v", out, proxyRequests.Load(), curlErr)
		}
	}
	if generator := "/usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator"; fileExists(generator) {
		command := exec.Command(generator)
		command.Env = replaceLinuxCommandEnvironment(os.Environ(), "XDG_CONFIG_HOME", configRoot)
		out, generatorErr := command.CombinedOutput()
		if generatorErr != nil || !strings.Contains(string(out), "HTTP_PROXY=http://"+proxyAddr) ||
			!strings.Contains(string(out), "http_proxy=http://"+proxyAddr) ||
			!strings.Contains(string(out), "SSL_CERT_FILE="+aggregatePath) {
			t.Fatalf("environment.d generator output=%q err=%v", out, generatorErr)
		}
	}
	if err := clearSystemProxy(proxyAddr, "127.0.0.1:18401", caPath); err != nil {
		t.Fatal(err)
	}
	if health := inspectLinuxSystemProxy(proxyAddr, "127.0.0.1:18401", caPath); health.Ready || health.Partial || health.State != routingStateInactive {
		t.Fatalf("native routing survived cleanup: %+v", health)
	}
}

func TestLinuxNativeKDERoutingLifecycle(t *testing.T) {
	if os.Getenv("WCF_TEST_NATIVE_LINUX_ROUTING") != "1" {
		t.Skip("set WCF_TEST_NATIVE_LINUX_ROUTING=1 in a disposable KDE/systemd user session")
	}
	if _, readErr := exec.LookPath("kreadconfig6"); readErr != nil {
		if _, readErr = exec.LookPath("kreadconfig5"); readErr != nil {
			t.Skip("KDE configuration utilities are not installed")
		}
	}
	configRoot := t.TempDir()
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("DESKTOP_SESSION", "plasma")
	t.Setenv("KDE_SESSION_VERSION", "6")
	for _, name := range linuxEnvironmentNames {
		t.Setenv(name, "")
	}
	oldConfigDir := linuxRoutingUserConfigDir
	linuxRoutingUserConfigDir = func() (string, error) { return configRoot, nil }
	t.Cleanup(func() { linuxRoutingUserConfigDir = oldConfigDir })

	desktop, ok := detectLinuxDesktopBackend()
	if !ok || desktop.kind != linuxDesktopKDE {
		t.Fatal("native KDE routing dependencies are unavailable")
	}
	systemctl, err := linuxRoutingLookPath("systemctl")
	if err != nil {
		t.Fatal(err)
	}
	desktopBefore, observation, err := inspectLinuxDesktop(desktop, "127.0.0.1:18501")
	if err != nil {
		t.Fatal(err)
	}
	if observation.foreignPAC || observation.foreignManual {
		t.Fatalf("disposable native test session has foreign routing: %+v", observation)
	}
	managerBefore, err := readLinuxSystemdEnvironment(systemctl)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = restoreLinuxDesktop(desktop, desktopBefore)
		_ = restoreLinuxSystemdEnvironment(systemctl, managerBefore)
	})

	ca, _ := installNativeLinuxRoutingTrustBundle(t, configRoot)
	caPath := ca.CertPath()
	if err := setSystemProxy("127.0.0.1:18500", "127.0.0.1:18501", caPath); err != nil {
		t.Fatal(err)
	}
	if health := inspectLinuxSystemProxy("127.0.0.1:18500", "127.0.0.1:18501", caPath); !health.Ready {
		t.Fatalf("native KDE routing health = %+v", health)
	}
	if err := clearSystemProxy("127.0.0.1:18500", "127.0.0.1:18501", caPath); err != nil {
		t.Fatal(err)
	}
	if health := inspectLinuxSystemProxy("127.0.0.1:18500", "127.0.0.1:18501", caPath); health.Ready || health.Partial || health.State != routingStateInactive {
		t.Fatalf("native KDE routing survived cleanup: %+v", health)
	}
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
