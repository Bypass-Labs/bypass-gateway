package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFriendlyCommands(t *testing.T) {
	args, command, err := parseUserCommand([]string{"wcf-client", "enroll", "--tenant-url", "https://gateway.example", "--app-id", "secret"})
	if err != nil || command.kind != userCommandStart {
		t.Fatalf("enroll parse: command=%+v err=%v", command, err)
	}
	if got := strings.Join(args, " "); got != "wcf-client --enroll-only --tenant-url https://gateway.example --app-id secret" {
		t.Fatalf("enroll args = %q", got)
	}

	args, command, err = parseUserCommand([]string{"wcf-client", "run", "--", "codex", "exec", "hello"})
	if err != nil || len(args) != 1 || command.kind != userCommandRun ||
		strings.Join(command.child, " ") != "codex exec hello" {
		t.Fatalf("run parse: args=%v command=%+v err=%v", args, command, err)
	}

	_, command, err = parseUserCommand([]string{"wcf-client", "doctor", "--headless"})
	if err != nil || command.kind != userCommandDoctor || !command.headless {
		t.Fatalf("doctor parse: command=%+v err=%v", command, err)
	}
}

func TestProtectedProcessEnvironmentOverridesProxyAndCA(t *testing.T) {
	env, err := protectedProcessEnvironment(
		[]string{"PATH=/bin", "NO_PROXY=metadata.internal,localhost"},
		"127.0.0.1:8400", "/home/qa/.wcf/ca/wfca.crt",
	)
	if err != nil {
		t.Fatal(err)
	}
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, want := range []string{
		"\nHTTP_PROXY=http://127.0.0.1:8400\n",
		"\nHTTPS_PROXY=http://127.0.0.1:8400\n",
		"\nSSL_CERT_FILE=/home/qa/.wcf/ca/wfca.crt\n",
		"\nNODE_EXTRA_CA_CERTS=/home/qa/.wcf/ca/wfca.crt\n",
		"\nNO_PROXY=metadata.internal,localhost,127.0.0.1,::1\n",
		"\nno_proxy=localhost,127.0.0.1,::1\n",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("environment missing %q: %v", want, env)
		}
	}
	if _, err := protectedProcessEnvironment(
		[]string{"HTTPS_PROXY=http://foreign"}, "127.0.0.1:8400", "/ca.crt",
	); err == nil {
		t.Fatal("conflicting proxy was silently overwritten")
	}
}

func TestProcessProtectionReady(t *testing.T) {
	caPath := filepath.Join(t.TempDir(), "wfca.crt")
	if err := os.WriteFile(caPath, []byte("test certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !processProtectionReady(true, true, caPath) {
		t.Fatal("ready process mode was rejected")
	}
	for _, tc := range []struct {
		policy bool
		tls    bool
		path   string
	}{{false, true, caPath}, {true, false, caPath}, {true, true, "relative"}, {true, true, filepath.Join(t.TempDir(), "missing")}} {
		if processProtectionReady(tc.policy, tc.tls, tc.path) {
			t.Fatalf("unsafe process mode accepted: %+v", tc)
		}
	}
}

func TestProcessStatusIdentityRequiresConfiguredProxyAndLocalCA(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	status := processStatus{
		ProxyAddr:  cfg.ProxyAddr,
		CACertPath: localCACertPath(),
	}
	if err := validateProcessStatusIdentity(cfg, status); err != nil {
		t.Fatal(err)
	}
	status.ProxyAddr = "127.0.0.1:9400"
	if err := validateProcessStatusIdentity(cfg, status); err == nil {
		t.Fatal("unexpected status proxy endpoint was accepted")
	}
	status.ProxyAddr = cfg.ProxyAddr
	status.CACertPath = filepath.Join(t.TempDir(), "foreign-ca.crt")
	if err := validateProcessStatusIdentity(cfg, status); err == nil {
		t.Fatal("unexpected status CA path was accepted")
	}
}

func TestDoctorFailsWhenRequiredHostRoutingIsNotReady(t *testing.T) {
	status := processStatus{
		Enrolled: true, Authenticated: true, PolicySyncReady: true,
		ProxyActive: true, TLSInspect: true, CACertPath: "/tmp/wfca.crt",
		ProcessEnforcementReady: true, HostRoutingSupported: true,
		HostRoutingReady: false, CoverageMode: "desktop",
	}
	var output strings.Builder
	if code := writeDoctor(status, false, &output); code == 0 {
		t.Fatalf("doctor exit code = 0 for failed host routing; output=%q", output.String())
	}
	if !strings.Contains(output.String(), "FAIL host routing") {
		t.Fatalf("doctor output missing host failure: %q", output.String())
	}
}

func TestCoverageReadinessUsesSelectedMode(t *testing.T) {
	if mode, ready := coverageReadiness(false, false, true); mode != "process" || !ready {
		t.Fatalf("headless selection = %q/%t", mode, ready)
	}
	if mode, ready := coverageReadiness(true, false, true); mode != "desktop" || ready {
		t.Fatalf("desktop must not borrow process readiness = %q/%t", mode, ready)
	}
	if mode, ready := coverageReadiness(true, true, false); mode != "desktop" || !ready {
		t.Fatalf("desktop selection = %q/%t", mode, ready)
	}
}
