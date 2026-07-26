package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type userCommandKind int

const (
	userCommandStart userCommandKind = iota
	userCommandRun
	userCommandDoctor
)

type userCommand struct {
	kind     userCommandKind
	child    []string
	headless bool
}

// parseUserCommand adds friendly subcommands while retaining every legacy
// flag. "enroll" is a spelling alias for the existing bounded enrollment path.
func parseUserCommand(argv []string) ([]string, userCommand, error) {
	command := userCommand{kind: userCommandStart}
	if len(argv) < 2 || strings.HasPrefix(argv[1], "-") {
		return argv, command, nil
	}
	switch argv[1] {
	case "enroll":
		return append([]string{argv[0], "--enroll-only"}, argv[2:]...), command, nil
	case "start":
		rest := argv[2:]
		for len(rest) > 0 {
			switch rest[0] {
			case "--headless":
				command.headless = true
			case "--foreground":
				// Foreground is the existing default.
			default:
				return nil, command, fmt.Errorf("start: unknown argument %q", rest[0])
			}
			rest = rest[1:]
		}
		if command.headless {
			_ = os.Setenv("WCF_HEADLESS", "1")
		}
		return []string{argv[0]}, command, nil
	case "run":
		command.kind = userCommandRun
		rest := argv[2:]
		if len(rest) > 0 && rest[0] == "--" {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			return nil, command, errors.New("run: expected a command after --")
		}
		command.child = append([]string(nil), rest...)
		return []string{argv[0]}, command, nil
	case "doctor":
		command.kind = userCommandDoctor
		rest := argv[2:]
		if len(rest) == 1 && rest[0] == "--headless" {
			command.headless = true
			return []string{argv[0]}, command, nil
		}
		if len(rest) != 0 {
			return nil, command, errors.New("doctor: only --headless is supported")
		}
		return []string{argv[0]}, command, nil
	default:
		return nil, command, fmt.Errorf("unknown command %q", argv[1])
	}
}

type processStatus struct {
	Enrolled                bool   `json:"enrolled"`
	Authenticated           bool   `json:"authenticated"`
	GatewayConnected        bool   `json:"gateway_connected"`
	ProxyActive             bool   `json:"proxy_active"`
	ProxyAddr               string `json:"proxy_addr"`
	TLSInspect              bool   `json:"tls_inspect"`
	CACertPath              string `json:"ca_cert_path"`
	PolicySyncReady         bool   `json:"policy_sync_ready"`
	CoverageMode            string `json:"coverage_mode"`
	ProcessEnforcementReady bool   `json:"process_enforcement_ready"`
	HostRoutingReady        bool   `json:"host_routing_ready"`
	HostRoutingSupported    bool   `json:"host_routing_supported"`
	Ready                   bool   `json:"ready"`
}

func loadProcessStatus() (processStatus, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return processStatus{}, err
	}
	cfg.ApplyDefaults()
	if err := validatePersistedClientAddresses(cfg); err != nil {
		return processStatus{}, fmt.Errorf("validate WCF control endpoints: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("WCF status endpoint must not redirect")
		},
	}
	resp, err := client.Get("http://" + cfg.GetDashboardAddr() + "/api/status")
	if err != nil {
		return processStatus{}, fmt.Errorf("WCF is not running: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return processStatus{}, fmt.Errorf("WCF status returned HTTP %d", resp.StatusCode)
	}
	var status processStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&status); err != nil {
		return processStatus{}, fmt.Errorf("decode WCF status: %w", err)
	}
	if err := validateProcessStatusIdentity(cfg, status); err != nil {
		return processStatus{}, err
	}
	return status, nil
}

func validateProcessStatusIdentity(cfg *Config, status processStatus) error {
	if cfg == nil || status.ProxyAddr != cfg.GetProxyAddr() {
		return errors.New("WCF status reported an unexpected proxy endpoint")
	}
	if status.CACertPath != "" &&
		filepath.Clean(status.CACertPath) != filepath.Clean(localCACertPath()) {
		return errors.New("WCF status reported an unexpected CA certificate path")
	}
	return nil
}

func executeUserCommand(command userCommand, stdout, stderr io.Writer) int {
	status, err := loadProcessStatus()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if command.kind == userCommandDoctor {
		return writeDoctor(status, command.headless, stdout)
	}
	if !status.ProcessEnforcementReady {
		status, err = waitForProcessReady(30 * time.Second)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if !status.ProcessEnforcementReady {
		fmt.Fprintln(stderr, "WCF process-scoped enforcement is not ready; run `wcf-client doctor --headless`")
		return 1
	}
	if filepath.Base(command.child[0]) == "wcf-client" {
		fmt.Fprintln(stderr, "run: refusing recursive wcf-client execution")
		return 2
	}
	child := exec.Command(command.child[0], command.child[1:]...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, stdout, stderr
	childEnv, err := protectedProcessEnvironment(os.Environ(), status.ProxyAddr, status.CACertPath)
	if err != nil {
		fmt.Fprintln(stderr, "run:", err)
		return 2
	}
	child.Env = childEnv
	if err := child.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func waitForProcessReady(timeout time.Duration) (processStatus, error) {
	deadline := time.Now().Add(timeout)
	var status processStatus
	for {
		next, err := loadProcessStatus()
		if err != nil {
			return processStatus{}, err
		}
		status = next
		if status.ProcessEnforcementReady {
			return status, nil
		}
		if !time.Now().Before(deadline) {
			return status, errors.New("WCF process-scoped enforcement did not become ready before the timeout; run `wcf-client doctor --headless`")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func protectedProcessEnvironment(base []string, proxyAddr, caCertPath string) ([]string, error) {
	proxyURL := "http://" + proxyAddr
	values := map[string]string{
		"HTTP_PROXY": proxyURL, "HTTPS_PROXY": proxyURL,
		"http_proxy": proxyURL, "https_proxy": proxyURL,
		"SSL_CERT_FILE": caCertPath, "REQUESTS_CA_BUNDLE": caCertPath,
		"NODE_EXTRA_CA_CERTS": caCertPath,
	}
	noProxyValues := map[string]string{}
	out := make([]string, 0, len(base)+len(values))
	for _, entry := range base {
		parts := strings.SplitN(entry, "=", 2)
		if (parts[0] == "NO_PROXY" || parts[0] == "no_proxy") && len(parts) == 2 {
			noProxyValues[parts[0]] = appendLoopbackNoProxy(parts[1])
			continue
		}
		want, protected := values[parts[0]]
		if protected && len(parts) == 2 && parts[1] != "" && parts[1] != want {
			return nil, fmt.Errorf("%s already has a conflicting value; clear it explicitly before using WCF", parts[0])
		}
		if !protected {
			out = append(out, entry)
		}
	}
	for name, value := range values {
		out = append(out, name+"="+value)
	}
	for _, name := range []string{"NO_PROXY", "no_proxy"} {
		value := noProxyValues[name]
		if value == "" {
			value = "localhost,127.0.0.1,::1"
		}
		out = append(out, name+"="+value)
	}
	return out, nil
}

func appendLoopbackNoProxy(current string) string {
	parts := strings.Split(current, ",")
	seen := make(map[string]bool, len(parts)+3)
	out := make([]string, 0, len(parts)+3)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" && !seen[part] {
			seen[part] = true
			out = append(out, part)
		}
	}
	for _, loopback := range []string{"localhost", "127.0.0.1", "::1"} {
		if !seen[loopback] {
			out = append(out, loopback)
		}
	}
	return strings.Join(out, ",")
}

func writeDoctor(status processStatus, headless bool, out io.Writer) int {
	checks := []struct {
		name string
		pass bool
	}{
		{"enrollment", status.Enrolled},
		{"gateway authentication", status.Authenticated},
		{"signed policy", status.PolicySyncReady},
		{"local proxy", status.ProxyActive},
		{"local TLS CA", status.TLSInspect && filepath.IsAbs(status.CACertPath)},
		{"process-scoped enforcement", status.ProcessEnforcementReady},
	}
	code := 0
	for _, check := range checks {
		label := "PASS"
		if !check.pass {
			label, code = "FAIL", 1
		}
		fmt.Fprintf(out, "%s %s\n", label, check.name)
	}
	if headless && !status.HostRoutingSupported {
		fmt.Fprintln(out, "SKIP desktop routing — no supported GUI session detected")
	} else {
		label := "PASS"
		if !status.HostRoutingReady {
			label, code = "FAIL", 1
		}
		fmt.Fprintf(out, "%s host routing\n", label)
	}
	fmt.Fprintf(out, "coverage_mode=%s ready=%t\n", status.CoverageMode, status.Ready)
	return code
}
