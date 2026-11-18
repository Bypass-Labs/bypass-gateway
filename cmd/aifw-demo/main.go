// Command aifw-demo is the Meridian Regional Bank sales demo — a single binary that
// boots a fake upstream LLM, the real AI Firewall proxy, and a small web UI
// on one URL so a prospect can see the RBAC pipeline in action without any
// setup.
//
// DO NOT EXPOSE THIS BINARY TO THE PUBLIC INTERNET. It seeds deterministic
// credentials from configs/demo/ and runs with rate limits relaxed.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	// Load one private configuration file before resolving flag defaults.
	// Exported environment values always win, including explicitly empty ones.
	if err := loadEnvFile(); err != nil {
		fmt.Fprintln(os.Stderr, "aifw-demo: load environment file:", err)
		os.Exit(1)
	}
	trustedProxyPrefixes = configuredTrustedProxyPrefixes()
	var (
		addr         = flag.String("addr", demoEnvDefault("AIFW_DEMO_ADDR", "127.0.0.1:8081"), "demo UI + API listen address (AIFW_DEMO_ADDR)")
		firewallAddr = flag.String("firewall-addr", demoEnvDefault("AIFW_DEMO_FIREWALL_ADDR", "127.0.0.1:0"), "firewall proxy listen address; 0 = random (AIFW_DEMO_FIREWALL_ADDR)")
		fakeLLMAddr  = flag.String("fake-llm-addr", demoEnvDefault("AIFW_DEMO_FAKE_LLM_ADDR", "127.0.0.1:0"), "fake upstream listen address; 0 = random (AIFW_DEMO_FAKE_LLM_ADDR)")
		configsDir   = flag.String("configs", demoEnvDefault("AIFW_DEMO_CONFIGS_DIR", "configs/demo"), "demo YAML directory (AIFW_DEMO_CONFIGS_DIR)")
	)
	flag.Parse()

	if code := run(*addr, *firewallAddr, *fakeLLMAddr, *configsDir); code != 0 {
		os.Exit(code)
	}
}

func demoEnvDefault(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

const (
	demoEnvFileName     = ".env"
	maxDemoEnvFileBytes = int64(1 << 20)
	maxDemoEnvLineBytes = 64 << 10
)

type demoEnvEntry struct {
	key   string
	value string
}

// loadEnvFile selects AIFW_ENV_FILE, or discovers .env with .env.demo as a
// compatibility fallback. Files are never merged. An explicit path is required
// to exist; auto-discovery is optional for environment-only deployments.
func loadEnvFile() error {
	if os.Getenv("AIFW_DEMO_IGNORE_ENV_FILE") == "1" {
		return nil
	}
	if path := strings.TrimSpace(os.Getenv("AIFW_ENV_FILE")); path != "" {
		return loadDemoEnvFile(path)
	}
	return loadEnvFileFromRoots(demoEnvSearchRoots())
}

func demoEnvSearchRoots() []string {
	var roots []string
	if exe, err := os.Executable(); err == nil {
		roots = append(roots, filepath.Dir(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}
	return roots
}

func loadEnvFileFromRoots(roots []string) error {
	path, err := findDemoEnvFile(roots)
	if err != nil || path == "" {
		return err
	}
	return loadDemoEnvFile(path)
}

func findDemoEnvFile(roots []string) (string, error) {
	for _, name := range []string{demoEnvFileName, ".env.demo"} {
		for _, root := range roots {
			if strings.TrimSpace(root) == "" {
				continue
			}
			dir := root
			for range 3 { // dir, parent, grandparent
				candidate := filepath.Join(dir, name)
				if _, err := os.Lstat(candidate); err == nil {
					return candidate, nil
				} else if !errors.Is(err, os.ErrNotExist) {
					return "", fmt.Errorf("inspect %s: %w", candidate, err)
				}
				dir = filepath.Dir(dir)
			}
		}
	}
	return "", nil
}

func loadDemoEnvFile(path string) error {
	return loadDemoEnvFileWithOpen(path, os.Open)
}

func loadDemoEnvFileWithOpen(path string, openFile func(string) (*os.File, error)) error {
	before, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	if err := validateDemoEnvFile(path, before); err != nil {
		return err
	}

	f, err := openFile(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()

	opened, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect open %s: %w", path, err)
	}
	if !os.SameFile(before, opened) {
		return fmt.Errorf("inspect %s: file changed while opening", path)
	}
	if err := validateDemoEnvFile(path, opened); err != nil {
		return err
	}

	limited := &io.LimitedReader{R: f, N: maxDemoEnvFileBytes + 1}
	entries, parseErr := parseDemoEnvFile(limited)
	if parseErr == nil && limited.N == 0 {
		parseErr = fmt.Errorf("read %s: file exceeds %d bytes", path, maxDemoEnvFileBytes)
	}
	closeErr := f.Close()
	closed = true
	if parseErr != nil || closeErr != nil {
		if closeErr != nil {
			closeErr = fmt.Errorf("close %s: %w", path, closeErr)
		}
		return errors.Join(parseErr, closeErr)
	}

	return applyDemoEnv(entries, os.LookupEnv, os.Setenv, os.Unsetenv)
}

func validateDemoEnvFile(path string, info os.FileInfo) error {
	if !info.Mode().IsRegular() || (info.Mode().Perm() != 0o600 && info.Mode().Perm() != 0o400) {
		return fmt.Errorf("inspect %s: environment file must be a private regular file (0600 or 0400)", path)
	}
	if info.Size() > maxDemoEnvFileBytes {
		return fmt.Errorf("inspect %s: file exceeds %d bytes", path, maxDemoEnvFileBytes)
	}
	return nil
}

func parseDemoEnvFile(r io.Reader) ([]demoEnvEntry, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), maxDemoEnvLineBytes)
	entries := make([]demoEnvEntry, 0)
	seen := make(map[string]struct{})
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("parse environment file line %d: expected KEY=VALUE", lineNumber)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !validDemoEnvKey(key) {
			return nil, fmt.Errorf("parse environment file line %d: invalid environment key %q", lineNumber, key)
		}
		if strings.IndexByte(value, 0) >= 0 {
			return nil, fmt.Errorf("parse environment file line %d: value contains a NUL byte", lineNumber)
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("parse environment file line %d: duplicate environment key %q", lineNumber, key)
		}
		if len(value) > 0 && (value[0] == '\'' || value[0] == '"') {
			if len(value) < 2 || value[len(value)-1] != value[0] {
				return nil, fmt.Errorf("parse environment file line %d: unclosed quoted value", lineNumber)
			}
			value = value[1 : len(value)-1]
		}
		seen[key] = struct{}{}
		entries = append(entries, demoEnvEntry{key: key, value: value})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan environment file: %w", err)
	}
	return entries, nil
}

func validDemoEnvKey(key string) bool {
	if key == "" || !isASCIILetter(key[0]) && key[0] != '_' {
		return false
	}
	for i := 1; i < len(key); i++ {
		if !isASCIILetter(key[i]) && (key[i] < '0' || key[i] > '9') && key[i] != '_' {
			return false
		}
	}
	return true
}

func isASCIILetter(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

func applyDemoEnv(
	entries []demoEnvEntry,
	lookup func(string) (string, bool),
	setenv func(string, string) error,
	unsetenv func(string) error,
) error {
	missing := make([]demoEnvEntry, 0, len(entries))
	for _, entry := range entries {
		if _, present := lookup(entry.key); !present {
			missing = append(missing, entry)
		}
	}

	applied := make([]string, 0, len(missing))
	for _, entry := range missing {
		if err := setenv(entry.key, entry.value); err != nil {
			rollbackKeys := append(applied, entry.key)
			var rollbackErr error
			for i := len(rollbackKeys) - 1; i >= 0; i-- {
				if err := unsetenv(rollbackKeys[i]); err != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("rollback environment key %q: %w", rollbackKeys[i], err))
				}
			}
			return errors.Join(fmt.Errorf("set environment key %q: %w", entry.key, err), rollbackErr)
		}
		applied = append(applied, entry.key)
	}
	return nil
}

// run boots all three servers. It returns an int exit code so tests can
// call it directly without killing the test process via os.Exit.
func run(addr, firewallAddr, fakeLLMAddr, configsDir string) int {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	for label, listenAddr := range map[string]string{
		"demo UI": addr, "firewall": firewallAddr, "fake LLM": fakeLLMAddr,
	} {
		if err := validateDemoListenAddress(listenAddr); err != nil {
			logger.Error("unsafe listen address", "listener", label, "addr", listenAddr, "err", err)
			return 1
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Load staging fixtures and start the fake LLM with them.
	fixtures, err := loadStagingFixtures(configsDir)
	if err != nil {
		logger.Error("staging fixtures", "err", err)
		return 1
	}
	llm, err := newFakeLLM(fakeLLMAddr, fixtures)
	if err != nil {
		logger.Error("fakellm start", "err", err)
		return 1
	}
	var wg sync.WaitGroup
	serveErr := make(chan error, 3)
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := llm.Start()
		if err == nil {
			err = errors.New("server stopped unexpectedly")
		}
		serveErr <- fmt.Errorf("fake LLM serve: %w", err)
	}()
	logger.Info("fake_llm_up", "addr", llm.Addr())

	// 2. Runtime (policy, detection, proxy).
	rt, err := buildDemoRuntime(ctx, configsDir, llm.Addr(), firewallAddr, logger)
	if err != nil {
		logger.Error("runtime build", "err", err)
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if stopErr := shutdownDemo(shCtx, nil, nil, llm, cancel); stopErr != nil {
			logger.Error("startup cleanup", "err", stopErr)
		}
		shCancel()
		wg.Wait()
		return 1
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := rt.proxySrv.Start()
		if err == nil {
			err = errors.New("server stopped unexpectedly")
		}
		serveErr <- fmt.Errorf("firewall serve: %w", err)
	}()
	if err := waitForDemoReady(func() string {
		if proxyAddr := rt.proxySrv.Addr(); proxyAddr != "" {
			return "http://" + proxyAddr + "/readyz"
		}
		return ""
	}, serveErr, 5*time.Second); err != nil {
		logger.Error("firewall readiness", "err", err)
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if stopErr := shutdownDemo(shCtx, nil, rt, llm, cancel); stopErr != nil {
			logger.Error("startup cleanup", "err", stopErr)
		}
		shCancel()
		wg.Wait()
		return 1
	}
	logger.Info("firewall_up", "addr", rt.proxySrv.Addr())

	// 3. Demo UI + API server.
	ui, err := newDemoServer(addr, rt)
	if err != nil {
		logger.Error("demo server start", "err", err)
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if stopErr := shutdownDemo(shCtx, nil, rt, llm, cancel); stopErr != nil {
			logger.Error("startup cleanup", "err", stopErr)
		}
		shCancel()
		wg.Wait()
		return 1
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		err := ui.Start()
		if err == nil {
			err = errors.New("server stopped unexpectedly")
		}
		serveErr <- fmt.Errorf("demo serve: %w", err)
	}()
	url := "http://" + ui.Addr()
	if err := waitForDemoReady(func() string { return url + "/readyz" }, serveErr, 5*time.Second); err != nil {
		logger.Error("demo readiness", "err", err)
		shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if stopErr := shutdownDemo(shCtx, ui, rt, llm, cancel); stopErr != nil {
			logger.Error("startup cleanup", "err", stopErr)
		}
		shCancel()
		wg.Wait()
		return 1
	}
	logger.Info("demo_up", "url", url)
	fmt.Fprintln(os.Stderr, "======================================================")
	fmt.Fprintln(os.Stderr, "  AI Firewall demo (Meridian Regional Bank) ready:")
	fmt.Fprintln(os.Stderr, "    "+url)
	fmt.Fprintln(os.Stderr, "  Firewall proxy (authentic path):")
	fmt.Fprintln(os.Stderr, "    http://"+rt.proxySrv.Addr())
	fmt.Fprintln(os.Stderr, "======================================================")
	fmt.Fprintln(os.Stderr, "  DEMO MODE — DO NOT EXPOSE TO THE PUBLIC INTERNET")
	fmt.Fprintln(os.Stderr, "======================================================")

	// 4. Signals.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	exitCode := 0
	select {
	case <-sig:
	case err := <-serveErr:
		logger.Error("server stopped", "err", err)
		exitCode = 1
	}
	logger.Info("shutdown_begin")

	shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shCancel()
	if err := shutdownDemo(shCtx, ui, rt, llm, cancel); err != nil {
		logger.Error("runtime shutdown", "err", err)
		exitCode = 1
	}
	wg.Wait()
	logger.Info("shutdown_complete")
	return exitCode
}

func validateDemoListenAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be host:port: %w", err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 0 || portNumber > 65535 {
		return fmt.Errorf("port must be between 0 and 65535")
	}
	hostWithoutZone, _, _ := strings.Cut(host, "%")
	ip := net.ParseIP(hostWithoutZone)
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("must use a loopback host")
	}
	return nil
}

func waitForDemoReady(resolveURL func() string, serveErr <-chan error, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error = errors.New("listener has not bound")
	for {
		select {
		case err := <-serveErr:
			return err
		default:
		}
		if target := resolveURL(); target != "" {
			probeCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			lastErr = probeDemoDependency(probeCtx, target)
			cancel()
			if lastErr == nil {
				select {
				case err := <-serveErr:
					return err
				default:
					return nil
				}
			}
		}
		select {
		case err := <-serveErr:
			return err
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for readiness: %w", lastErr)
		case <-ticker.C:
		}
	}
}

func shutdownDemo(ctx context.Context, ui *demoServer, rt *demoRuntime, llm *fakeLLM, cancel context.CancelFunc) error {
	var errs []error
	if ui != nil {
		if err := ui.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("demo UI: %w", err))
		}
	}
	if rt != nil {
		if rt.proxySrv != nil {
			if err := rt.proxySrv.Shutdown(ctx); err != nil {
				errs = append(errs, fmt.Errorf("firewall: %w", err))
			}
		}
		if err := rt.Close(ctx); err != nil {
			errs = append(errs, fmt.Errorf("runtime: %w", err))
		}
	}
	if llm != nil {
		if err := llm.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("fake LLM: %w", err))
		}
	}
	if cancel != nil {
		cancel()
	}
	return errors.Join(errs...)
}
