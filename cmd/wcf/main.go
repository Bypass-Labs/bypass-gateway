// wcf is the WebCook AI-Firewall management CLI.
// It handles setup, service management, and first-run installation
// on macOS (launchd) and Linux (systemd).
//
// Usage:
//
//	wcf install     — interactive setup + service registration + browser open
//	wcf demo        — start in demo mode (no config required)
//	wcf setup       — re-run interactive setup wizard
//	wcf start       — start the gateway service
//	wcf stop        — stop the gateway service
//	wcf restart     — restart the gateway service
//	wcf status      — show running state
//	wcf logs        — tail service logs
//	wcf uninstall   — remove service + optionally delete config
package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/version"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "%s does not accept arguments\n", cmd)
		os.Exit(2)
	}
	switch cmd {
	case "help", "--help", "-h":
		printUsage()
	case "version", "--version":
		fmt.Printf("wcf %s\n", version.Version)
	case "install":
		cmdInstall()
	case "demo":
		cmdDemo()
	case "setup":
		cmdSetup()
	case "start":
		cmdStart()
	case "stop":
		cmdStop()
	case "restart":
		cmdRestart()
	case "status":
		cmdStatus()
	case "logs":
		cmdLogs()
	case "uninstall":
		cmdUninstall()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`WebCook AI-Firewall CLI

Usage: wcf <command>

Commands:
  version     Print build version
  help        Show this help
  install     Interactive setup + register system service + open browser
  demo        Start in demo mode (no config required)
  setup       Re-run interactive setup wizard
  start       Start the gateway service
  stop        Stop the gateway service
  restart     Restart the gateway service
  status      Show running state
  logs        Tail service logs
  uninstall   Remove service and optionally delete config`)
}

func cmdInstall() {
	fmt.Println("WebCook AI-Firewall — Install")
	fmt.Println()

	// Run interactive setup
	cfg, err := runSetup()
	if err != nil {
		fatal("setup failed: %v", err)
	}

	// Write config
	if err := saveConfig(cfg); err != nil {
		fatal("save config: %v", err)
	}
	fmt.Printf("✓ Config written to %s\n", configPath())

	// Find the binary (look for aifw-demo next to ourselves first)
	binaryPath, err := findBinary()
	if err != nil {
		fatal("gateway binary not found: %v", err)
	}

	// Install service
	svc := newServicer()
	if _, err := stopServiceIfRunning(svc); err != nil {
		fatal("inspect existing service: %v", err)
	}
	if err := svc.Install(binaryPath, cfg); err != nil {
		fatal("install service: %v", err)
	}
	fmt.Println("✓ Gateway registered as system service")

	// Start service
	if err := svc.Start(); err != nil {
		fatal("start service: %v", err)
	}
	if err := confirmServiceStarted(svc, cfg); err != nil {
		fatal("service did not stay running: %v", err)
	}
	fmt.Println("✓ Service started")

	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	if !strings.HasPrefix(addr, "http") {
		addr = "http://" + addr
	}
	url := addr + "/onboarding"
	fmt.Printf("→ Opening browser: %s\n", url)
	if err := openBrowser(url); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not open the browser: %v\n", err)
	}
}

func cmdDemo() {
	binary, err := findBinary()
	if err != nil {
		fatal("gateway binary not found: %v\n  Install aifw-demo to /usr/local/bin/ and retry.", err)
	}
	addr := "127.0.0.1:8081"
	configsDir, err := findConfigsDir(binary)
	if err != nil {
		fatal("demo configs not found: %v", err)
	}
	fmt.Printf("Starting demo on %s (Ctrl+C to stop)\n", addr)
	cmd := exec.Command(binary, "--addr", addr, "--configs", configsDir)
	cmd.Env = deterministicDemoEnv(os.Environ())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fatal("demo: %v", err)
	}
}

func cmdSetup() {
	cfg, err := runSetup()
	if err != nil {
		fatal("setup: %v", err)
	}
	if err := saveConfig(cfg); err != nil {
		fatal("save: %v", err)
	}
	fmt.Printf("✓ Config written to %s\n", configPath())
}

func cmdStart() {
	mustHaveConfig()
	cfg := mustLoadConfig()
	svc := newServicer()
	binary, err := findBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not locate binary (%v); existing unit will not be updated\n", err)
		_, statusErr := svc.Status()
		switch {
		case statusErr == nil:
			if err := confirmServiceStarted(svc, cfg); err != nil {
				fatal("existing service is not ready: %v", err)
			}
			fmt.Println("✓ Existing service is already running")
			return
		case !errors.Is(statusErr, errServiceInactive):
			fatal("inspect existing service: %v", statusErr)
		}
		if err := svc.Start(); err != nil {
			fatal("start existing service: %v", err)
		}
		if err := confirmServiceStarted(svc, cfg); err != nil {
			fatal("existing service did not stay running: %v", err)
		}
		fmt.Println("✓ Existing service started")
		return
	}

	wasRunning, err := stopServiceIfRunning(svc)
	if err != nil {
		fatal("inspect existing service: %v", err)
	}
	if err := svc.Install(binary, cfg); err != nil {
		fatal("install: %v", err)
	}
	if err := svc.Start(); err != nil {
		fatal("start: %v", err)
	}
	if err := confirmServiceStarted(svc, cfg); err != nil {
		fatal("service did not stay running: %v", err)
	}
	if wasRunning {
		fmt.Println("✓ Service restarted with current configuration")
	} else {
		fmt.Println("✓ Service started")
	}
}

func cmdStop() {
	svc := newServicer()
	wasRunning, err := stopServiceIfRunning(svc)
	if err != nil {
		fatal("stop: %v", err)
	}
	if wasRunning {
		fmt.Println("✓ Service stopped")
	} else {
		fmt.Println("Service is already stopped")
	}
}

func cmdRestart() {
	mustHaveConfig()
	cfg := mustLoadConfig()
	svc := newServicer()
	binary, err := findBinary()
	if err != nil {
		fatal("gateway binary not found: %v", err)
	}
	if _, err := stopServiceIfRunning(svc); err != nil {
		fatal("restart (stop): %v", err)
	}
	if err := svc.Install(binary, cfg); err != nil {
		fatal("install updated service config: %v", err)
	}
	if err := svc.Start(); err != nil {
		fatal("restart: %v", err)
	}
	if err := confirmServiceStarted(svc, cfg); err != nil {
		fatal("service did not stay running: %v", err)
	}
	fmt.Println("✓ Service restarted")
}

func cmdStatus() {
	svc := newServicer()
	status, err := svc.Status()
	if errors.Is(err, errServiceInactive) {
		fmt.Println(status)
		os.Exit(3)
	}
	if err != nil {
		fatal("status: %v", err)
	}
	fmt.Println(status)
}

func cmdLogs() {
	svc := newServicer()
	if err := svc.Logs(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 130 {
			fatal("logs: %v", err)
		}
	}
}

func cmdUninstall() {
	svc := newServicer()
	if err := svc.Uninstall(); err != nil {
		fatal("uninstall: %v", err)
	}
	fmt.Println("✓ Service removed")

	fmt.Print("Remove config and data at ~/.wcf? [y/N] ")
	var ans string
	fmt.Scanln(&ans)
	if strings.ToLower(strings.TrimSpace(ans)) == "y" {
		home, err := os.UserHomeDir()
		if err != nil {
			fatal("cannot determine home directory: %v", err)
		}
		dir := filepath.Join(home, ".wcf")
		if err := os.RemoveAll(dir); err != nil {
			fmt.Printf("⚠ Remove %s: %v\n", dir, err)
		} else {
			fmt.Printf("✓ Removed %s\n", dir)
		}
	}
}

// findBinary looks for the aifw-demo binary in known locations.
func findBinary() (string, error) {
	// 1. Next to the wcf binary itself
	self, err := os.Executable()
	if err == nil {
		candidate := filepath.Join(filepath.Dir(self), "aifw-demo")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}

	// 2. PATH
	if p, err := exec.LookPath("aifw-demo"); err == nil {
		return p, nil
	}

	// 3. ~/.wcf/bin/aifw-demo
	if home, err := os.UserHomeDir(); err == nil {
		candidate := filepath.Join(home, ".wcf", "bin", "aifw-demo")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("aifw-demo not found in PATH or ~/.wcf/bin/ (OS: %s)", runtime.GOOS)
}

func findConfigsDir(binary string) (string, error) {
	var roots []string
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}
	if binary != "" {
		roots = append(roots, filepath.Dir(binary))
	}
	if self, err := os.Executable(); err == nil {
		roots = append(roots, filepath.Dir(self))
	}
	seen := map[string]bool{}
	for _, root := range roots {
		for range 4 {
			candidate := filepath.Join(root, "configs", "demo")
			abs, _ := filepath.Abs(candidate)
			if !seen[abs] {
				seen[abs] = true
				if info, err := os.Stat(filepath.Join(abs, "tenant.yaml")); err == nil && info.Mode().IsRegular() {
					return abs, nil
				}
			}
			parent := filepath.Dir(root)
			if parent == root {
				break
			}
			root = parent
		}
	}
	return "", fmt.Errorf("configs/demo not found near the working directory or installed binaries")
}

func deterministicDemoEnv(env []string) []string {
	out := make([]string, 0, len(env)+2)
	for _, entry := range env {
		key, _, _ := strings.Cut(entry, "=")
		blocked := strings.HasPrefix(key, "AIFW_DEMO_") ||
			strings.HasPrefix(key, "AIFW_JUDGE_") ||
			strings.HasPrefix(key, "DEMO_ADMIN_") ||
			strings.HasPrefix(key, "FIREBASE_") ||
			key == "AIFW_TRUSTED_PROXIES" || key == "WCF_DOWNLOAD_BASE_URL"
		if !blocked {
			out = append(out, entry)
		}
	}
	return append(out, "AIFW_DEMO_SCRIPTED_ONLY=1", "AIFW_DEMO_IGNORE_ENV_FILE=1")
}

func confirmServiceStarted(svc servicer, cfg *wcfConfig) error {
	return confirmServiceStartedWithin(svc, cfg, 10*time.Second, 200*time.Millisecond)
}

func confirmServiceStartedWithin(svc servicer, cfg *wcfConfig, timeout, pollInterval time.Duration) error {
	client := &http.Client{
		Timeout: 500 * time.Millisecond,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	healthURL := "http://" + cfg.ListenAddr + "/readyz"
	deadline := time.Now().Add(timeout)
	var lastStatusErr, lastHealthErr error
	for {
		_, statusErr := svc.Status()
		if statusErr != nil && !errors.Is(statusErr, errServiceInactive) {
			return fmt.Errorf("service status: %w", statusErr)
		}
		lastStatusErr = statusErr

		resp, err := client.Get(healthURL)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				lastHealthErr = nil
			} else {
				lastHealthErr = fmt.Errorf("health endpoint returned %s", resp.Status)
			}
		} else {
			lastHealthErr = err
		}
		if statusErr == nil && lastHealthErr == nil {
			return nil
		}
		if !time.Now().Before(deadline) {
			break
		}
		if pollInterval > 0 {
			time.Sleep(pollInterval)
		}
	}
	if lastStatusErr != nil {
		return fmt.Errorf("service did not become active: %v (health %s: %v)", lastStatusErr, healthURL, lastHealthErr)
	}
	return fmt.Errorf("service is active but health check %s failed: %v", healthURL, lastHealthErr)
}

func stopServiceIfRunning(svc servicer) (bool, error) {
	_, err := svc.Status()
	switch {
	case err == nil:
		if err := svc.Stop(); err != nil {
			return true, err
		}
		return true, nil
	case errors.Is(err, errServiceInactive):
		return false, nil
	default:
		return false, err
	}
}

func mustLoadConfig() *wcfConfig {
	cfg, err := loadConfig()
	if err != nil {
		fatal("load config: %v\n  Run `wcf setup` first.", err)
	}
	return cfg
}

func mustHaveConfig() {
	if _, err := os.Stat(configPath()); os.IsNotExist(err) {
		fatal("no config found at %s\n  Run `wcf install` or `wcf setup` first.", configPath())
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
