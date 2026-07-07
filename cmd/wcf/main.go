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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	switch cmd {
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
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`WebCook AI-Firewall CLI

Usage: wcf <command>

Commands:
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
		fmt.Printf("⚠ Could not locate gateway binary: %v\n", err)
		fmt.Println("  Install the binary to /usr/local/bin/aifw-demo and run `wcf start`.")
		return
	}

	// Install service
	svc := newServicer()
	if err := svc.Install(binaryPath, cfg); err != nil {
		fatal("install service: %v", err)
	}
	fmt.Println("✓ Gateway registered as system service")

	// Start service
	if err := svc.Start(); err != nil {
		fmt.Printf("⚠ Could not start service: %v\n", err)
		fmt.Println("  Run `wcf start` manually.")
		return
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
	openBrowser(url)
}

func cmdDemo() {
	binary, err := findBinary()
	if err != nil {
		fatal("gateway binary not found: %v\n  Install aifw-demo to /usr/local/bin/ and retry.", err)
	}
	addr := "127.0.0.1:8081"
	fmt.Printf("Starting demo on %s (Ctrl+C to stop)\n", addr)
	cmd := exec.Command(binary, "--addr", addr)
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
		fmt.Fprintf(os.Stderr, "warning: could not locate binary (%v); starting the existing unit if present\n", err)
	}
	if binary != "" {
		if err := svc.Install(binary, cfg); err != nil {
			fatal("install: %v", err)
		}
	}
	if err := svc.Start(); err != nil {
		fatal("start: %v", err)
	}
	fmt.Println("✓ Service started")
}

func cmdStop() {
	svc := newServicer()
	if err := svc.Stop(); err != nil {
		fatal("stop: %v", err)
	}
	fmt.Println("✓ Service stopped")
}

func cmdRestart() {
	svc := newServicer()
	_ = svc.Stop()
	if err := svc.Start(); err != nil {
		fatal("restart: %v", err)
	}
	fmt.Println("✓ Service restarted")
}

func cmdStatus() {
	svc := newServicer()
	status, err := svc.Status()
	if err != nil {
		fatal("status: %v", err)
	}
	fmt.Println(status)
}

func cmdLogs() {
	svc := newServicer()
	if err := svc.Logs(); err != nil && err.Error() != "exit status 130" {
		fatal("logs: %v", err)
	}
}

func cmdUninstall() {
	svc := newServicer()
	if err := svc.Uninstall(); err != nil {
		fmt.Printf("⚠ Uninstall: %v\n", err)
	} else {
		fmt.Println("✓ Service removed")
	}

	fmt.Print("Remove config and data at ~/.wcf? [y/N] ")
	var ans string
	fmt.Scanln(&ans)
	if strings.ToLower(strings.TrimSpace(ans)) == "y" {
		home, _ := os.UserHomeDir()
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
	home, _ := os.UserHomeDir()
	candidate := filepath.Join(home, ".wcf", "bin", "aifw-demo")
	if _, err := os.Stat(candidate); err == nil {
		return candidate, nil
	}

	return "", fmt.Errorf("aifw-demo not found in PATH or ~/.wcf/bin/ (OS: %s)", runtime.GOOS)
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
