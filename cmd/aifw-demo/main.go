// Command aifw-demo is the Acme Fintech sales demo — a single binary that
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
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

func main() {
	var (
		addr         = flag.String("addr", "127.0.0.1:8081", "demo UI + API listen address")
		firewallAddr = flag.String("firewall-addr", "127.0.0.1:0", "firewall proxy listen address (0 = random)")
		fakeLLMAddr  = flag.String("fake-llm-addr", "127.0.0.1:0", "fake upstream LLM listen address (0 = random)")
		configsDir   = flag.String("configs", "configs/demo", "directory containing demo YAML configs")
	)
	flag.Parse()

	// Auto-load .env.demo from the repo root (two levels up from the binary,
	// or next to go.mod) so operators don't have to remember `source .env.demo`.
	// Already-set env vars take precedence — the file only fills in blanks.
	loadEnvFile()

	if code := run(*addr, *firewallAddr, *fakeLLMAddr, *configsDir); code != 0 {
		os.Exit(code)
	}
}

// loadEnvFile looks for .env.demo relative to the binary location and
// the current directory (up to two parent dirs each) and sets any
// variables that aren't already in the environment.
func loadEnvFile() {
	name := ".env.demo"

	// Build search roots: binary dir first, then cwd.
	var roots []string
	if exe, err := os.Executable(); err == nil {
		roots = append(roots, filepath.Dir(exe))
	}
	if cwd, err := os.Getwd(); err == nil {
		roots = append(roots, cwd)
	}

	var path string
	for _, root := range roots {
		dir := root
		for range 3 { // dir, parent, grandparent
			candidate := filepath.Join(dir, name)
			if _, err := os.Stat(candidate); err == nil {
				path = candidate
				break
			}
			dir = filepath.Dir(dir)
		}
		if path != "" {
			break
		}
	}
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if os.Getenv(k) == "" {
			os.Setenv(k, v)
		}
	}
}

// run boots all three servers. It returns an int exit code so tests can
// call it directly without killing the test process via os.Exit.
func run(addr, firewallAddr, fakeLLMAddr, configsDir string) int {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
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
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := llm.Start(); err != nil {
			logger.Error("fakellm serve", "err", err)
		}
	}()
	logger.Info("fake_llm_up", "addr", llm.Addr())

	// 2. Runtime (policy, detection, proxy).
	rt, err := buildDemoRuntime(ctx, configsDir, llm.Addr(), firewallAddr, logger)
	if err != nil {
		logger.Error("runtime build", "err", err)
		_ = llm.Shutdown(context.Background())
		return 1
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := rt.proxySrv.Start(); err != nil {
			logger.Error("firewall serve", "err", err)
		}
	}()
	// Wait briefly for the firewall listener to bind so Addr() is non-empty.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rt.proxySrv.Addr() == "" {
		time.Sleep(10 * time.Millisecond)
	}
	logger.Info("firewall_up", "addr", rt.proxySrv.Addr())

	// 3. Demo UI + API server.
	ui, err := newDemoServer(addr, rt)
	if err != nil {
		logger.Error("demo server start", "err", err)
		_ = rt.proxySrv.Shutdown(context.Background())
		_ = llm.Shutdown(context.Background())
		return 1
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := ui.Start(); err != nil {
			logger.Error("demo serve", "err", err)
		}
	}()
	url := "http://" + ui.Addr()
	logger.Info("demo_up", "url", url)
	fmt.Fprintln(os.Stderr, "======================================================")
	fmt.Fprintln(os.Stderr, "  AI Firewall demo (Acme Fintech) ready:")
	fmt.Fprintln(os.Stderr, "    "+url)
	fmt.Fprintln(os.Stderr, "  Firewall proxy (authentic path):")
	fmt.Fprintln(os.Stderr, "    http://"+rt.proxySrv.Addr())
	fmt.Fprintln(os.Stderr, "======================================================")
	fmt.Fprintln(os.Stderr, "  DEMO MODE — DO NOT EXPOSE TO THE PUBLIC INTERNET")
	fmt.Fprintln(os.Stderr, "======================================================")

	// 4. Signals.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	logger.Info("shutdown_begin")

	shCtx, shCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shCancel()
	_ = ui.Shutdown(shCtx)
	_ = rt.proxySrv.Shutdown(shCtx)
	_ = llm.Shutdown(shCtx)
	cancel()
	wg.Wait()
	logger.Info("shutdown_complete")
	return 0
}
