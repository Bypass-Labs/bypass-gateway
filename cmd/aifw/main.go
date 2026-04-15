// Command aifw is the AI Firewall proxy daemon.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aifw/aifw/internal/version"
)

func main() {
	var (
		configPath  = flag.String("config", "", "path to firewall config file (YAML)")
		showVersion = flag.Bool("version", false, "print build version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("aifw %s\n", version.Version)
		return
	}
	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "aifw: --config is required")
		os.Exit(2)
	}

	cfg, err := loadDaemonConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aifw: load config: %v\n", err)
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, cleanup, err := buildServer(ctx, cfg, logger)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aifw: build: %v\n", err)
		os.Exit(1)
	}
	defer cleanup()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()

	// Wait briefly for the listener to bind so we log the resolved address.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.Addr() == "" {
		time.Sleep(20 * time.Millisecond)
	}
	logger.Info("aifw started", "version", version.Version, "addr", srv.Addr())

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "aifw: serve: %v\n", err)
			os.Exit(1)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(os.Stderr, "aifw: shutdown: %v\n", err)
	}
	// Give cleanup a moment.
	time.Sleep(50 * time.Millisecond)
}
