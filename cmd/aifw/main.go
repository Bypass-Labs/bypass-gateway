// Command aifw is the AI Firewall proxy daemon.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aifw/aifw/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("aifw", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to firewall config file (YAML)")
	showVersion := fs.Bool("version", false, "print build version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "aifw: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "aifw %s\n", version.Version)
		return 0
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "aifw: --config is required")
		return 2
	}

	cfg, err := loadDaemonConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "aifw: load config: %v\n", err)
		return 1
	}

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, cleanup, err := buildServer(ctx, cfg, logger)
	if err != nil {
		fmt.Fprintf(stderr, "aifw: build: %v\n", err)
		return 1
	}
	defer cleanup()

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()

	// Wait briefly for the listener to bind. A server that fails before binding
	// must never emit the presentation-facing "started" message.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && srv.Addr() == "" {
		select {
		case err := <-errCh:
			if err == nil {
				err = fmt.Errorf("server stopped unexpectedly")
			}
			fmt.Fprintf(stderr, "aifw: serve: %v\n", err)
			return 1
		case <-time.After(20 * time.Millisecond):
		}
	}
	if srv.Addr() == "" {
		fmt.Fprintln(stderr, "aifw: serve: listener did not become ready within 2s")
		return 1
	}
	logger.Info("aifw started", "version", version.Version, "addr", srv.Addr())

	exitCode := 0
	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(stderr, "aifw: serve: %v\n", err)
		} else {
			fmt.Fprintln(stderr, "aifw: server stopped unexpectedly")
		}
		exitCode = 1
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		fmt.Fprintf(stderr, "aifw: shutdown: %v\n", err)
		if exitCode == 0 {
			exitCode = 1
		}
	}
	// Give cleanup a moment.
	time.Sleep(50 * time.Millisecond)
	return exitCode
}
