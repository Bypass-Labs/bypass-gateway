//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
)

const (
	darwinRoutingBrokerDaemonFlag  = "--darwin-routing-broker"
	darwinRoutingBrokerProbeFlag   = "--darwin-routing-broker-probe"
	darwinRoutingBrokerRecoverFlag = "--darwin-routing-broker-recover"
)

func runInternalDarwinRoutingModeIfRequested(arguments []string) (bool, error) {
	if len(arguments) < 2 {
		return false, nil
	}
	mode := arguments[1]
	if mode != darwinRoutingBrokerDaemonFlag && mode != darwinRoutingEnvironmentWatchdogFlag &&
		mode != darwinRoutingBrokerProbeFlag && mode != darwinRoutingBrokerRecoverFlag {
		return false, nil
	}
	if len(arguments) != 2 {
		return true, errors.New("internal macOS routing mode rejects additional arguments")
	}
	switch mode {
	case darwinRoutingBrokerDaemonFlag:
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		return true, runDarwinRoutingBrokerDaemon(ctx)
	case darwinRoutingEnvironmentWatchdogFlag:
		return true, runDarwinRoutingEnvironmentWatchdog()
	case darwinRoutingBrokerProbeFlag:
		ctx, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
		defer cancel()
		return true, probeDarwinRoutingBroker(ctx)
	default:
		ctx, cancel := context.WithTimeout(context.Background(), darwinRoutingLifecycleTimeout)
		defer cancel()
		return true, recoverDarwinRoutingBroker(ctx)
	}
}
