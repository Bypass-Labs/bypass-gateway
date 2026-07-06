package main

import (
	"fmt"
	"log/slog"
)

func recoverStaleSystemProxy(proxyAddr string) {
	if err := clearStaleSystemProxy(proxyAddr, isSystemProxySet, clearSystemProxy); err != nil {
		slog.Warn("stale_system_proxy_clear_failed", "addr", proxyAddr, "err", err)
		return
	}
	slog.Debug("stale_system_proxy_checked", "addr", proxyAddr)
}

func clearStaleSystemProxy(proxyAddr string, isSet func(string) bool, clear func(string) error) error {
	if proxyAddr == "" || !isSet(proxyAddr) {
		return nil
	}
	if err := clear(proxyAddr); err != nil {
		return fmt.Errorf("clear stale system proxy: %w", err)
	}
	return nil
}
