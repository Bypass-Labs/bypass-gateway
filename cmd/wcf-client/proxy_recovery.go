package main

import (
	"fmt"
)

func clearStaleSystemProxy(proxyAddr string, isSet func(string) bool, clear func(string) error) error {
	if proxyAddr == "" || !isSet(proxyAddr) {
		return nil
	}
	if err := clear(proxyAddr); err != nil {
		return fmt.Errorf("clear stale system proxy: %w", err)
	}
	return nil
}
