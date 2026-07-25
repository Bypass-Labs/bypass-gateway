//go:build darwin

package main

import "errors"

func reportRoutingLifecycleFailure(err error) {
	if err == nil {
		err = errors.New("routing lifecycle failed")
	}
	select {
	case routingLifecycleFailures <- err:
	default:
	}
}
