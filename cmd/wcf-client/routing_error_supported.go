//go:build windows || darwin

package main

import "fmt"

func routingOperationError(operation string, err error) error {
	return &systemProxySetupError{
		State: routingStateError, Code: "routing_configuration_failed",
		Message: fmt.Sprintf("automatic routing failed while %s", operation), Cause: err,
	}
}
