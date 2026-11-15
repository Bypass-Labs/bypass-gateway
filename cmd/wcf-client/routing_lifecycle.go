package main

import "errors"

// routingLifecycleFailures asks the main process lifecycle to stop serving
// after a platform routing invariant is lost. It is buffered because the
// platform monitor can detect failure before main reaches its steady-state
// select. One event is sufficient: the process is already committed to a
// fail-safe shutdown.
var routingLifecycleFailures = make(chan error, 1)

func reportRoutingLifecycleFailure(err error) {
	if err == nil {
		err = errors.New("routing lifecycle failed")
	}
	select {
	case routingLifecycleFailures <- err:
	default:
	}
}
