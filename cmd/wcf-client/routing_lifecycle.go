package main

// routingLifecycleFailures asks the main process lifecycle to stop serving
// after a platform routing invariant is lost. It is buffered because the
// platform monitor can detect failure before main reaches its steady-state
// select. One event is sufficient: the process is already committed to a
// fail-safe shutdown.
var routingLifecycleFailures = make(chan error, 1)
