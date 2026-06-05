package main

// servicer abstracts platform-specific service management.
type servicer interface {
	Install(binaryPath string, cfg *wcfConfig) error
	Start() error
	Stop() error
	Status() (string, error)
	Logs() error
	Uninstall() error
}
