package main

import (
	"errors"
	"os"
	"path/filepath"
)

var errServiceInactive = errors.New("service is not running")

// clearedDemoEnvironment contains runtime settings that the WCF config does
// not expose. Service managers can retain environment values independently of
// the invoking shell, so pin these to empty instead of inheriting surprising
// credentials or security overrides.
var clearedDemoEnvironment = []string{
	"AIFW_DEMO_ALLOW_PRIVATE_UPSTREAMS",
	"AIFW_DEMO_AUDIT_HMAC_KEY",
	"AIFW_DEMO_CAPTURE_CONTENT",
	"AIFW_DEMO_CONFIGS_DIR",
	"AIFW_DEMO_CORS_ORIGINS",
	"AIFW_DEMO_DAILY_SPEND_USD",
	"AIFW_DEMO_OPENAI_KEY",
	"AIFW_DEMO_PER_IP_RPM",
	"AIFW_TRUSTED_PROXIES",
	"FIREBASE_API_KEY",
	"FIREBASE_APP_ID",
	"FIREBASE_AUTH_DOMAIN",
	"FIREBASE_MEASUREMENT_ID",
	"FIREBASE_MESSAGING_SENDER_ID",
	"FIREBASE_PROJECT_ID",
	"FIREBASE_STORAGE_BUCKET",
	"WCF_DOWNLOAD_BASE_URL",
}

// servicer abstracts platform-specific service management.
type servicer interface {
	Install(binaryPath string, cfg *wcfConfig) error
	Start() error
	Stop() error
	Status() (string, error)
	Logs() error
	Uninstall() error
}

func envFlag(enabled bool) string {
	if enabled {
		return "1"
	}
	return "0"
}

func writePrivateAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wcf-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}
