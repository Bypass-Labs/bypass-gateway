package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// wcfConfig is the user-facing config written to ~/.wcf/config.yaml.
// It uses a simplified subset of the daemon's full config.
type wcfConfig struct {
	ListenAddr       string `yaml:"listen_addr"`
	ConfigsDir       string `yaml:"configs_dir"`
	ScriptedOnly     *bool  `yaml:"scripted_only"`
	AnthropicKey     string `yaml:"anthropic_key,omitempty"`
	GroqKey          string `yaml:"groq_key,omitempty"`
	DatabaseURL      string `yaml:"database_url,omitempty"`
	AuditHMACKeyFile string `yaml:"audit_hmac_key_file,omitempty"`
	AdminEmail       string `yaml:"admin_email,omitempty"`
	AdminPassword    string `yaml:"admin_password,omitempty"`
}

const (
	maxWCFConfigBytes     = 1 << 20
	maxAdminEmailBytes    = 254
	minAdminPasswordBytes = 12
	maxAdminPasswordBytes = 256
)

func configPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		// Do NOT silently fall back to a CWD-relative path: saveConfig writes
		// API keys and a DB URL, and a relative path would drop secrets into
		// whatever directory the CLI happened to run from. Fail closed.
		fatal("cannot determine home directory: %v", err)
	}
	return filepath.Join(home, ".wcf", "config.yaml")
}

func loadConfig() (*wcfConfig, error) {
	path := configPath()
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&0o077 != 0 {
		return nil, fmt.Errorf("inspect %s: config must be a private regular file (0600 or 0400)", path)
	}
	if info.Size() > maxWCFConfigBytes {
		return nil, fmt.Errorf("inspect %s: config exceeds %d bytes", path, maxWCFConfigBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var c wcfConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("parse %s: multiple YAML documents are not supported", path)
		}
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	// Older configs predate the explicit mode flag. No provider credentials
	// always meant the deterministic local presentation mode.
	if c.ScriptedOnly == nil {
		scripted := c.AnthropicKey == "" && c.GroqKey == ""
		c.ScriptedOnly = &scripted
	}
	if err := validateConfig(&c); err != nil {
		return nil, fmt.Errorf("validate %s: %w", path, err)
	}
	return &c, nil
}

func saveConfig(c *wcfConfig) error {
	if err := prepareConfig(c); err != nil {
		return err
	}
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("chmod %s: %w", filepath.Dir(path), err)
	}
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

func prepareConfig(c *wcfConfig) error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if c.ListenAddr == "" {
		c.ListenAddr = "127.0.0.1:8081"
	}
	if c.ScriptedOnly == nil {
		scripted := c.AnthropicKey == "" && c.GroqKey == ""
		c.ScriptedOnly = &scripted
	}
	if c.scriptedOnly() {
		c.AnthropicKey = ""
		c.GroqKey = ""
	}
	if c.ConfigsDir != "" {
		abs, err := filepath.Abs(c.ConfigsDir)
		if err != nil {
			return fmt.Errorf("resolve configs directory: %w", err)
		}
		c.ConfigsDir = abs
	}
	if err := validateDatabaseURL(c.DatabaseURL); err != nil {
		return err
	}
	if c.DatabaseURL != "" && c.AuditHMACKeyFile == "" {
		c.AuditHMACKeyFile = filepath.Join(filepath.Dir(configPath()), "audit-hmac.key")
	}
	if c.DatabaseURL != "" {
		if !filepath.IsAbs(c.AuditHMACKeyFile) {
			return fmt.Errorf("audit_hmac_key_file must be an absolute path")
		}
		if err := ensureAuditHMACKey(c.AuditHMACKeyFile); err != nil {
			return err
		}
	}
	return validateConfig(c)
}

func validateConfig(c *wcfConfig) error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	host, port, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen_addr must be host:port: %w", err)
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return fmt.Errorf("listen_addr port must be between 1 and 65535")
	}
	ip := net.ParseIP(host)
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("listen_addr must use a loopback host; aifw-demo is not safe for public exposure")
	}
	if strings.TrimSpace(c.ConfigsDir) == "" {
		return fmt.Errorf("configs_dir is required")
	}
	for _, name := range []string{"tenant.yaml", "catalog.yaml", "roles.yaml", "employees.yaml"} {
		info, err := os.Stat(filepath.Join(c.ConfigsDir, name))
		if err != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("configs_dir is missing required file %s", name)
		}
	}
	for name, value := range map[string]string{
		"anthropic_key": c.AnthropicKey, "groq_key": c.GroqKey,
		"database_url": c.DatabaseURL, "audit_hmac_key_file": c.AuditHMACKeyFile,
	} {
		if strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("%s must not contain control characters", name)
		}
	}
	if err := validateAdminCredentials(c.AdminEmail, c.AdminPassword); err != nil {
		return err
	}
	if c.ScriptedOnly == nil {
		return fmt.Errorf("scripted_only must be explicitly configured")
	}
	if c.scriptedOnly() && (c.AnthropicKey != "" || c.GroqKey != "") {
		return fmt.Errorf("scripted mode must not retain live provider API keys; re-run wcf setup")
	}
	if !c.scriptedOnly() && (strings.TrimSpace(c.AnthropicKey) == "" || strings.TrimSpace(c.GroqKey) == "") {
		return fmt.Errorf("live mode requires both Anthropic and Groq API keys")
	}
	if err := validateDatabaseURL(c.DatabaseURL); err != nil {
		return err
	}
	if c.DatabaseURL != "" {
		if !filepath.IsAbs(c.AuditHMACKeyFile) {
			return fmt.Errorf("audit_hmac_key_file must be an absolute path")
		}
		if err := validateAuditHMACKey(c.AuditHMACKeyFile); err != nil {
			return err
		}
	}
	return nil
}

func validateAdminCredentials(email, password string) error {
	if email == "" && password == "" {
		return nil
	}
	if email == "" || password == "" {
		return fmt.Errorf("admin_email and admin_password must be configured together")
	}
	if !utf8.ValidString(email) || email != strings.TrimSpace(email) || len(email) > maxAdminEmailBytes || containsControlRune(email) {
		return fmt.Errorf("admin_email must be a valid email address of at most %d bytes", maxAdminEmailBytes)
	}
	address, err := mail.ParseAddress(email)
	if err != nil || address.Address != email {
		return fmt.Errorf("admin_email must be a valid email address")
	}
	if !utf8.ValidString(password) || containsControlRune(password) {
		return fmt.Errorf("admin_password must be valid UTF-8 without control characters")
	}
	if len(password) < minAdminPasswordBytes || len(password) > maxAdminPasswordBytes || strings.TrimSpace(password) == "" {
		return fmt.Errorf("admin_password must be between %d and %d bytes", minAdminPasswordBytes, maxAdminPasswordBytes)
	}
	return nil
}

func containsControlRune(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func (c *wcfConfig) scriptedOnly() bool {
	return c != nil && c.ScriptedOnly != nil && *c.ScriptedOnly
}

func boolPtr(v bool) *bool { return &v }

func validateDatabaseURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" || strings.TrimSpace(u.Path) == "" || u.Path == "/" || u.Fragment != "" {
		return fmt.Errorf("database_url must be a PostgreSQL URL with a host and database name")
	}
	return nil
}

func ensureAuditHMACKey(path string) error {
	if _, err := os.Lstat(path); err == nil {
		return validateAuditHMACKey(path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect audit HMAC key: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create audit key directory: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate audit HMAC key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write audit HMAC key: %w", err)
	}
	if _, err := f.Write([]byte(hex.EncodeToString(key) + "\n")); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write audit HMAC key: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sync audit HMAC key: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close audit HMAC key: %w", err)
	}
	return validateAuditHMACKey(path)
}

func validateAuditHMACKey(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("audit_hmac_key_file %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&0o077 != 0 {
		return fmt.Errorf("audit_hmac_key_file must be a private regular file (0600 or 0400)")
	}
	if info.Size() > 4096 {
		return fmt.Errorf("audit_hmac_key_file is unexpectedly large")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read audit_hmac_key_file: %w", err)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("audit_hmac_key_file must contain exactly 32 bytes encoded as hex")
	}
	return nil
}
