package config

import (
	"bytes"
	"context"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// maxConfigFileBytes caps input size. A firewall config is a few KB at most;
// this bounds YAML alias-bomb expansion memory.
const maxConfigFileBytes = 1 << 20 // 1 MiB

// Load reads a YAML config file, enforces a byte cap, strict-decodes into
// a *Config, and validates it. The context is accepted for API symmetry
// with the rest of the codebase; the underlying os.ReadFile is not
// context-cancellable.
func Load(ctx context.Context, path string) (*Config, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if len(raw) > maxConfigFileBytes {
		return nil, fmt.Errorf("config: %s exceeds %d bytes", path, maxConfigFileBytes)
	}
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: decode %s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}
