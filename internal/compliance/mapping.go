// Package compliance provides framework mapping types and the embedded YAML loader
// for the AI Gateway compliance reporting system.
package compliance

import (
	"embed"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed mapping/*.yaml
var mappingFS embed.FS

// FrameworkMapping holds all compliance controls for one regulatory framework.
type FrameworkMapping struct {
	Framework string    `yaml:"framework"`
	Version   string    `yaml:"version"`
	Controls  []Control `yaml:"controls"`
}

// Control is a single compliance requirement within a framework.
type Control struct {
	ID          string     `yaml:"id"`
	Title       string     `yaml:"title"`
	Description string     `yaml:"description"`
	SatisfiedBy []Evidence `yaml:"satisfied_by"`
	Status      string     `yaml:"status"` // satisfied | partial | planned
}

// Evidence links a control to a specific gateway capability and the audit query
// that proves it is active.
type Evidence struct {
	Capability    string `yaml:"capability"`
	EvidenceQuery string `yaml:"evidence_query"`
	EvidenceLabel string `yaml:"evidence_label"`
}

// LoadEmbeddedMappings reads all *.yaml files from the embedded mapping/
// directory, parses them, and returns a map keyed by framework name.
func LoadEmbeddedMappings() (map[string]*FrameworkMapping, error) {
	entries, err := mappingFS.ReadDir("mapping")
	if err != nil {
		return nil, fmt.Errorf("read embedded mapping dir: %w", err)
	}

	result := make(map[string]*FrameworkMapping, len(entries))
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		path := "mapping/" + e.Name()
		data, err := mappingFS.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}
		var m FrameworkMapping
		if err := yaml.Unmarshal(data, &m); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if strings.TrimSpace(m.Framework) == "" {
			return nil, fmt.Errorf("%s: missing required 'framework' field", path)
		}
		result[m.Framework] = &m
	}
	return result, nil
}
