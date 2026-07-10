// Package compliance provides framework mapping types and the embedded YAML loader
// for the AI Gateway compliance reporting system.
package compliance

import (
	"bytes"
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
	// Status is mapping metadata, not runtime proof. Reporter derives each
	// ControlReport status from matching audit evidence and chain integrity.
	Status string `yaml:"status"` // satisfied | partial | planned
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
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(&m); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
		if strings.TrimSpace(m.Framework) == "" {
			return nil, fmt.Errorf("%s: missing required 'framework' field", path)
		}
		if _, exists := result[m.Framework]; exists {
			return nil, fmt.Errorf("%s: duplicate framework %q", path, m.Framework)
		}
		if err := validateMapping(path, &m); err != nil {
			return nil, err
		}
		result[m.Framework] = &m
	}
	return result, nil
}

func validateMapping(path string, mapping *FrameworkMapping) error {
	if strings.TrimSpace(mapping.Version) == "" {
		return fmt.Errorf("%s: framework %q has no version", path, mapping.Framework)
	}
	if len(mapping.Controls) == 0 {
		return fmt.Errorf("%s: framework %q has no controls", path, mapping.Framework)
	}
	seenControls := make(map[string]struct{}, len(mapping.Controls))
	for i, control := range mapping.Controls {
		if strings.TrimSpace(control.ID) == "" {
			return fmt.Errorf("%s: control %d has no id", path, i)
		}
		if strings.TrimSpace(control.Title) == "" {
			return fmt.Errorf("%s: control %q has no title", path, control.ID)
		}
		if strings.TrimSpace(control.Description) == "" {
			return fmt.Errorf("%s: control %q has no description", path, control.ID)
		}
		if _, exists := seenControls[control.ID]; exists {
			return fmt.Errorf("%s: duplicate control id %q", path, control.ID)
		}
		seenControls[control.ID] = struct{}{}
		switch control.Status {
		case "satisfied", "partial", "planned":
		default:
			return fmt.Errorf("%s: control %q has invalid mapping status %q", path, control.ID, control.Status)
		}
		if len(control.SatisfiedBy) == 0 {
			return fmt.Errorf("%s: control %q has no evidence requirements", path, control.ID)
		}
		for j, evidence := range control.SatisfiedBy {
			if strings.TrimSpace(evidence.Capability) == "" {
				return fmt.Errorf("%s: control %q evidence %d has no capability", path, control.ID, j)
			}
			if parsePredicate(evidence.EvidenceQuery) == nil {
				return fmt.Errorf("%s: control %q has unsupported evidence query %q", path, control.ID, evidence.EvidenceQuery)
			}
			if strings.TrimSpace(evidence.EvidenceLabel) == "" {
				return fmt.Errorf("%s: control %q evidence %d has no label", path, control.ID, j)
			}
		}
	}
	return nil
}
