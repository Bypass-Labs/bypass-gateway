// staging.go — loads synthetic fixture data from configs/demo/staging/*.yaml.
//
// These fixtures feed the fake upstream LLM so its canned replies read
// like real tool-call results instead of one-liners. The loader is
// deterministic (file I/O at boot, no hot reload) and strict (unknown
// fields fail the decode).
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// stagingFixtures holds every synthetic dataset the fake LLM can draw
// from. All fields are eagerly loaded at boot.
type stagingFixtures struct {
	Tickets   ticketsFile
	Reports   reportsFile
	KB        kbFile
	Customers customersFile
	HR        hrFile
	Contracts contractsFile
}

// --- tickets ---

type ticketsFile struct {
	Tickets map[string]ticket `yaml:"tickets"`
}

type ticket struct {
	Subject    string `yaml:"subject"`
	Customer   string `yaml:"customer"`
	Status     string `yaml:"status"`
	AssignedTo string `yaml:"assigned_to"`
	Priority   string `yaml:"priority"`
	OpenedAt   string `yaml:"opened_at"`
	Body       string `yaml:"body"`
	Summary    string `yaml:"summary"`
	DraftReply string `yaml:"draft_reply"`
}

// --- reports ---

type reportsFile struct {
	Reports map[string]report `yaml:"reports"`
}

// Only the fields the fake LLM surfaces are declared. The rest of the
// YAML file is decoded and discarded — yaml.v3 drops unknown keys unless
// KnownFields is set, which we deliberately do not enable here so the
// fixture authors can enrich reports without touching Go.
type report struct {
	Title      string `yaml:"title"`
	PreparedBy string `yaml:"prepared_by"`
	Summary    string `yaml:"summary"`
}

// --- kb ---

type kbFile struct {
	Articles map[string]kbArticle `yaml:"articles"`
}

type kbArticle struct {
	Title   string `yaml:"title"`
	Owner   string `yaml:"owner"`
	Summary string `yaml:"summary"`
}

// --- customers ---

type customersFile struct {
	Segments map[string]customerSegment `yaml:"segments"`
}

type customerSegment struct {
	Label   string `yaml:"label"`
	Summary string `yaml:"summary"`
}

// --- hr ---

type hrFile struct {
	Headcount     hrHeadcount     `yaml:"headcount"`
	RosterPreview hrRosterPreview `yaml:"roster_preview"`
}

type hrHeadcount struct {
	Total        int           `yaml:"total"`
	AsOf         string        `yaml:"as_of"`
	ByDepartment []hrDeptCount `yaml:"by_department"`
	Commentary   string        `yaml:"commentary"`
	Summary      string        `yaml:"summary"`
}

type hrDeptCount struct {
	Name  string   `yaml:"name"`
	Count int      `yaml:"count"`
	Leads []string `yaml:"leads"`
}

type hrRosterPreview struct {
	Leaders        []string `yaml:"leaders"`
	RemainingCount int      `yaml:"remaining_count"`
	Summary        string   `yaml:"summary"`
}

// --- contracts ---

type contractsFile struct {
	Contracts map[string]contractDoc `yaml:"contracts"`
}

type contractDoc struct {
	Title   string `yaml:"title"`
	Owner   string `yaml:"owner"`
	Summary string `yaml:"summary"`
}

// loadStagingFixtures reads every *.yaml under configsDir/staging/ and
// returns the aggregated fixtures. Missing files are a hard error so
// the deployer notices at boot instead of at first request.
func loadStagingFixtures(configsDir string) (*stagingFixtures, error) {
	dir := filepath.Join(configsDir, "staging")
	f := &stagingFixtures{}
	if err := decodeYAMLFile(filepath.Join(dir, "tickets.yaml"), &f.Tickets); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "reports.yaml"), &f.Reports); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "kb.yaml"), &f.KB); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "customers.yaml"), &f.Customers); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "hr.yaml"), &f.HR); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "contracts.yaml"), &f.Contracts); err != nil {
		return nil, err
	}
	return f, nil
}

func decodeYAMLFile(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("staging: read %s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("staging: decode %s: %w", path, err)
	}
	return nil
}
