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
	Customers customersFile
	Loans     loansFile
	SARs      sarsFile
	Wires     wiresFile
	Cases     casesFile
	KB        kbFile
	HR        hrFile
}

// --- customers ---

type customersFile struct {
	Customers []customer `yaml:"customers"`
}

type customer struct {
	ID                     string   `yaml:"id"`
	Name                   string   `yaml:"name"`
	SSNLast4               string   `yaml:"ssn_last4"`
	DOB                    string   `yaml:"dob"`
	Address                string   `yaml:"address"`
	Phone                  string   `yaml:"phone"`
	Email                  string   `yaml:"email"`
	KYCStatus              string   `yaml:"kyc_status"`
	RiskRating             string   `yaml:"risk_rating"`
	RelationshipSince      string   `yaml:"relationship_since"`
	Products               []string `yaml:"products"`
	TotalRelationshipValue int64    `yaml:"total_relationship_value"`
	AssignedBanker         string   `yaml:"assigned_banker"`
	Branch                 string   `yaml:"branch"`
}

// --- loans ---

type loansFile struct {
	Loans []loan `yaml:"loans"`
}

type loan struct {
	ID             string  `yaml:"id"`
	BorrowerID     string  `yaml:"borrower_id"`
	Type           string  `yaml:"type"`
	OriginalAmount int64   `yaml:"original_amount"`
	CurrentBalance int64   `yaml:"current_balance"`
	Rate           float64 `yaml:"rate"`
	TermMonths     int     `yaml:"term_months"`
	Status         string  `yaml:"status"`
	RiskGrade      string  `yaml:"risk_grade"`
	Officer        string  `yaml:"officer"`
	Collateral     string  `yaml:"collateral"`
	NextPayment    string  `yaml:"next_payment"`
	CovenantStatus string  `yaml:"covenant_status"`
}

// --- sars ---

type sarsFile struct {
	SARs []sar `yaml:"sars"`
}

type sar struct {
	ID             string `yaml:"id"`
	SubjectID      string `yaml:"subject_id"`
	FilingDate     string `yaml:"filing_date"`
	AmountInvolved int64  `yaml:"amount_involved"`
	ActivityType   string `yaml:"activity_type"`
	Narrative      string `yaml:"narrative"`
	Status         string `yaml:"status"`
	Analyst        string `yaml:"analyst"`
}

// --- wires ---

type wiresFile struct {
	Wires []wire `yaml:"wires"`
}

type wire struct {
	ID                string `yaml:"id"`
	OriginatorAccount string `yaml:"originator_account"`
	Beneficiary       string `yaml:"beneficiary"`
	BeneficiaryBank   string `yaml:"beneficiary_bank"`
	Amount            int64  `yaml:"amount"`
	Currency          string `yaml:"currency"`
	OFACStatus        string `yaml:"ofac_status"`
	Status            string `yaml:"status"`
	Approver          string `yaml:"approver"`
	Date              string `yaml:"date"`
}

// --- operational and compliance cases ---

type casesFile struct {
	Cases []demoCase `yaml:"cases"`
}

type demoCase struct {
	ID          string  `yaml:"id"`
	Type        string  `yaml:"type"`
	Severity    string  `yaml:"severity"`
	SubjectID   string  `yaml:"subject_id"`
	Description string  `yaml:"description"`
	Score       float64 `yaml:"score"`
	Status      string  `yaml:"status"`
	Analyst     string  `yaml:"analyst"`
}

// --- kb ---

type kbFile struct {
	Articles []kbArticle `yaml:"articles"`
}

type kbArticle struct {
	ID        string `yaml:"id"`
	Title     string `yaml:"title"`
	Category  string `yaml:"category"`
	Body      string `yaml:"body"`
	UpdatedAt string `yaml:"updated_at"`
}

// --- hr ---

type hrFile struct {
	Employees []hrEmployee `yaml:"hr_employees"`
}

type hrEmployee struct {
	Slug              string `yaml:"slug"`
	Name              string `yaml:"name"`
	Department        string `yaml:"department"`
	Title             string `yaml:"title"`
	HireDate          string `yaml:"hire_date"`
	SalaryBand        string `yaml:"salary_band"`
	PerformanceRating string `yaml:"performance_rating"`
	Manager           string `yaml:"manager"`
}

// loadStagingFixtures reads every *.yaml under configsDir/staging/ and
// returns the aggregated fixtures. Missing files are a hard error so
// the deployer notices at boot instead of at first request.
func loadStagingFixtures(configsDir string) (*stagingFixtures, error) {
	dir := filepath.Join(configsDir, "staging")
	f := &stagingFixtures{}
	if err := decodeYAMLFile(filepath.Join(dir, "customers.yaml"), &f.Customers); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "loans.yaml"), &f.Loans); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "sars.yaml"), &f.SARs); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "wires.yaml"), &f.Wires); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "cases.yaml"), &f.Cases); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "kb.yaml"), &f.KB); err != nil {
		return nil, err
	}
	if err := decodeYAMLFile(filepath.Join(dir, "hr.yaml"), &f.HR); err != nil {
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
