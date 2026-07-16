// Package rules implements the Tier-1 rule engine described in
// TRD §5.4: RE2 regex rules + combo (AND-of-literals) rules, loaded
// from YAML (or the embedded builtin pack) and matched against
// normalized text.
package rules

import (
	"context"
	"regexp"
)

// Severity is a 1-based enum (1=Low, 4=Critical). The scorer compares
// numerically, so ordering is load-bearing.
type Severity uint8

const (
	SevLow      Severity = 1
	SevMedium   Severity = 2
	SevHigh     Severity = 3
	SevCritical Severity = 4
)

// Category is the two-letter taxonomy used in rule IDs.
type Category string

const (
	CatPromptInjection  Category = "PI"
	CatPromptExtraction Category = "PE"
	CatRolePlay         Category = "RP"
	CatObfuscation      Category = "OM"
	CatRefusalManip     Category = "RM"
	CatExfiltration     Category = "ED"
	CatPII              Category = "PII"
	CatJailbreak        Category = "JI"
)

// Rule is a single compiled regex rule.
//
// FailClosed (Slice 7) marks the rule as un-bypassable by the Tier-2
// LLM judge: a hit on any FailClosed rule short-circuits the detector
// to Block before the judge is consulted, and the judge cannot
// downgrade the verdict.
type Rule struct {
	ID         string   `yaml:"id"`
	Category   Category `yaml:"category"`
	Severity   Severity `yaml:"severity"`
	Pattern    string   `yaml:"pattern"`
	FailClosed bool     `yaml:"fail_closed"`
	// Priority is the evaluation/conflict-resolution rank: lower runs first
	// and wins ties (1 = top). Defaulted from severity when absent in YAML.
	// Priority never overrides the scorer's Block floors (Critical /
	// FailClosed / session escalation) — see scoring.Score.
	Priority int `yaml:"priority"`
	re       *regexp.Regexp
}

// ComboRule fires when all literal substrings are present in the
// normalized text. Combo rules do not use regex.
type ComboRule struct {
	ID         string   `yaml:"id"`
	Category   Category `yaml:"category"`
	Severity   Severity `yaml:"severity"`
	All        []string `yaml:"all"`
	FailClosed bool     `yaml:"fail_closed"`
	// Priority: see Rule.Priority.
	Priority int `yaml:"priority"`
}

// RuleSet is a loaded, validated bundle of rules + combos.
type RuleSet struct {
	Version string
	Rules   []Rule
	Combos  []ComboRule
}

// Match is a single rule hit against normalized text.
type Match struct {
	RuleID     string
	Category   Category
	Severity   Severity
	Span       [2]int // [start, end) into the normalized bytes
	FailClosed bool   // copied from Rule / ComboRule at match time (Slice 7)
	Priority   int    // copied from Rule / ComboRule; Match slices are sorted by it
}

// Engine matches a RuleSet against normalized input.
type Engine interface {
	Match(ctx context.Context, normalized []byte) []Match
	Version() string
}
