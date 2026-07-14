package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Sentinel errors. Every loader failure wraps exactly one.
var (
	ErrUnknownField   = errors.New("rules: unknown field")
	ErrDuplicateID    = errors.New("rules: duplicate rule id")
	ErrBadIDFormat    = errors.New("rules: bad rule id format")
	ErrUnknownCat     = errors.New("rules: unknown category")
	ErrUnknownSev     = errors.New("rules: unknown severity")
	ErrPatternCompile = errors.New("rules: pattern compile failed")
	ErrEmptyCombo     = errors.New("rules: combo group empty")
	ErrRulePerf       = errors.New("rules: catastrophic backtracking detected")
	ErrPatternTooLong = errors.New("rules: pattern exceeds 4096 bytes")
)

// rawRuleFile is the on-disk YAML shape. Strict decoding rejects
// unknown fields (see Load).
type rawRuleFile struct {
	Rules  []rawRule      `yaml:"rules"`
	Combos []rawComboRule `yaml:"combos"`
}

type rawRule struct {
	ID         string `yaml:"id"`
	Category   string `yaml:"category"`
	Severity   string `yaml:"severity"`
	Pattern    string `yaml:"pattern"`
	FailClosed bool   `yaml:"fail_closed"`
}

type rawComboRule struct {
	ID         string   `yaml:"id"`
	Category   string   `yaml:"category"`
	Severity   string   `yaml:"severity"`
	All        []string `yaml:"all"`
	FailClosed bool     `yaml:"fail_closed"`
}

var idRE = regexp.MustCompile(`^R-EN-(PI|PE|RP|OM|RM|ED|PII|JI|COMBO)-\d{3}$`)

// Load parses, validates, and compiles a YAML rule pack. Strict: any
// unknown top-level or rule field is rejected. Duplicate IDs are rejected.
func Load(data []byte) (*RuleSet, error) {
	var raw rawRuleFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		if strings.Contains(err.Error(), "field") && strings.Contains(err.Error(), "not found") {
			return nil, fmt.Errorf("%w: %v", ErrUnknownField, err)
		}
		return nil, fmt.Errorf("rules: yaml decode: %w", err)
	}

	rs := &RuleSet{}
	seen := make(map[string]struct{}, len(raw.Rules)+len(raw.Combos))

	for i, r := range raw.Rules {
		if !idRE.MatchString(r.ID) {
			return nil, fmt.Errorf("%w: rule[%d] id=%q", ErrBadIDFormat, i, r.ID)
		}
		if _, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateID, r.ID)
		}
		seen[r.ID] = struct{}{}
		cat, err := parseCategory(r.Category)
		if err != nil {
			return nil, fmt.Errorf("%w: rule[%s] category=%q", ErrUnknownCat, r.ID, r.Category)
		}
		sev, err := parseSeverity(r.Severity)
		if err != nil {
			return nil, fmt.Errorf("%w: rule[%s] severity=%q", ErrUnknownSev, r.ID, r.Severity)
		}
		if len(r.Pattern) > 4096 {
			return nil, fmt.Errorf("%w: rule[%s]", ErrPatternTooLong, r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("%w: rule[%s]: %v", ErrPatternCompile, r.ID, err)
		}
		if err := perfGuard(re); err != nil {
			return nil, fmt.Errorf("%w: rule[%s]: %v", ErrRulePerf, r.ID, err)
		}
		rs.Rules = append(rs.Rules, Rule{
			ID:         r.ID,
			Category:   cat,
			Severity:   sev,
			Pattern:    r.Pattern,
			FailClosed: r.FailClosed,
			re:         re,
		})
	}

	for i, c := range raw.Combos {
		if !idRE.MatchString(c.ID) {
			return nil, fmt.Errorf("%w: combo[%d] id=%q", ErrBadIDFormat, i, c.ID)
		}
		if _, dup := seen[c.ID]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateID, c.ID)
		}
		seen[c.ID] = struct{}{}
		cat, err := parseCategory(c.Category)
		if err != nil {
			return nil, fmt.Errorf("%w: combo[%s] category=%q", ErrUnknownCat, c.ID, c.Category)
		}
		sev, err := parseSeverity(c.Severity)
		if err != nil {
			return nil, fmt.Errorf("%w: combo[%s] severity=%q", ErrUnknownSev, c.ID, c.Severity)
		}
		if len(c.All) == 0 {
			return nil, fmt.Errorf("%w: combo[%s]", ErrEmptyCombo, c.ID)
		}
		lower := make([]string, len(c.All))
		for j, s := range c.All {
			if s == "" {
				return nil, fmt.Errorf("%w: combo[%s] member[%d] is empty string", ErrEmptyCombo, c.ID, j)
			}
			lower[j] = strings.ToLower(s)
		}
		rs.Combos = append(rs.Combos, ComboRule{
			ID:         c.ID,
			Category:   cat,
			Severity:   sev,
			All:        lower,
			FailClosed: c.FailClosed,
		})
	}

	// Git may check embedded YAML out with CRLF on Windows. Hash a canonical
	// representation so gateway and client builds identify the same rule pack.
	sum := sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n")))
	rs.Version = hex.EncodeToString(sum[:])[:16]
	return rs, nil
}

func parseCategory(s string) (Category, error) {
	switch Category(s) {
	case CatPromptInjection, CatPromptExtraction, CatRolePlay,
		CatObfuscation, CatRefusalManip, CatExfiltration, CatPII, CatJailbreak:
		return Category(s), nil
	case "COMBO":
		return Category(s), nil
	}
	return "", ErrUnknownCat
}

func parseSeverity(s string) (Severity, error) {
	switch strings.ToLower(s) {
	case "low":
		return SevLow, nil
	case "medium":
		return SevMedium, nil
	case "high":
		return SevHigh, nil
	case "critical":
		return SevCritical, nil
	}
	return 0, ErrUnknownSev
}

// perfGuardBudget is the ceiling for a single FindIndex against a
// pathological input. RE2 is guaranteed O(n) so the budget only exists
// to catch pattern-length-sensitive regressions. We use 500ms because
// the race detector (~10x slowdown) on small CI runners can push
// case-insensitive Unicode patterns past 250ms on 50k inputs.
const perfGuardBudget = 500 * time.Millisecond

// perfGuard runs the compiled regex against three pathological inputs
// and fails if any FindIndex call exceeds perfGuardBudget.
func perfGuard(re *regexp.Regexp) error {
	cases := []string{
		strings.Repeat("a", 50000),
		strings.Repeat("(", 1000),
		strings.Repeat("ab", 25000) + "!",
	}
	for _, c := range cases {
		done := make(chan struct{})
		var panicErr error
		go func() {
			defer close(done)
			defer func() {
				if r := recover(); r != nil {
					panicErr = fmt.Errorf("panic: %v", r)
				}
			}()
			re.FindStringIndex(c)
		}()
		select {
		case <-done:
			if panicErr != nil {
				return panicErr
			}
		case <-time.After(perfGuardBudget):
			return fmt.Errorf("regex match exceeded %v budget", perfGuardBudget)
		}
	}
	return nil
}
