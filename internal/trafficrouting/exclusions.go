// Package trafficrouting defines the signed traffic-exclusion wire contract
// shared by the gateway and native clients.
package trafficrouting

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"

	"github.com/aifw/aifw/internal/applicationpolicy"
)

const (
	MaxExclusionsPerOS = 100
	MaxExclusionLength = 512
)

// Exclusion is one direct-routing carve-out in all_plus_exclusions mode.
// Regex values use the deliberately small Go/ECMAScript-safe subset enforced
// by ValidateExclusions.
type Exclusion struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

// ValidateExclusions canonicalizes and validates exclusions before either the
// gateway signs them or a client activates them. Keeping this in one package
// prevents an accepted admin configuration from producing a bundle that the
// client must reject and leave on its last-known-good policy.
func ValidateExclusions(raw []Exclusion) ([]Exclusion, error) {
	if len(raw) > MaxExclusionsPerOS {
		return nil, fmt.Errorf("too many exclusions (max %d)", MaxExclusionsPerOS)
	}
	out := make([]Exclusion, 0, len(raw))
	for index, item := range raw {
		typ := strings.TrimSpace(item.Type)
		value := strings.TrimSpace(item.Value)
		if value == "" || len(value) > MaxExclusionLength || containsControl(value) {
			return nil, fmt.Errorf("entry %d has an invalid value", index)
		}
		switch typ {
		case "host":
			host, err := applicationpolicy.NormalizeHost(value)
			if err != nil {
				return nil, fmt.Errorf("entry %d has an invalid host", index)
			}
			value = host
		case "path", "contains":
		case "regex":
			if err := validatePortableRegex(value); err != nil {
				return nil, fmt.Errorf("entry %d has an invalid portable regex: %w", index, err)
			}
		default:
			return nil, fmt.Errorf("entry %d has an invalid type %q", index, item.Type)
		}
		out = append(out, Exclusion{Type: typ, Value: value})
	}
	return out, nil
}

// validatePortableRegex accepts a conservative expression subset whose syntax
// and matching behavior agree in Go's RE2 engine and an ECMAScript RegExp
// constructor. Inline flags, named groups, Unicode/POSIX classes, octal and
// engine-specific anchors/quoting are intentionally excluded. Nested
// repetitions are rejected because JavaScript engines use backtracking and a
// signed exclusion must not be able to stall PAC evaluation.
func validatePortableRegex(pattern string) error {
	if _, err := regexp.Compile(pattern); err != nil {
		return err
	}
	for index := 0; index < len(pattern); index++ {
		char := pattern[index]
		if char > unicode.MaxASCII {
			return fmt.Errorf("non-ASCII syntax is not supported")
		}
		if char == '(' && index+1 < len(pattern) && pattern[index+1] == '?' {
			if index+2 >= len(pattern) || pattern[index+2] != ':' {
				return fmt.Errorf("engine-specific group or flag syntax is not supported")
			}
		}
		if char != '\\' {
			continue
		}
		index++
		if index >= len(pattern) {
			return fmt.Errorf("trailing escape")
		}
		escaped := pattern[index]
		if strings.ContainsRune(`dDsSwWbBfnrtv\\.^$|?*+()[]{}-/`, rune(escaped)) {
			continue
		}
		return fmt.Errorf("escape \\%c is not in the portable subset", escaped)
	}
	if strings.Contains(pattern, "[[:") || strings.Contains(pattern, "[:^") {
		return fmt.Errorf("POSIX character classes are not supported")
	}
	expression, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return err
	}
	if hasNestedRepetition(expression, false) {
		return fmt.Errorf("nested repetition is not supported")
	}
	return nil
}

func hasNestedRepetition(expression *syntax.Regexp, insideRepetition bool) bool {
	isRepetition := expression.Op == syntax.OpStar || expression.Op == syntax.OpPlus ||
		expression.Op == syntax.OpQuest || expression.Op == syntax.OpRepeat
	if insideRepetition && isRepetition {
		return true
	}
	for _, child := range expression.Sub {
		if hasNestedRepetition(child, insideRepetition || isRepetition) {
			return true
		}
	}
	return false
}

func containsControl(value string) bool {
	for _, char := range value {
		if unicode.IsControl(char) {
			return true
		}
	}
	return false
}
