package detection

import (
	"regexp"
	"sort"
	"strings"
)

// RedactionSummary describes content changed by RedactText without retaining
// the sensitive values themselves.
type RedactionSummary struct {
	Count      int
	Categories []string
}

var (
	assignedSecretPattern = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token)\s*([:=])\s*[a-z0-9_-]{16,}`)
	knownSecretPattern    = regexp.MustCompile(`(?i)\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|gh[po]_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20,}|AIza[A-Za-z0-9_-]{35}|xoxb-[0-9]{8,}-[0-9]{8,}-[A-Za-z0-9]+)\b`)
	privateKeyPattern     = regexp.MustCompile(`(?s)-----BEGIN (?:RSA |EC )?PRIVATE KEY-----.*?-----END (?:RSA |EC )?PRIVATE KEY-----`)
	ssnRedactionPattern   = regexp.MustCompile(`\b\d{3}[- ]\d{2}[- ]\d{4}\b`)
	cardRedactionPattern  = regexp.MustCompile(`\b(?:4\d{3}(?:[ -]?\d{4}){3}|5[1-5]\d{2}(?:[ -]?\d{4}){3}|2[2-7]\d{2}(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|6(?:011|5\d{2})(?:[ -]?\d{4}){3})\b`)
)

// RedactText replaces every supported sensitive value with a stable marker.
// Its patterns intentionally mirror the managed PII detector pack so a value
// classified by that pack is not sent upstream unchanged under pii_policy:
// redact. The replacement markers contain no original-value suffixes.
func RedactText(text string) (string, RedactionSummary) {
	if text == "" {
		return text, RedactionSummary{}
	}

	categories := map[string]struct{}{}
	count := 0
	replace := func(pattern *regexp.Regexp, replacement, category string) {
		matches := pattern.FindAllStringIndex(text, -1)
		if len(matches) == 0 {
			return
		}
		count += len(matches)
		categories[category] = struct{}{}
		text = pattern.ReplaceAllString(text, replacement)
	}

	// Replace assignment expressions first so the useful field label remains
	// visible while its value is removed. Later key patterns cannot re-match the
	// stable marker.
	replace(assignedSecretPattern, `${1}${2} [REDACTED:SECRET]`, "Secret")
	replace(privateKeyPattern, `[REDACTED:PRIVATE_KEY]`, "Private key")
	replace(knownSecretPattern, `[REDACTED:SECRET]`, "Secret")
	replace(ssnRedactionPattern, `[REDACTED:SSN]`, "Social Security number")
	replace(cardRedactionPattern, `[REDACTED:PAYMENT_CARD]`, "Payment card")

	ordered := make([]string, 0, len(categories))
	for category := range categories {
		ordered = append(ordered, category)
	}
	sort.Strings(ordered)
	return text, RedactionSummary{Count: count, Categories: ordered}
}

// RedactionDescription returns bounded customer-facing evidence that never
// includes the matched value.
func RedactionDescription(summary RedactionSummary) string {
	if summary.Count == 0 {
		return ""
	}
	label := "values"
	if summary.Count == 1 {
		label = "value"
	}
	detail := strings.Join(summary.Categories, ", ")
	if detail == "" {
		return "Redacted " + itoaRedaction(summary.Count) + " sensitive " + label
	}
	return "Redacted " + itoaRedaction(summary.Count) + " sensitive " + label + ": " + detail
}

func itoaRedaction(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for value > 0 {
		i--
		digits[i] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[i:])
}
