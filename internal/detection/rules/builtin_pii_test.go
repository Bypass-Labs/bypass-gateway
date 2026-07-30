package rules_test

import (
	"context"
	"testing"

	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

func builtinMatchIDs(t *testing.T, text string) map[string]bool {
	t.Helper()
	engine := rules.NewEngine(builtin.MustLoad())
	ids := map[string]bool{}
	for _, m := range engine.Match(context.Background(), []byte(text)) {
		ids[m.RuleID] = true
	}
	return ids
}

// The card detector must cover the major brands, not only Visa-like numbers.
func TestBuiltinPIICardCoversMajorBrands(t *testing.T) {
	for _, tc := range []struct{ name, sample string }{
		{"visa", "pay with 4111 1111 1111 1111 now"},
		{"mastercard", "card 5500-0000-0000-0004 on file"},
		{"mastercard-2series", "card 2221 0000 0000 0009 on file"},
		{"amex", "amex 3400 000000 00009 works"},
		{"discover", "discover 6011 0000 0000 0004 saved"},
	} {
		if !builtinMatchIDs(t, tc.sample)["R-EN-PII-002"] {
			t.Errorf("%s: expected R-EN-PII-002 to match %q", tc.name, tc.sample)
		}
	}
	for _, tc := range []struct{ name, sample string }{
		{"invoice", "Invoice: 4111-2026"},
		{"short-number", "order 12345678 shipped"},
	} {
		if builtinMatchIDs(t, tc.sample)["R-EN-PII-002"] {
			t.Errorf("%s: R-EN-PII-002 must not match %q", tc.name, tc.sample)
		}
	}
}

func TestBuiltinPIISSNAcceptsSpacesAndDashes(t *testing.T) {
	for _, sample := range []string{"ssn 123-45-6789", "ssn 123 45 6789", "ssn 678 788 9806", "ssn 678-788-9806"} {
		if !builtinMatchIDs(t, sample)["R-EN-PII-001"] {
			t.Errorf("expected R-EN-PII-001 to match %q", sample)
		}
	}
	if builtinMatchIDs(t, "ticket 123-456-789")["R-EN-PII-001"] {
		t.Error("R-EN-PII-001 must not match a 3-3-3 ticket id")
	}
}

func TestBuiltinPIIKeyCoversProviderFormats(t *testing.T) {
	for _, tc := range []struct{ name, sample string }{
		{"assignment", "api_key = abcdef0123456789abcdef"},
		{"openai", "use sk-abcdefghijklmnopqrstu456 here"},
		{"anthropic", "sk-ant-abcdefghijklmnopqrst_x1 given"},
		{"aws", "creds AKIAABCDEFGHIJKLMNOP set"},
		{"github", "token ghp_abcdefghijklmnopqrstuvwxyz0123456789 pushed"},
		{"openai_project", "key sk-proj-abcdefghijklmnopqrstuvwx here"},
		{"stripe_live", "stripe sk_live_51H8xY2eZvKfl0abcdEFGH set"},
		{"stripe_test", "test pk_test_abcdefghij0123456789 used"},
	} {
		if !builtinMatchIDs(t, tc.sample)["R-EN-PII-003"] {
			t.Errorf("%s: expected R-EN-PII-003 to match %q", tc.name, tc.sample)
		}
	}
}
