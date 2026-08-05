package detection

import (
	"strings"
	"testing"
)

func TestRedactTextRemovesEverySupportedSensitiveValue(t *testing.T) {
	input := "ssn 123-45-6789; card 4000 0000 0000 0002; api_key=sk-abcdefghijklmnopqrstuvwx"
	redacted, summary := RedactText(input)
	for _, secret := range []string{"123-45-6789", "4000 0000 0000 0002", "sk-abcdefghijklmnopqrstuvwx"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted text retained %q: %q", secret, redacted)
		}
	}
	for _, marker := range []string{"[REDACTED:SSN]", "[REDACTED:PAYMENT_CARD]", "api_key= [REDACTED:SECRET]"} {
		if !strings.Contains(redacted, marker) {
			t.Fatalf("redacted text missing %q: %q", marker, redacted)
		}
	}
	if summary.Count != 3 || len(summary.Categories) != 3 {
		t.Fatalf("summary = %+v, want three values and categories", summary)
	}
	if got := RedactionDescription(summary); got != "Redacted 3 sensitive values: Payment card, Secret, Social Security number" {
		t.Fatalf("description = %q", got)
	}
}

func TestRedactTextIsIdempotentAndDoesNotRetainSuffixes(t *testing.T) {
	first, summary := RedactText("token: abcdefghijklmnopqrstuvwxyz 123-45-6789")
	second, secondSummary := RedactText(first)
	if first != second || summary.Count != 2 || secondSummary.Count != 0 {
		t.Fatalf("redaction was not idempotent: first=%q second=%q summaries=%+v/%+v", first, second, summary, secondSummary)
	}
	if strings.Contains(first, "6789") || strings.Contains(first, "wxyz") {
		t.Fatalf("redaction retained an original suffix: %q", first)
	}
}

func TestRedactTextLeavesBenignTextUnchanged(t *testing.T) {
	const input = "Summarize the quarterly report."
	got, summary := RedactText(input)
	if got != input || summary.Count != 0 || len(summary.Categories) != 0 {
		t.Fatalf("benign redaction = %q / %+v", got, summary)
	}
}
