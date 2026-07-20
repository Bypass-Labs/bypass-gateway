package trafficrouting

import (
	"strings"
	"testing"
)

func TestValidateExclusionsSharedWireContract(t *testing.T) {
	tests := []struct {
		name       string
		item       Exclusion
		wantValue  string
		wantReject bool
	}{
		{name: "canonical host", item: Exclusion{Type: "host", Value: " Example.TEST. "}, wantValue: "example.test"},
		{name: "path", item: Exclusion{Type: "path", Value: "/private"}, wantValue: "/private"},
		{name: "contains", item: Exclusion{Type: "contains", Value: "tenant=internal"}, wantValue: "tenant=internal"},
		{name: "portable regex", item: Exclusion{Type: "regex", Value: `^https://[^/]+/regulated/`}, wantValue: `^https://[^/]+/regulated/`},
		{name: "noncapturing group", item: Exclusion{Type: "regex", Value: `(?:foo|bar)/[0-9]+`}, wantValue: `(?:foo|bar)/[0-9]+`},
		{name: "URL is not host", item: Exclusion{Type: "host", Value: "https://example.test/path"}, wantReject: true},
		{name: "single label is not host", item: Exclusion{Type: "host", Value: "intranet"}, wantReject: true},
		{name: "control in host", item: Exclusion{Type: "host", Value: "example.test\x00suffix"}, wantReject: true},
		{name: "control in path", item: Exclusion{Type: "path", Value: "/private\nheader"}, wantReject: true},
		{name: "Go inline flag", item: Exclusion{Type: "regex", Value: `(?i)secret`}, wantReject: true},
		{name: "Go named group", item: Exclusion{Type: "regex", Value: `(?P<name>foo)`}, wantReject: true},
		{name: "Go anchors", item: Exclusion{Type: "regex", Value: `\Afoo\z`}, wantReject: true},
		{name: "POSIX class", item: Exclusion{Type: "regex", Value: `[[:alpha:]]+`}, wantReject: true},
		{name: "Go quoting", item: Exclusion{Type: "regex", Value: `\Qfoo.bar\E`}, wantReject: true},
		{name: "nested repetition", item: Exclusion{Type: "regex", Value: `(a+)+$`}, wantReject: true},
		{name: "unknown type", item: Exclusion{Type: "glob", Value: "*.test"}, wantReject: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ValidateExclusions([]Exclusion{test.item})
			if test.wantReject {
				if err == nil {
					t.Fatalf("ValidateExclusions() = %+v, want rejection", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Type != test.item.Type || got[0].Value != test.wantValue {
				t.Fatalf("ValidateExclusions() = %+v", got)
			}
		})
	}
}

func TestValidateExclusionsEnforcesBounds(t *testing.T) {
	if _, err := ValidateExclusions([]Exclusion{{Type: "contains", Value: strings.Repeat("a", MaxExclusionLength+1)}}); err == nil {
		t.Fatal("oversized value was accepted")
	}
	items := make([]Exclusion, MaxExclusionsPerOS+1)
	for index := range items {
		items[index] = Exclusion{Type: "host", Value: "example.test"}
	}
	if _, err := ValidateExclusions(items); err == nil {
		t.Fatal("oversized list was accepted")
	}
}
