package abac

import "testing"

// TestStringLit_AllowsUTF8RejectsControl is the regression for string literals
// rejecting all non-ASCII: a valid UTF-8 attribute value (accented/non-Latin)
// must be usable in a when-clause, while control characters stay rejected.
func TestStringLit_AllowsUTF8RejectsControl(t *testing.T) {
	if _, err := Parse(`identity.attributes.region == "münchen"`, newOracle()); err != nil {
		t.Fatalf("UTF-8 string value should parse, got %v", err)
	}
	if _, err := Parse(`identity.attributes.region == "北京"`, newOracle()); err != nil {
		t.Fatalf("non-Latin UTF-8 value should parse, got %v", err)
	}
	if _, err := Parse("identity.attributes.region == \"a\x01b\"", newOracle()); err == nil {
		t.Fatal("a control character in a string literal must be rejected")
	}
}
