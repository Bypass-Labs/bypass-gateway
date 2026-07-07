package abac

import (
	"strings"
	"testing"
)

// TestDepth_CountsParenNesting is the regression for the depth cap tripping ~5x
// too early: depth must count paren-nesting levels (the documented 16), not
// every grammar-function call. A single flat comparison consumes no depth, and
// nesting up to maxDepth parens parses.
func TestDepth_CountsParenNesting(t *testing.T) {
	base := `identity.attributes.region == "eu"`

	// Flat comparison and moderate nesting must parse.
	for _, n := range []int{0, 1, 3, 10, maxDepth} {
		src := strings.Repeat("(", n) + base + strings.Repeat(")", n)
		if _, err := Parse(src, newOracle()); err != nil {
			t.Fatalf("%d paren levels should parse, got %v", n, err)
		}
	}

	// A long flat && chain does not recurse (handled by a loop), so no depth.
	long := base
	for i := 0; i < 200; i++ {
		long += " && " + base
	}
	if _, err := Parse(long, newOracle()); err != nil {
		t.Fatalf("a 200-term flat && chain should parse, got %v", err)
	}

	// Well beyond the cap must be rejected.
	deep := strings.Repeat("(", maxDepth*3) + base + strings.Repeat(")", maxDepth*3)
	if _, err := Parse(deep, newOracle()); err == nil {
		t.Fatal("nesting far beyond maxDepth should be rejected")
	}
}
