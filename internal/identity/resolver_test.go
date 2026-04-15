package identity

import (
	"context"
	"testing"
)

func TestIdentity_MarkAndCheckTrustedListener(t *testing.T) {
	ctx := context.Background()
	if IsTrustedListener(ctx) {
		t.Fatalf("fresh ctx should not be trusted")
	}
	trusted := MarkTrustedListener(ctx)
	if !IsTrustedListener(trusted) {
		t.Fatalf("expected ctx marked trusted")
	}
	// original ctx unchanged
	if IsTrustedListener(ctx) {
		t.Fatalf("original ctx should remain untrusted")
	}
}
