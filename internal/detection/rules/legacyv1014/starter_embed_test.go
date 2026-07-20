package legacyv1014

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

const fullSourceSHA256 = "29dd6b3a2cabd3bb09c6c70c4b9a9ede28321c3bfa55a595d67fcc7f696247e8"

func TestFrozenV1014PackFingerprintAndContent(t *testing.T) {
	sum := sha256.Sum256(RawYAML())
	if got := hex.EncodeToString(sum[:]); got != fullSourceSHA256 {
		t.Fatalf("frozen v1.0.14 source SHA-256 = %q, want %q", got, fullSourceSHA256)
	}
	pack := MustLoad()
	if pack.Version != Version || pack.Version != fullSourceSHA256[:16] {
		t.Fatalf("frozen v1.0.14 version = %q, want %q", pack.Version, Version)
	}
	if len(pack.Rules) != 42 || len(pack.Combos) != 9 {
		t.Fatalf("frozen v1.0.14 content = %d regex + %d combo rules, want 42 + 9", len(pack.Rules), len(pack.Combos))
	}
	wantFirst, wantLast := "R-EN-PI-001", "R-EN-COMBO-009"
	if pack.Rules[0].ID != wantFirst || pack.Combos[len(pack.Combos)-1].ID != wantLast {
		t.Fatalf("frozen v1.0.14 rule boundaries = %q ... %q, want %q ... %q", pack.Rules[0].ID, pack.Combos[len(pack.Combos)-1].ID, wantFirst, wantLast)
	}
}
