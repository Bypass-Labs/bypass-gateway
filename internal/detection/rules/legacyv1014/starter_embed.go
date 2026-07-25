// Package legacyv1014 freezes the managed-rule pack shipped in desktop
// client v1.0.14. Servers use this pack only for policy-bundle requests that
// do not negotiate a newer wire capability.
package legacyv1014

import (
	_ "embed"

	"github.com/aifw/aifw/internal/detection/rules"
)

// Version is the first 16 hexadecimal characters of the canonical starter
// YAML SHA-256. It is pinned by the v1.0.14 client and is therefore part of
// the legacy wire protocol, not an alias for the current builtin pack.
const Version = "29dd6b3a2cabd3bb"

//go:embed starter.yaml
var starterYAML []byte

var starter *rules.RuleSet

func init() {
	var err error
	starter, err = rules.Load(starterYAML)
	if err != nil {
		panic("legacyv1014: frozen starter rule pack failed to load: " + err.Error())
	}
	if starter.Version != Version {
		panic("legacyv1014: frozen starter rule pack fingerprint changed")
	}
}

// MustLoad returns the frozen v1.0.14 managed-rule pack.
func MustLoad() *rules.RuleSet {
	if starter == nil {
		panic("legacyv1014: starter not initialised")
	}
	return starter
}

// RawYAML returns a copy of the exact v1.0.14 source fixture.
func RawYAML() []byte {
	out := make([]byte, len(starterYAML))
	copy(out, starterYAML)
	return out
}
