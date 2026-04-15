// Package builtin ships the embedded Slice-3 starter rule pack.
// The package has the ONLY init() in the detection tree: a malformed
// embedded corpus is a build-time bug and must panic, never silently
// degrade. See Slice 3 plan §6.
package builtin

import (
	_ "embed"

	"github.com/aifw/aifw/internal/detection/rules"
)

//go:embed starter.yaml
var starterYAML []byte

var starter *rules.RuleSet

// Documented init panic: the embedded corpus is validated at program
// start. Any load error is an unrecoverable build-time mistake.
func init() {
	rs, err := rules.Load(starterYAML)
	if err != nil {
		panic("builtin: starter rule pack failed to load: " + err.Error())
	}
	starter = rs
}

// MustLoad returns the loaded starter rule set. Panics on any attempt
// to call before init (impossible in normal use).
func MustLoad() *rules.RuleSet {
	if starter == nil {
		panic("builtin: starter not initialised")
	}
	return starter
}

// RawYAML returns a copy of the embedded corpus for test reuse.
func RawYAML() []byte {
	out := make([]byte, len(starterYAML))
	copy(out, starterYAML)
	return out
}
