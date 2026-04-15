package normalizer

import (
	"context"
	"math"
	"unicode/utf8"
)

// MaxInputBytes is the hard size cap at normalizer entry (64 KiB).
const MaxInputBytes = 64 * 1024

// Normalize runs the six-step Tier-1 normalizer pipeline in the order
// mandated by TRD §5.3: invisibles → homoglyph → decode → deobfuscate →
// markup → lowercase.
//
// It NEVER logs the input or output bytes. Only the returned Trace is
// safe for structured logging.
func Normalize(ctx context.Context, in []byte) ([]byte, Trace, error) {
	if err := ctx.Err(); err != nil {
		return nil, Trace{}, err
	}
	var tr Trace
	tr.OriginalLen = len(in)

	if len(in) > MaxInputBytes {
		return nil, tr, ErrInputTooLarge
	}
	if !utf8.Valid(in) {
		return nil, tr, ErrInvalidUTF8
	}
	// Copy defensively — we must never mutate the caller's slice.
	buf := make([]byte, len(in))
	copy(buf, in)

	buf = stripInvisibles(buf, &tr)
	buf = foldHomoglyph(buf, &tr)

	decoded, err := decode(buf, &tr)
	if err != nil {
		return nil, tr, err
	}
	buf = decoded

	buf = deobfuscate(buf, &tr)
	buf = stripMarkup(buf, &tr)
	buf = toLower(buf, &tr)

	tr.NormalizedLen = len(buf)
	tr.Entropy = shannonEntropy(buf)
	return buf, tr, nil
}

// PlaygroundNormalize is the opt-in surface for the admin Playground
// (Slice 6). Production callers MUST use Normalize, which returns
// bytes that can be immediately consumed by the rule engine without
// a stringification round-trip.
func PlaygroundNormalize(ctx context.Context, in string) (string, Trace, error) {
	out, tr, err := Normalize(ctx, []byte(in))
	if err != nil {
		return "", tr, err
	}
	return string(out), tr, nil
}

// shannonEntropy returns bits/byte over b. Empty input → 0.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}
