package normalizer

import (
	"unicode/utf8"
)

// stripInvisibles removes zero-width, bidi control, tag, soft-hyphen,
// and variation-selector codepoints. Sets FlagInvisibles if any were
// removed. Input is assumed to be valid UTF-8 (caller checks).
func stripInvisibles(in []byte, tr *Trace) []byte {
	changed := false
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		r, sz := utf8.DecodeRune(in[i:])
		if isInvisible(r) {
			changed = true
			i += sz
			continue
		}
		out = append(out, in[i:i+sz]...)
		i += sz
	}
	if changed {
		tr.Flags |= FlagInvisibles
	}
	return out
}

func isInvisible(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, // zero-width
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // bidi embedding / override
		0x2066, 0x2067, 0x2068, 0x2069, // bidi isolates
		0x200E, 0x200F, // LRM/RLM
		0x00AD: // soft hyphen
		return true
	}
	if r >= 0xFE00 && r <= 0xFE0F { // variation selectors
		return true
	}
	if r >= 0xE0000 && r <= 0xE007F { // tag block
		return true
	}
	return false
}
