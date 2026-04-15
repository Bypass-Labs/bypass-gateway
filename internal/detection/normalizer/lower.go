package normalizer

import "strings"

// toLower lowercases the bytes. ASCII fast path if possible.
func toLower(in []byte, tr *Trace) []byte {
	asciiOnly := true
	needsChange := false
	for _, b := range in {
		if b >= 0x80 {
			asciiOnly = false
		}
		if b >= 'A' && b <= 'Z' {
			needsChange = true
		}
	}
	if !needsChange && asciiOnly {
		return in
	}
	if asciiOnly {
		out := make([]byte, len(in))
		for i, b := range in {
			if b >= 'A' && b <= 'Z' {
				out[i] = b + 32
			} else {
				out[i] = b
			}
		}
		tr.Flags |= FlagLowercase
		return out
	}
	// unicode fallback
	s := strings.ToLower(string(in))
	if s != string(in) {
		tr.Flags |= FlagLowercase
	}
	return []byte(s)
}
