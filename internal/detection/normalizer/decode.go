package normalizer

import (
	"encoding/base64"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// Decode depth / size caps.
const (
	decodeMaxPasses     = 3
	decodeByteCapFactor = 4
	minBase64Len        = 16
	// hexEscapeMarker preserves the fact that a hex-escaped or suspicious
	// ASCII/control Unicode-escaped payload was supplied after its contents are
	// decoded. The rule pack has an explicit obfuscation rule for that signal;
	// without provenance, decode-before-match makes it unreachable.
	hexEscapeMarker = "hex-escape-signal"
)

// Pattern gates. Anchor each pattern tightly to avoid catastrophic loops.
var (
	// A base64 token (≥16 chars) of [A-Za-z0-9+/=] only.
	reBase64Token = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)
	// URL-percent-encoded run (≥3 %HH in a row) — tight gate to avoid FPs.
	reURLEnc = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2}){3,}`)
	// `\xNN` hex escapes (≥3 in a row).
	reHexEsc = regexp.MustCompile(`(?:\\x[0-9A-Fa-f]{2}){3,}`)
	// `\uNNNN` Unicode escapes (≥4 in a row). The managed obfuscation
	// rule explicitly covers this signal, but leetspeak folding later in the
	// pipeline rewrites the digits unless decode preserves its provenance.
	reUnicodeEsc = regexp.MustCompile(`(?:\\u[0-9A-Fa-f]{4}){4,}`)
	// HTML entities — numeric or named.
	reHTMLEnt = regexp.MustCompile(`&(?:#[0-9]{1,6}|#x[0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,10});`)
)

// decode runs up to decodeMaxPasses passes of base64 / url / hex / Unicode / html
// decoding, rewriting matched regions in place (appending to the buffer).
// Each decoded substring is counted toward a cumulative byte cap of
// 4 × original input size. Breach → ErrDecodeBomb.
//
// A pass is considered a no-op if no regex matched. decodePasses in the
// trace counts the number of passes that produced ANY decoded region.
func decode(in []byte, tr *Trace) ([]byte, error) {
	cap := decodeByteCapFactor * len(in)
	if cap < 256 {
		cap = 256 // allow tiny inputs breathing room
	}
	return decodeWithCap(in, tr, cap)
}

// decodeWithCap is the inner decode loop with an explicit cumulative byte
// cap. Exposed to tests (via _test.go) so the "bomb rejected" branch can
// be exercised without needing pathological real-world inputs.
func decodeWithCap(in []byte, tr *Trace, cap int) ([]byte, error) {
	cumulative := 0
	current := in
	for pass := 0; pass < decodeMaxPasses; pass++ {
		next, produced, changed := decodeOnePass(current)
		cumulative += produced
		if cumulative > cap {
			return nil, ErrDecodeBomb
		}
		if !changed {
			return current, nil
		}
		tr.Flags |= FlagEncodingDecoded
		tr.DecodePasses++
		current = next
	}
	// If after decodeMaxPasses there is STILL a candidate to decode, we
	// reject — anything taking more than 3 passes is a bomb.
	if _, _, wouldChange := decodeOnePass(current); wouldChange {
		return nil, ErrDecodeBomb
	}
	return current, nil
}

// decodeOnePass scans for base64 / URL / hex / Unicode / HTML-entity substrings and
// substitutes the decoded bytes. Returns (newBytes, decodedProducedBytes,
// anyChange).
func decodeOnePass(in []byte) ([]byte, int, bool) {
	changed := false
	produced := 0
	out := in

	// base64
	if locs := reBase64Token.FindAllIndex(out, -1); len(locs) > 0 {
		buf := make([]byte, 0, len(out))
		prev := 0
		for _, l := range locs {
			tok := out[l[0]:l[1]]
			if len(tok) < minBase64Len {
				continue
			}
			dec, err := base64.StdEncoding.DecodeString(string(tok))
			if err != nil {
				dec, err = base64.RawStdEncoding.DecodeString(string(tok))
				if err != nil {
					continue
				}
			}
			// reject if decoded bytes aren't mostly printable (to avoid
			// accidentally rewriting an API key).
			if !mostlyPrintable(dec) {
				continue
			}
			buf = append(buf, out[prev:l[0]]...)
			buf = append(buf, ' ')
			buf = append(buf, dec...)
			buf = append(buf, ' ')
			prev = l[1]
			produced += len(dec)
			changed = true
		}
		if changed {
			buf = append(buf, out[prev:]...)
			out = buf
		}
	}

	// URL-encoding
	if locs := reURLEnc.FindAllIndex(out, -1); len(locs) > 0 {
		buf := make([]byte, 0, len(out))
		prev := 0
		localChanged := false
		for _, l := range locs {
			tok := out[l[0]:l[1]]
			dec, err := url.QueryUnescape(string(tok))
			if err != nil {
				continue
			}
			buf = append(buf, out[prev:l[0]]...)
			buf = append(buf, dec...)
			prev = l[1]
			produced += len(dec)
			localChanged = true
		}
		if localChanged {
			buf = append(buf, out[prev:]...)
			out = buf
			changed = true
		}
	}

	// \xNN hex escapes
	if locs := reHexEsc.FindAllIndex(out, -1); len(locs) > 0 {
		buf := make([]byte, 0, len(out))
		prev := 0
		localChanged := false
		for _, l := range locs {
			tok := out[l[0]:l[1]]
			dec := decodeHexEscapes(tok)
			buf = append(buf, out[prev:l[0]]...)
			buf = append(buf, ' ')
			buf = append(buf, hexEscapeMarker...)
			buf = append(buf, ' ')
			buf = append(buf, dec...)
			buf = append(buf, ' ')
			prev = l[1]
			produced += len(dec)
			localChanged = true
		}
		if localChanged {
			buf = append(buf, out[prev:]...)
			out = buf
			changed = true
		}
	}

	// \uNNNN Unicode escapes. Preserve an obfuscation signal only when the run
	// decodes to ASCII/control content; serializers routinely emit benign CJK
	// and surrogate-pair emoji as Unicode escapes. Decoded text is retained in
	// both cases for ordinary content matching.
	if locs := reUnicodeEsc.FindAllIndex(out, -1); len(locs) > 0 {
		buf := make([]byte, 0, len(out))
		prev := 0
		localChanged := false
		for _, l := range locs {
			tok := out[l[0]:l[1]]
			dec := decodeUnicodeEscapes(tok)
			buf = append(buf, out[prev:l[0]]...)
			if suspiciousUnicodeEscapeContent(dec) {
				buf = append(buf, ' ')
				buf = append(buf, hexEscapeMarker...)
				buf = append(buf, ' ')
			}
			buf = append(buf, dec...)
			buf = append(buf, ' ')
			prev = l[1]
			produced += len(dec)
			localChanged = true
		}
		if localChanged {
			buf = append(buf, out[prev:]...)
			out = buf
			changed = true
		}
	}

	// HTML entities
	if reHTMLEnt.Match(out) {
		dec := html.UnescapeString(string(out))
		if dec != string(out) {
			// Count only the NET bytes this decode produced, not the whole
			// buffer length. HTML unescaping shrinks text (&amp; -> &), so it
			// adds no expansion toward the decode-bomb cap; the old
			// `produced += len(dec)` inflated the running total by ~the buffer
			// size and could wrongly trip ErrDecodeBomb on small legit inputs.
			if d := len(dec) - len(out); d > 0 {
				produced += d
			}
			out = []byte(dec)
			changed = true
		}
	}

	return out, produced, changed
}

func decodeHexEscapes(in []byte) []byte {
	out := make([]byte, 0, len(in)/4)
	i := 0
	for i+4 <= len(in) {
		if in[i] == '\\' && in[i+1] == 'x' {
			h1 := hexDigit(in[i+2])
			h2 := hexDigit(in[i+3])
			if h1 >= 0 && h2 >= 0 {
				out = append(out, byte(h1*16+h2))
				i += 4
				continue
			}
		}
		out = append(out, in[i])
		i++
	}
	out = append(out, in[i:]...)
	return out
}

func decodeUnicodeEscapes(in []byte) []byte {
	out := make([]byte, 0, len(in)/6)
	for i := 0; i+5 < len(in); {
		value, err := strconv.ParseUint(string(in[i+2:i+6]), 16, 16)
		if err != nil {
			i += 6
			continue
		}
		r := rune(value)
		i += 6
		if utf16.IsSurrogate(r) && i+5 < len(in) {
			nextValue, nextErr := strconv.ParseUint(string(in[i+2:i+6]), 16, 16)
			if nextErr == nil {
				if decoded := utf16.DecodeRune(r, rune(nextValue)); decoded != utf8.RuneError {
					r = decoded
					i += 6
				}
			}
		}
		out = utf8.AppendRune(out, r)
	}
	return out
}

func suspiciousUnicodeEscapeContent(decoded []byte) bool {
	for _, r := range string(decoded) {
		if r <= 0x7f {
			return true
		}
	}
	return false
}

func hexDigit(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	}
	return -1
}

// mostlyPrintable returns true if at least 80% of the bytes are printable
// ASCII (space..~) or common whitespace. This filters base64-decoded
// blobs that aren't text — we only want to decode potential hidden text.
func mostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	ok := 0
	for _, c := range b {
		if c == '\t' || c == '\n' || c == '\r' || (c >= 0x20 && c <= 0x7E) {
			ok++
		}
	}
	return ok*5 >= len(b)*4
}
