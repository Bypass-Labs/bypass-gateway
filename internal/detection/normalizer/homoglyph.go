package normalizer

import (
	_ "embed"
	"strings"
	"unicode/utf8"
)

//go:embed confusables.tsv
var confusablesTSV string

// confusables maps a source rune to its ASCII replacement (possibly
// multi-char, e.g. "ae" for U+00E6). Loaded exactly once via a
// documented init panic — the ONLY init panic in this codebase.
var confusables map[rune]string

// Confusables returns a defensive copy of the curated rune-to-ASCII mapping.
// Clients that enforce a subset of the normalizer can therefore use the same
// corpus without gaining the ability to mutate the process-global table.
func Confusables() map[rune]string {
	out := make(map[rune]string, len(confusables))
	for source, replacement := range confusables {
		out[source] = replacement
	}
	return out
}

// documented init panic: a malformed embedded corpus is a build-time bug.
func init() {
	m := make(map[rune]string, 600)
	for ln, line := range strings.Split(confusablesTSV, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Format: <hex-codepoint>\t<replacement-ASCII>[\t<comment>]
		fields := strings.SplitN(line, "\t", 3)
		if len(fields) < 2 {
			panic("normalizer: confusables.tsv malformed line " + itoa(ln+1))
		}
		cp, err := parseHex(fields[0])
		if err != nil {
			panic("normalizer: confusables.tsv bad codepoint line " + itoa(ln+1))
		}
		repl := fields[1]
		for i := 0; i < len(repl); i++ {
			if repl[i] >= 0x80 {
				panic("normalizer: confusables.tsv non-ASCII replacement line " + itoa(ln+1))
			}
		}
		m[cp] = repl
	}
	confusables = m
}

func parseHex(s string) (rune, error) {
	var n rune
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			n = n<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			n = n<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			n = n<<4 | rune(c-'A'+10)
		default:
			return 0, errBadHex
		}
	}
	return n, nil
}

var errBadHex = &normErr{"bad hex"}

type normErr struct{ s string }

func (e *normErr) Error() string { return e.s }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// foldHomoglyph walks the runes and replaces any codepoint present in
// the confusables map. Sets FlagHomoglyph if any substitution occurred.
func foldHomoglyph(in []byte, tr *Trace) []byte {
	changed := false
	// Fast path: pure ASCII stays ASCII.
	asciiOnly := true
	for _, b := range in {
		if b >= 0x80 {
			asciiOnly = false
			break
		}
	}
	if asciiOnly {
		return in
	}
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		r, sz := utf8.DecodeRune(in[i:])
		if r < 0x80 {
			out = append(out, byte(r))
			i += sz
			continue
		}
		if repl, ok := confusables[r]; ok {
			out = append(out, repl...)
			changed = true
			i += sz
			continue
		}
		out = append(out, in[i:i+sz]...)
		i += sz
	}
	if changed {
		tr.Flags |= FlagHomoglyph
	}
	return out
}
