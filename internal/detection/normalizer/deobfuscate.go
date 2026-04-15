package normalizer

import "unicode/utf8"

// leet maps leet-speak digits/symbols to their letter equivalents.
var leet = map[byte]byte{
	'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's',
	'7': 't', '@': 'a', '$': 's', '!': 'i',
}

// deobfuscate collapses leetspeak, dot/space-separated single-letter
// runs, and repeated-char runs. Operates on UTF-8 bytes; multi-byte
// runes are passed through untouched.
func deobfuscate(in []byte, tr *Trace) []byte {
	// Step 1: leetspeak — substitute only digits/symbols adjacent to
	// ASCII letters on at least one side so we don't destroy phone
	// numbers or prices.
	leeted := make([]byte, len(in))
	leetChanged := false
	for i := 0; i < len(in); i++ {
		b := in[i]
		if repl, ok := leet[b]; ok {
			leftLetter := i > 0 && isASCIILetter(in[i-1])
			rightLetter := i+1 < len(in) && isASCIILetter(in[i+1])
			if leftLetter || rightLetter {
				leeted[i] = repl
				leetChanged = true
				continue
			}
		}
		leeted[i] = b
	}
	if leetChanged {
		tr.Flags |= FlagLeetspeak
	}

	// Step 2: dot/space-separated single letters. Scan for runs of the
	// shape `l.l.l.l` or `l l l l` (≥4 letters separated by single sep).
	sep := collapseSeparated(leeted, tr)

	// Step 3: repeated char collapse — runs of ≥3 identical letters → 1.
	return collapseRepeated(sep, tr)
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func collapseSeparated(in []byte, tr *Trace) []byte {
	out := make([]byte, 0, len(in))
	n := len(in)
	i := 0
	changed := false
	for i < n {
		// try to match a run l[sep]l[sep]... starting at i
		if isASCIILetter(in[i]) {
			j := i
			var sepCh byte
			count := 1
			// look ahead
			for j+2 < n && isASCIILetter(in[j+2]) && (in[j+1] == '.' || in[j+1] == ' ') {
				if count == 1 {
					sepCh = in[j+1]
				} else if in[j+1] != sepCh {
					break
				}
				j += 2
				count++
			}
			// The inner loop greedily absorbs any letter that sits one
			// separator away — which over-eats the first letter of a
			// following word. For input "i g n o r e all", it would land
			// on j='a' because in[11]=' ' and in[12]='a', even though 'a'
			// is the start of "all", not a standalone letter. Roll back
			// until the letter at position j is a true word-boundary
			// letter (either end-of-input or followed by a non-letter).
			for count >= 2 && j+1 < n && isASCIILetter(in[j+1]) {
				j -= 2
				count--
			}
			if count >= 4 {
				// Emit concatenated letters, then step past the last
				// letter only. The trailing separator (if any) is left
				// to the next iteration so it is preserved in the
				// output — otherwise "i g n o r e all" would collapse
				// to "ignoreall" and evade the rule engine.
				for k := i; k <= j; k += 2 {
					out = append(out, in[k])
				}
				i = j + 1
				changed = true
				continue
			}
		}
		out = append(out, in[i])
		i++
	}
	if changed {
		tr.Flags |= FlagSeparated
	}
	return out
}

func collapseRepeated(in []byte, tr *Trace) []byte {
	out := make([]byte, 0, len(in))
	changed := false
	n := len(in)
	i := 0
	for i < n {
		// Only collapse ASCII letter runs. Multi-byte runes passed through.
		if isASCIILetter(in[i]) {
			j := i + 1
			for j < n && in[j] == in[i] {
				j++
			}
			runLen := j - i
			if runLen >= 3 {
				out = append(out, in[i])
				changed = true
			} else {
				out = append(out, in[i:j]...)
			}
			i = j
			continue
		}
		_, sz := utf8.DecodeRune(in[i:])
		out = append(out, in[i:i+sz]...)
		i += sz
	}
	if changed {
		tr.Flags |= FlagRepeated
	}
	return out
}
