// Package normalizer implements the six-step Tier-1 input normalizer
// described in TRD §5.3. The pipeline order is fixed and must not be
// reordered: invisibles → homoglyph → decode → deobfuscate → markup → lowercase.
//
// Inputs are rejected (not repaired) when:
//   - size > 64 KiB                  → ErrInputTooLarge
//   - bytes are not valid UTF-8      → ErrInvalidUTF8
//   - decode pass depth > 3          → ErrDecodeBomb
//   - cumulative decoded bytes > 4×  → ErrDecodeBomb
//
// Normalize never logs the raw input or output text. Only the Trace
// (flag bitset + lengths + decode-pass count) is ever suitable for slog.
// A separate PlaygroundNormalize is provided for the admin Playground
// (Slice 6) which is the ONLY surface that may return the normalized
// text to a caller who wants to display it.
//
// # Confusables table update procedure
//
// confusables.tsv is a hand-curated subset of the upstream Unicode
// confusables data. It is intentionally small (~500 entries) to keep
// the homoglyph step fast and auditable. Quarterly refresh:
//
//  1. Download https://www.unicode.org/Public/security/latest/confusables.txt
//  2. Filter to rows where target is ASCII letters/digits/punctuation
//  3. Keep: Cyrillic→Latin, Greek→Latin, fullwidth Latin/digits,
//     mathematical alphanumerics, common Latin extended, punctuation
//  4. Re-run TestHomoglyph_TableCoverage; add new rows as attacker
//     reports come in
package normalizer
