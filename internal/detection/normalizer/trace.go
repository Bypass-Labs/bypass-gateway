package normalizer

import "log/slog"

// Flag constants for Trace.Flags. Each step sets at most one bit.
const (
	FlagInvisibles      uint32 = 1 << 0
	FlagHomoglyph       uint32 = 1 << 1
	FlagEncodingDecoded uint32 = 1 << 2
	FlagLeetspeak       uint32 = 1 << 3
	FlagSeparated       uint32 = 1 << 4
	FlagRepeated        uint32 = 1 << 5
	FlagMarkup          uint32 = 1 << 6
	FlagLowercase       uint32 = 1 << 7
)

// Trace summarises what the normalizer observed WITHOUT leaking any
// input or output text. It is safe to include in structured logs.
type Trace struct {
	Flags         uint32
	DecodePasses  uint8
	OriginalLen   int
	NormalizedLen int
	// Entropy of the normalized output in bits/byte (Shannon). Used by
	// the scorer as a weak signal for encoded / random-looking bodies.
	Entropy float64
}

// LogValue implements slog.LogValuer — flags and counts only.
func (t Trace) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Uint64("flags", uint64(t.Flags)),
		slog.Int("decode_passes", int(t.DecodePasses)),
		slog.Int("orig_len", t.OriginalLen),
		slog.Int("norm_len", t.NormalizedLen),
		slog.Float64("entropy", t.Entropy),
	)
}
