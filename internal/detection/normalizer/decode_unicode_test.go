package normalizer

import (
	"context"
	"strings"
	"testing"
)

func TestNormalizePreservesUnicodeEscapeRunSignal(t *testing.T) {
	got, trace, err := Normalize(context.Background(), []byte(`payload \u0068\u0061\u0063\u006b`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), hexEscapeMarker) || !strings.Contains(string(got), "hack") {
		t.Fatalf("normalized Unicode escapes = %q, want provenance marker and decoded text", got)
	}
	if trace.Flags&FlagEncodingDecoded == 0 {
		t.Fatalf("normalized Unicode escapes did not set encoding flag: %+v", trace)
	}
}

func TestNormalizeDoesNotFlagSerializerUnicodeEscapes(t *testing.T) {
	for _, test := range []struct {
		name    string
		input   string
		decoded string
	}{
		{name: "cjk", input: `\u4f60\u597d\u4e16\u754c`, decoded: "你好世界"},
		{name: "surrogate_pair_emoji", input: `\ud83d\ude00\ud83d\ude00`, decoded: "😀😀"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, _, err := Normalize(context.Background(), []byte(test.input))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(got), hexEscapeMarker) {
				t.Fatalf("benign serializer escapes gained obfuscation marker: %q", got)
			}
			if !strings.Contains(string(got), test.decoded) {
				t.Fatalf("normalized serializer escapes = %q, want decoded %q", got, test.decoded)
			}
		})
	}
}
