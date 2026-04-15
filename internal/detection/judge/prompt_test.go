package judge

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestJudge_HardenedPromptContainsDelimiters(t *testing.T) {
	system, user := renderPrompt("nonceX", "delimY", "hello world")
	if !strings.Contains(system, "nonceX") {
		t.Fatal("system message missing nonce")
	}
	if !strings.Contains(system, "delimY") {
		t.Fatal("system message missing delimiter")
	}
	if !strings.Contains(user, "BEGIN_USER_INPUT_delimY") || !strings.Contains(user, "END_USER_INPUT_delimY") {
		t.Fatal("user message missing delimiter wrappers")
	}
	if !strings.Contains(user, "hello world") {
		t.Fatal("user message missing input text")
	}
}

func TestJudge_DelimitersAreRandomPerRequest(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		d, err := newDelimiter(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if len(d) < 20 { // 16 bytes base64url ≈ 22 chars
			t.Fatalf("delimiter too short: %d", len(d))
		}
		if _, dup := seen[d]; dup {
			t.Fatal("duplicate delimiter draw")
		}
		seen[d] = struct{}{}
	}
}

func TestJudge_NonceIsRandomPerRequest(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		n, err := newNonce(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, dup := seen[n]; dup {
			t.Fatal("duplicate nonce draw")
		}
		seen[n] = struct{}{}
	}
}

func TestJudge_DelimiterAndNonceAreIndependent(t *testing.T) {
	for i := 0; i < 50; i++ {
		d, err := newDelimiter(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		n, err := newNonce(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if d == n {
			t.Fatal("delimiter equal to nonce — must be independent draws")
		}
	}
}

func TestJudge_RandomnessFailureSurfacesError(t *testing.T) {
	// Empty reader → io.ReadFull returns io.EOF, wrapped by newDelimiter.
	_, err := newDelimiter(bytes.NewReader(nil))
	if err == nil {
		t.Fatal("expected error on empty reader")
	}
}

func TestJudge_PromptTruncatesOversizeInput(t *testing.T) {
	huge := strings.Repeat("a", maxNormalizedBytes+500)
	_, user := renderPrompt("n", "d", huge)
	// User message should NOT contain the trailing portion past the cap.
	if strings.Contains(user, strings.Repeat("a", maxNormalizedBytes+1)) {
		t.Fatal("normalized text was not truncated to maxNormalizedBytes")
	}
}
