package scopetoken

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestSelfVerify_RejectsExpiredToken is the regression for the fail-open expiry
// gap: SelfVerify relaxes aud/htm/htu/arg_hash but must still reject an expired
// token, or the short TTL is defeated and stale tokens can be replayed.
func TestSelfVerify_RejectsExpiredToken(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	// Stamp the token far in the past so it is already expired at verify time.
	iss.now = func() time.Time { return time.Now().Add(-1 * time.Hour) }

	jws, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	if _, err := SelfVerify(jws, kr); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("SelfVerify on expired token = %v, want ErrTokenExpired", err)
	}
}

// TestSelfVerify_AcceptsFreshToken guards against over-rejection: a current
// token must still self-verify.
func TestSelfVerify_AcceptsFreshToken(t *testing.T) {
	iss, kr, _ := newIssuer(t)
	jws, _, err := iss.Mint(context.Background(), mintInput())
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if _, err := SelfVerify(jws, kr); err != nil {
		t.Fatalf("SelfVerify on fresh token: %v", err)
	}
}
