package tenant

import (
	"errors"
	"testing"
)

// TestTenant_ValidateRejectsDuplicateIssuer is the regression for the false
// ErrAmbiguousIssuer lockout: a tenant listing the same issuer twice would land
// in the byIssuer index twice, so ByIssuer returned the same tenant more than
// once and the identity layer rejected every login for it. Validate must reject
// the duplicate at config-load time.
func TestTenant_ValidateRejectsDuplicateIssuer(t *testing.T) {
	tn := validTenant()
	tn.Issuers = []string{"https://idp.example.com", "https://idp.example.com"}

	err := tn.Validate()
	if !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("duplicate issuer: got %v, want ErrInvalidTenant", err)
	}
}

// TestTenant_ValidateAllowsDistinctIssuers guards against over-rejection.
func TestTenant_ValidateAllowsDistinctIssuers(t *testing.T) {
	tn := validTenant()
	tn.Issuers = []string{"https://idp.example.com", "https://idp2.example.com"}
	tn.JWKSURLs = []string{"https://idp.example.com/jwks", "https://idp2.example.com/jwks"}
	if err := tn.Validate(); err != nil {
		t.Fatalf("distinct issuers should validate: %v", err)
	}
}
