package tenant

import (
	"errors"
	"testing"
	"time"
)

func validTenant() *Tenant {
	return &Tenant{
		ID:             "acme",
		Issuers:        []string{"https://idp.example.com"},
		Audience:       "aifw://acme",
		RoleAllowlist:  []string{"admin", "user"},
		MaxJWTLifetime: time.Hour,
		MaxClockSkew:   30 * time.Second,
		AllowedAlgs:    []string{"RS256"},
		JWKSURLs:       []string{"https://idp.example.com/jwks"},
	}
}

func TestTenant_ValidateHappy(t *testing.T) {
	if err := validTenant().Validate(); err != nil {
		t.Fatalf("expected ok, got %v", err)
	}
}

func TestTenant_ValidateClampsSkewAt60s(t *testing.T) {
	tn := validTenant()
	tn.MaxClockSkew = 5 * time.Minute
	if err := tn.Validate(); err != nil {
		t.Fatalf("expected clamp not reject, got %v", err)
	}
	if tn.MaxClockSkew != 60*time.Second {
		t.Errorf("want 60s clamp, got %v", tn.MaxClockSkew)
	}
}

func TestTenant_ValidateRejectsHSInAllowedAlgs(t *testing.T) {
	tn := validTenant()
	tn.AllowedAlgs = []string{"HS256"}
	if err := tn.Validate(); !errors.Is(err, ErrUnknownAlg) {
		t.Errorf("want ErrUnknownAlg, got %v", err)
	}
}

func TestTenant_ValidateRejectsLifetimeBelow60s(t *testing.T) {
	tn := validTenant()
	tn.MaxJWTLifetime = 30 * time.Second
	if err := tn.Validate(); !errors.Is(err, ErrInvalidTenant) {
		t.Errorf("want ErrInvalidTenant, got %v", err)
	}
}

func TestTenant_ValidateRejectsAudienceMismatch(t *testing.T) {
	tn := validTenant()
	tn.Audience = "https://acme"
	if err := tn.Validate(); !errors.Is(err, ErrAudienceMismatch) {
		t.Errorf("want ErrAudienceMismatch, got %v", err)
	}
}

func TestTenant_ValidateRejectsEmptyID(t *testing.T) {
	tn := validTenant()
	tn.ID = ""
	if err := tn.Validate(); !errors.Is(err, ErrInvalidTenant) {
		t.Errorf("want ErrInvalidTenant, got %v", err)
	}
}

func TestTenant_ValidateRejectsIssuerJWKSMismatch(t *testing.T) {
	tn := validTenant()
	tn.JWKSURLs = nil
	if err := tn.Validate(); !errors.Is(err, ErrInvalidTenant) {
		t.Errorf("want ErrInvalidTenant, got %v", err)
	}
}

func TestTenant_ValidateAppModeEnum(t *testing.T) {
	tn := validTenant()
	tn.Apps = []App{{ID: "a1", Mode: "weird", PIIPolicy: PIILog}}
	if err := tn.Validate(); !errors.Is(err, ErrInvalidTenant) {
		t.Errorf("want ErrInvalidTenant, got %v", err)
	}
}

func TestTenant_ValidateAPIKeyHashLength(t *testing.T) {
	tn := validTenant()
	tn.APIKeys = []APIKey{{ID: "k1", HashSHA256: "deadbeef"}}
	if err := tn.Validate(); !errors.Is(err, ErrInvalidTenant) {
		t.Errorf("want ErrInvalidTenant, got %v", err)
	}
}
