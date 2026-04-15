package identity

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func sampleIdentity() *Identity {
	return &Identity{
		Sub:                     "user-secret-42",
		Tenant:                  "acme",
		Roles:                   []string{"admin"},
		RawRolesBeforeAllowlist: []string{"admin", "user"},
		AuthMethod:              AuthOIDC,
		SessionID:               "sid-1",
		IssuedAt:                time.Unix(1700000000, 0),
		ExpiresAt:               time.Unix(1700003600, 0),
		JTI:                     "j1",
		SourceIP:                "203.0.113.9",
		UserAgent:               "curl",
		IssuerRaw:               "https://idp.example.com",
		Kid:                     "k1",
		AlgRaw:                  "RS256",
	}
}

func TestIdentity_AuditFieldsNeverLogsRawSub(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	id := sampleIdentity()
	logger.Info("auth", slog.Any("identity", id))
	out := buf.String()
	if strings.Contains(out, "user-secret-42") {
		t.Errorf("raw sub leaked: %s", out)
	}
	if strings.Contains(out, `"sub"`) {
		t.Errorf("sub key present: %s", out)
	}
}

func TestIdentity_LogValueRedactsProvenance(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	id := sampleIdentity()
	logger.Info("auth", slog.Any("identity", id))
	out := buf.String()
	if strings.Contains(out, "203.0.113.9") {
		t.Errorf("source_ip leaked: %s", out)
	}
	if strings.Contains(out, "curl") {
		t.Errorf("user_agent leaked: %s", out)
	}
	if strings.Contains(out, `"raw_roles"`) {
		t.Errorf("raw roles leaked: %s", out)
	}
	// Audit-safe fields should be present.
	if !strings.Contains(out, "acme") {
		t.Errorf("tenant missing: %s", out)
	}
	if !strings.Contains(out, "oidc") {
		t.Errorf("auth_method missing: %s", out)
	}
}

func TestIdentity_AuditFieldsContainsRolesStripped(t *testing.T) {
	id := sampleIdentity()
	af := id.AuditFields()
	if len(af.RolesStripped) != 1 || af.RolesStripped[0] != "user" {
		t.Errorf("stripped: %v", af.RolesStripped)
	}
	if af.Sub != "user-secret-42" {
		t.Errorf("audit should include raw sub for HMAC")
	}
}

func TestIdentity_Validate(t *testing.T) {
	id := sampleIdentity()
	if err := id.Validate(); err != nil {
		t.Error(err)
	}
	id.Sub = "   "
	if err := id.Validate(); err == nil {
		t.Error("expected empty-sub error")
	}
	id = sampleIdentity()
	id.Tenant = ""
	if err := id.Validate(); err == nil {
		t.Error("expected empty-tenant error")
	}
}
