package dashboard

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// GDPR tests require a real PostgreSQL database, so they are skipped in unit tests.
// Integration tests should be run with a test database.

func TestGDPRHandler_EraseRequiresFields(t *testing.T) {
	// Test validation without needing a database.
	h := &GDPRHandler{logger: slog.Default()}

	tests := []struct {
		name string
		body string
		code int
	}{
		{"empty body", `{}`, http.StatusBadRequest},
		{"missing reason", `{"tenant":"acme"}`, http.StatusBadRequest},
		{"missing tenant", `{"reason":"DSR-001"}`, http.StatusBadRequest},
		{"bad json", `{bad`, http.StatusBadRequest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/api/dashboard/gdpr/erase",
				strings.NewReader(tt.body))
			rec := httptest.NewRecorder()
			h.handleErase(rec, req)
			if rec.Code != tt.code {
				t.Errorf("expected %d, got %d: %s", tt.code, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestGDPRHandler_CertificatesRequiresTenant(t *testing.T) {
	h := &GDPRHandler{logger: slog.Default()}

	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/gdpr/certificates", nil)
	rec := httptest.NewRecorder()
	h.handleCertificates(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestGDPRHandler_MethodNotAllowed(t *testing.T) {
	h := &GDPRHandler{logger: slog.Default()}

	// GET on erase should fail.
	req := httptest.NewRequest(http.MethodGet, "/api/dashboard/gdpr/erase", nil)
	rec := httptest.NewRecorder()
	h.handleErase(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("erase GET: expected 405, got %d", rec.Code)
	}

	// POST on certificates should fail.
	req = httptest.NewRequest(http.MethodPost, "/api/dashboard/gdpr/certificates", nil)
	rec = httptest.NewRecorder()
	h.handleCertificates(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("certificates POST: expected 405, got %d", rec.Code)
	}
}

func TestErasureCertificate_JSONShape(t *testing.T) {
	cert := ErasureCertificate{
		ID:              "abc-123",
		Tenant:          "acme",
		Reason:          "DSR-001",
		RecordsAffected: 42,
		SaltDestroyed:   true,
		CertificateHash: "deadbeef",
	}

	data, err := json.Marshal(cert)
	if err != nil {
		t.Fatal(err)
	}

	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}

	required := []string{"id", "tenant", "erased_at", "reason", "records_affected", "salt_destroyed", "certificate_hash"}
	for _, key := range required {
		if _, ok := m[key]; !ok {
			t.Errorf("missing JSON key: %s", key)
		}
	}
}
