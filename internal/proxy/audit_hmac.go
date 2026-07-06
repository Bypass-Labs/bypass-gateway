package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
)

// AuditSaltProvider supplies the per-tenant HMAC salt used to pseudonymize
// sensitive fields (identity, source IP) in audit records. store.Store
// satisfies it.
type AuditSaltProvider interface {
	GetTenantSalt(ctx context.Context, tenantID string) ([]byte, error)
}

// auditFieldHMAC returns HMAC-SHA256(salt, field || 0x00 || value). The field
// name is bound in as a domain separator so the same value under different
// fields (e.g. identity vs source_ip) yields distinct pseudonyms, and the
// per-tenant salt keeps pseudonyms non-correlatable across tenants.
func auditFieldHMAC(salt []byte, field, value string) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(field))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return mac.Sum(nil)
}

// loadAuditSalt fetches and validates a tenant's audit salt. It fails CLOSED: a
// missing/shredded salt or a wrong-length salt returns a 500 rather than
// emitting un-pseudonymized (raw) identifiers into the audit trail.
func (s *Server) loadAuditSalt(ctx context.Context, tenantID string) ([]byte, *proxyError) {
	if s.cfg.AuditSaltProvider == nil {
		return nil, errInternalAudit(fmt.Errorf("audit salt provider not configured"))
	}
	salt, err := s.cfg.AuditSaltProvider.GetTenantSalt(ctx, tenantID)
	if err != nil {
		return nil, errInternalAudit(fmt.Errorf("load audit salt for %q: %w", tenantID, err))
	}
	if len(salt) != sha256.Size {
		return nil, errInternalAudit(fmt.Errorf("audit salt for %q has invalid length %d", tenantID, len(salt)))
	}
	return salt, nil
}

func errInternalAudit(cause error) *proxyError {
	return &proxyError{
		status:  http.StatusInternalServerError,
		envType: "server_error",
		code:    "audit_error",
		message: "Internal error.",
		cause:   cause,
	}
}
