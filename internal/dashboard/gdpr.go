package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErasureCertificate is the proof-of-erasure record for a tenant.
type ErasureCertificate struct {
	ID              string    `json:"id"`
	Tenant          string    `json:"tenant"`
	ErasedAt        time.Time `json:"erased_at"`
	Reason          string    `json:"reason"`
	RecordsAffected int       `json:"records_affected"`
	SaltDestroyed   bool      `json:"salt_destroyed"`
	CertificateHash string    `json:"certificate_hash"`
}

// GDPRHandler serves GDPR erasure and certificate endpoints.
type GDPRHandler struct {
	pool   *pgxpool.Pool
	logger *slog.Logger
}

// NewGDPRHandler returns a handler wired to the given pool and logger.
func NewGDPRHandler(pool *pgxpool.Pool, logger *slog.Logger) *GDPRHandler {
	return &GDPRHandler{pool: pool, logger: logger}
}

// RegisterRoutes registers GDPR endpoints on mux.
func (g *GDPRHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/dashboard/gdpr/erase", g.handleErase)
	mux.HandleFunc("/api/dashboard/gdpr/certificates", g.handleCertificates)
}

type eraseRequest struct {
	Tenant string `json:"tenant"`
	Reason string `json:"reason"`
}

func (g *GDPRHandler) handleErase(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req eraseRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if req.Tenant == "" || req.Reason == "" {
		http.Error(w, "tenant and reason required", http.StatusBadRequest)
		return
	}
	// Defense-in-depth tenant scope check: the operator-auth middleware only
	// reads the tenant from the URL query, but this endpoint carries the target
	// tenant in the body — so without this an operator scoped to one tenant could
	// crypto-erase another. Mirrors handleReportGenerate.
	if !authorizeDashboardTenant(w, r, req.Tenant) {
		return
	}

	cert, err := g.performErasure(r.Context(), req.Tenant, req.Reason)
	if err != nil {
		g.logger.Error("gdpr erasure failed", "tenant", req.Tenant, "error", err)
		http.Error(w, "erasure failed: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, cert)
}

func (g *GDPRHandler) performErasure(ctx context.Context, tenant, reason string) (*ErasureCertificate, error) {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin tx: %w", err)
	}
	defer tx.Rollback(ctx)

	// Set RLS tenant context for tenant_salts access.
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant); err != nil {
		return nil, fmt.Errorf("set tenant context: %w", err)
	}

	// Read salt to confirm it exists.
	var salt []byte
	err = tx.QueryRow(ctx,
		"SELECT salt FROM tenant_salts WHERE tenant_id=$1", tenant).Scan(&salt)
	if err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}

	// Count affected audit records.
	var count int
	err = tx.QueryRow(ctx,
		"SELECT COUNT(*) FROM audit_records WHERE tenant=$1", tenant).Scan(&count)
	if err != nil {
		return nil, fmt.Errorf("count records: %w", err)
	}

	// Delete the salt (hard delete — makes HMAC re-identification impossible).
	_, err = tx.Exec(ctx,
		"DELETE FROM tenant_salts WHERE tenant_id=$1", tenant)
	if err != nil {
		return nil, fmt.Errorf("delete salt: %w", err)
	}

	// Build certificate.
	now := time.Now().UTC()
	cert := ErasureCertificate{
		Tenant:          tenant,
		ErasedAt:        now,
		Reason:          reason,
		RecordsAffected: count,
		SaltDestroyed:   true,
	}

	// Compute certificate hash from canonical JSON (without hash field).
	certJSON, err := json.Marshal(cert)
	if err != nil {
		return nil, fmt.Errorf("marshal cert: %w", err)
	}
	h := sha256.Sum256(certJSON)
	cert.CertificateHash = hex.EncodeToString(h[:])

	// Insert certificate.
	err = tx.QueryRow(ctx, `
		INSERT INTO gdpr_erasure_certificates (tenant, erased_at, reason, records_affected, salt_destroyed, certificate_hash)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id`,
		cert.Tenant, cert.ErasedAt, cert.Reason, cert.RecordsAffected, cert.SaltDestroyed, h[:],
	).Scan(&cert.ID)
	if err != nil {
		return nil, fmt.Errorf("insert certificate: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}

	return &cert, nil
}

func (g *GDPRHandler) handleCertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	tenant := r.URL.Query().Get("tenant")
	if tenant == "" {
		http.Error(w, "tenant required", http.StatusBadRequest)
		return
	}

	rows, err := g.pool.Query(r.Context(), `
		SELECT id, tenant, erased_at, reason, records_affected, salt_destroyed, certificate_hash
		FROM gdpr_erasure_certificates
		WHERE tenant=$1
		ORDER BY erased_at DESC`, tenant)
	if err != nil {
		g.logger.Error("list certificates failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var certs []ErasureCertificate
	for rows.Next() {
		var c ErasureCertificate
		var hashBytes []byte
		if err := rows.Scan(&c.ID, &c.Tenant, &c.ErasedAt, &c.Reason, &c.RecordsAffected, &c.SaltDestroyed, &hashBytes); err != nil {
			g.logger.Error("scan certificate failed", "error", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		c.CertificateHash = hex.EncodeToString(hashBytes)
		certs = append(certs, c)
	}
	if err := rows.Err(); err != nil {
		g.logger.Error("certificate rows error", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if certs == nil {
		certs = []ErasureCertificate{}
	}
	writeJSON(w, http.StatusOK, certs)
}
