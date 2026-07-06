package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"testing"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/store"
)

type staticAuditSaltProvider struct {
	salt []byte
	err  error
}

func (p staticAuditSaltProvider) GetTenantSalt(context.Context, string) ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	return append([]byte(nil), p.salt...), nil
}

func TestAuditFieldHMAC_UsesTenantSaltAndDomainSeparator(t *testing.T) {
	salt := bytes.Repeat([]byte{0x42}, sha256.Size)
	got := auditFieldHMAC(salt, "identity", "alice@example.com")

	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte("identity"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte("alice@example.com"))
	want := mac.Sum(nil)

	if !hmac.Equal(got, want) {
		t.Fatal("auditFieldHMAC did not match expected HMAC-SHA256 output")
	}
	if bytes.Equal(got, auditFieldHMAC(bytes.Repeat([]byte{0x43}, sha256.Size), "identity", "alice@example.com")) {
		t.Fatal("different tenant salts produced identical audit HMAC")
	}
	if bytes.Equal(got, auditFieldHMAC(salt, "source_ip", "alice@example.com")) {
		t.Fatal("different audit fields produced identical audit HMAC")
	}
}

func TestLoadAuditSalt_FailsClosedWhenSaltShredded(t *testing.T) {
	writer := audit.NewWriter(noopAuditStore{}, audit.WriterConfig{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := &Server{cfg: ServerConfig{
		AuditWriter:       writer,
		AuditSaltProvider: staticAuditSaltProvider{err: store.ErrSaltShredded},
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}

	salt, perr := srv.loadAuditSalt(context.Background(), "acme")
	if perr == nil {
		t.Fatal("loadAuditSalt succeeded after salt shredding")
	}
	if perr.status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", perr.status, http.StatusInternalServerError)
	}
	if salt != nil {
		t.Fatal("loadAuditSalt returned salt on failure")
	}
}

func TestLoadAuditSalt_RejectsInvalidSaltLength(t *testing.T) {
	writer := audit.NewWriter(noopAuditStore{}, audit.WriterConfig{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := &Server{cfg: ServerConfig{
		AuditWriter:       writer,
		AuditSaltProvider: staticAuditSaltProvider{salt: []byte("short")},
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}

	if _, perr := srv.loadAuditSalt(context.Background(), "acme"); perr == nil {
		t.Fatal("loadAuditSalt accepted a short salt")
	}
}

type noopAuditStore struct{}

func (noopAuditStore) InsertBatch(context.Context, []audit.Record) error { return nil }
func (noopAuditStore) LastHash(context.Context, string) ([]byte, error)  { return nil, nil }

var _ audit.AuditStore = noopAuditStore{}
