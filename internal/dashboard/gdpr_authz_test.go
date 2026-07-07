package dashboard

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/controlplane"
)

// TestGDPRHandler_EraseEnforcesTenantScope is the regression for the cross-tenant
// crypto-erasure gap: the operator-auth middleware only reads the tenant from the
// URL query, but erase carries it in the body. An operator scoped to one tenant
// must not be able to erase another. The nil pool guarantees the request is
// rejected BEFORE performErasure runs (otherwise it would panic).
func TestGDPRHandler_EraseEnforcesTenantScope(t *testing.T) {
	h := &GDPRHandler{logger: slog.Default()}

	// Operator authorized only for tenant "acme".
	ctx := controlplane.WithPrincipal(context.Background(), controlplane.Principal{
		Tenants: []string{"acme"},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/dashboard/gdpr/erase",
		strings.NewReader(`{"tenant":"other-tenant","reason":"DSR-1"}`)).WithContext(ctx)
	rec := httptest.NewRecorder()

	h.handleErase(rec, req) // must not panic on the nil pool — proves erase not reached

	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant erase: expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
}
