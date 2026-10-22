package setup

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/aifw/aifw/internal/controlplane"
)

// ApplyFunc applies generated YAML configuration to the system.
type ApplyFunc func(ctx context.Context, catalogYAML, rolesYAML, tenantYAML []byte) error

// Handler provides HTTP endpoints for the AI-guided setup conversation.
type Handler struct {
	mgr     *ConversationManager
	applyFn ApplyFunc
	logger  *slog.Logger
}

// NewHandler creates a new setup HTTP handler.
func NewHandler(mgr *ConversationManager, applyFn ApplyFunc, logger *slog.Logger) *Handler {
	return &Handler{mgr: mgr, applyFn: applyFn, logger: logger}
}

// RegisterRoutes registers the setup API routes on the given mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/setup/start", h.handleStart)
	mux.HandleFunc("POST /api/setup/message", h.handleMessage)
	mux.HandleFunc("GET /api/setup/config/{id}", h.handleConfig)
	mux.HandleFunc("POST /api/setup/validate/{id}", h.handleValidate)
	mux.HandleFunc("POST /api/setup/export/{id}", h.handleExport)
	mux.HandleFunc("POST /api/setup/apply/{id}", h.handleApply)
}

func (h *Handler) handleStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tenant   string `json:"tenant"`
		Language string `json:"lang"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": setupDisplayText(req.Language, "invalid request body")})
		return
	}
	if !supportedSetupLanguage(req.Language) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "lang must be en, ru, es, or ar"})
		return
	}
	req.Tenant = strings.TrimSpace(req.Tenant)
	if req.Tenant == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": setupDisplayText(req.Language, "tenant is required")})
		return
	}
	if !controlplane.AuthorizeTenant(r.Context(), req.Tenant) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": setupDisplayText(req.Language, "tenant forbidden")})
		return
	}

	convID, greeting, err := h.mgr.Start(r.Context(), req.Tenant, req.Language)
	if err != nil {
		h.logger.Error("start conversation", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": setupDisplayText(req.Language, "failed to start conversation")})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"conversation_id": convID,
		"greeting":        greeting,
	})
}

func (h *Handler) handleMessage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConversationID string `json:"conversation_id"`
		Message        string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if req.ConversationID == "" || req.Message == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "conversation_id and message are required"})
		return
	}
	if !h.authorizeConversation(w, r, req.ConversationID) {
		return
	}

	resp, config, err := h.mgr.SendMessage(r.Context(), req.ConversationID, req.Message)
	if err != nil {
		h.logger.Error("send message", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to process message"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"response": resp,
		"config":   config,
	})
}

func (h *Handler) handleConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.authorizeConversation(w, r, id) {
		return
	}
	snap, err := h.mgr.GetConfig(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "conversation not found"})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (h *Handler) handleValidate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.authorizeConversation(w, r, id) {
		return
	}
	builder, err := h.mgr.GetBuilder(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "conversation not found"})
		return
	}

	errs := builder.Validate()
	valid := len(errs) == 0
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":  valid,
		"errors": errs,
	})
}

func (h *Handler) handleExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.authorizeConversation(w, r, id) {
		return
	}
	builder, err := h.mgr.GetBuilder(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "conversation not found"})
		return
	}

	catYAML, err := builder.RenderCatalogYAML()
	if err != nil {
		h.logger.Error("render catalog yaml", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render catalog"})
		return
	}
	rolesYAML, err := builder.RenderRolesYAML()
	if err != nil {
		h.logger.Error("render roles yaml", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render roles"})
		return
	}
	tenantYAML, err := builder.RenderTenantYAML()
	if err != nil {
		h.logger.Error("render tenant yaml", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render tenant"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"catalog_yaml": string(catYAML),
		"roles_yaml":   string(rolesYAML),
		"tenant_yaml":  string(tenantYAML),
	})
}

func (h *Handler) handleApply(w http.ResponseWriter, r *http.Request) {
	if h.applyFn == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "apply not supported"})
		return
	}

	id := r.PathValue("id")
	if !h.authorizeConversation(w, r, id) {
		return
	}
	builder, err := h.mgr.GetBuilder(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "conversation not found"})
		return
	}

	// Validate before applying so an incomplete config (e.g. no roles defined,
	// an unknown touched scope, a bad enum) returns a clear, actionable 400 with
	// the specific problems — instead of a generic 500 from catalog/role loading.
	if errs := builder.Validate(); len(errs) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":             "configuration is incomplete",
			"validation_errors": errs,
		})
		return
	}

	catYAML, err := builder.RenderCatalogYAML()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render catalog"})
		return
	}
	rolesYAML, err := builder.RenderRolesYAML()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render roles"})
		return
	}
	tenantYAML, err := builder.RenderTenantYAML()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to render tenant"})
		return
	}

	if err := h.applyFn(r.Context(), catYAML, rolesYAML, tenantYAML); err != nil {
		h.logger.Error("apply config", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to apply configuration"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"applied": true})
}

func (h *Handler) authorizeConversation(w http.ResponseWriter, r *http.Request, id string) bool {
	tenant, err := h.mgr.GetTenant(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "conversation not found"})
		return false
	}
	if !controlplane.AuthorizeTenant(r.Context(), tenant) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
