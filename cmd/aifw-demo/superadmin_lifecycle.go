package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

const superAdminLifecycleReasonMax = 500

var errSuperAdminDurableLifecycleRequired = errors.New("durable audited tenant lifecycle is unavailable")

type superAdminLifecycleInput struct {
	ConfirmTenantID  string `json:"confirm_tenant_id"`
	Reason           string `json:"reason"`
	CurrentPassword  string `json:"current_password"`
	ExpectedRevision int64  `json:"expected_revision"`
}

type superAdminPurgeCapability struct {
	Supported bool     `json:"supported"`
	Blockers  []string `json:"blockers"`
}

type superAdminRuntimeHealth struct {
	Ready       bool   `json:"ready"`
	TenantCache string `json:"tenant_cache"`
	RoleCache   string `json:"role_cache"`
}

func blockedSuperAdminPurgeCapability() superAdminPurgeCapability {
	return superAdminPurgeCapability{
		Supported: false,
		Blockers: []string{
			"immutable policy and administrator audit chains retain tenant-scoped evidence",
			"dynamic-organization audit pseudonyms use a deployment-wide key and cannot yet be crypto-shredded per tenant",
			"external endpoints retain credentials and configuration without a durable remote-wipe acknowledgement channel",
			"cross-instance cache invalidation is not durable",
		},
	}
}

func (s *superAdminService) handleAuthenticatedAPI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/super-admin/overview" {
		s.handleOverview(w, r)
		return
	}
	const prefix = "/api/super-admin/tenants/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		if _, err := s.authenticateRequest(r); err != nil {
			writeSuperAdminAuthError(w)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "super-admin route not found"})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, prefix), "/")
	if len(parts) == 1 && parts[0] != "" {
		s.handleTenantDetail(w, r, parts[0])
		return
	}
	if len(parts) != 3 || parts[1] != "lifecycle" {
		if _, err := s.authenticateRequest(r); err != nil {
			writeSuperAdminAuthError(w)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "super-admin route not found"})
		return
	}
	s.handleTenantLifecycleMutation(w, r, parts[0], parts[2])
}

func (s *superAdminService) handleTenantLifecycleMutation(w http.ResponseWriter, r *http.Request, tenantID, action string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	session, err := s.authenticateMutation(r)
	if err != nil {
		writeSuperAdminMutationError(w, err)
		return
	}
	if action == "purge" {
		writeJSON(w, http.StatusNotImplemented, map[string]any{
			"error":           "permanent tenant purge is not supported",
			"permanent_purge": blockedSuperAdminPurgeCapability(),
		})
		return
	}
	if action != "schedule-delete" && action != "restore" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "super-admin route not found"})
		return
	}
	if !requestHasJSONContentType(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "application/json is required"})
		return
	}
	var input superAdminLifecycleInput
	if err := decodeRequestJSON(r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid lifecycle request"})
		return
	}
	input.Reason = strings.TrimSpace(input.Reason)
	if err := validateSuperAdminLifecycleInput(tenantID, input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !s.reauthLimiter.allow(remoteIPOf(r) + "\x00" + session.SessionID) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many reauthentication attempts"})
		return
	}
	if bcrypt.CompareHashAndPassword(s.config.passwordHash, []byte(input.CurrentPassword)) != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "reauthentication failed"})
		return
	}

	var (
		rec           *OrgRecord
		runtimeHealth superAdminRuntimeHealth
	)
	if action == "schedule-delete" {
		rec, runtimeHealth, err = s.scheduleTenantDeletion(r.Context(), tenantID, input.ExpectedRevision, input.Reason, session.Subject)
	} else {
		rec, runtimeHealth, err = s.restoreTenant(r.Context(), tenantID, input.ExpectedRevision, input.Reason, session.Subject)
	}
	if err != nil {
		s.writeLifecycleError(w, err)
		return
	}
	responseRec := cloneOrgRecord(rec)
	if responseRec.LifecycleState == orgLifecycleDeletionPending {
		responseRec.AppID = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant":                          responseRec,
		"requires_admin_reauthentication": true,
		"requires_device_reenrollment":    true,
		"permanent_purge":                 blockedSuperAdminPurgeCapability(),
		"runtime_health":                  runtimeHealth,
	})
}

func validateSuperAdminLifecycleInput(tenantID string, input superAdminLifecycleInput) error {
	if tenantID == "" || tenantID != sanitizeSlug(tenantID) || tenantID == "meridian" ||
		tenantID == unassignedTenant || strings.HasPrefix(tenantID, "personal-") {
		return errors.New("valid dynamic tenant_id is required")
	}
	if input.ConfirmTenantID != tenantID {
		return errors.New("confirm_tenant_id must exactly match the tenant")
	}
	if len(input.Reason) < 8 || len(input.Reason) > superAdminLifecycleReasonMax {
		return fmt.Errorf("reason must be between 8 and %d characters", superAdminLifecycleReasonMax)
	}
	if input.CurrentPassword == "" || len(input.CurrentPassword) > 1024 {
		return errors.New("current_password is required")
	}
	if input.ExpectedRevision < 1 {
		return errors.New("expected_revision must be positive")
	}
	return nil
}

func (s *superAdminService) lifecycleDB() (*sql.DB, error) {
	if s == nil || s.server == nil || s.server.rt == nil {
		return nil, errSuperAdminDurableLifecycleRequired
	}
	rt := s.server.rt
	if rt.orgRegistry == nil || rt.orgRegistry.db == nil || rt.fleetStore == nil ||
		rt.refreshStore == nil || rt.individualProfiles == nil ||
		rt.fleetStore.db != rt.orgRegistry.db || rt.refreshStore.db != rt.orgRegistry.db ||
		rt.individualProfiles.db != rt.orgRegistry.db || len(rt.auditHMACKey) != sha256.Size {
		return nil, errSuperAdminDurableLifecycleRequired
	}
	return rt.orgRegistry.db, nil
}

func (s *superAdminService) scheduleTenantDeletion(ctx context.Context, tenantID string, expectedRevision int64, reason, operator string) (*OrgRecord, superAdminRuntimeHealth, error) {
	db, err := s.lifecycleDB()
	if err != nil {
		return nil, superAdminRuntimeHealth{}, err
	}
	now := s.config.now().UTC()
	sessionValidAfter := nextJWTSecond(now)
	recoveryExpiresAt := now.Add(s.config.recoveryWindow)
	tombstoneAppID := "deleted:" + uuid.NewString()
	actorHMAC := demoAuditPseudonym(s.server.rt.auditHMACKey, tenantID, "super_admin", operator)
	if err := validateOrgScheduleDeleteInput(
		tenantID, tombstoneAppID, expectedRevision, now, recoveryExpiresAt, actorHMAC, reason,
	); err != nil {
		return nil, superAdminRuntimeHealth{}, err
	}

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("begin tenant scheduled deletion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rec, err := scanOrgRow(tx.QueryRowContext(ctx, `SELECT `+orgRegistrySelectColumns+`
		FROM demo.org_registry WHERE tenant_id = $1 FOR UPDATE`, tenantID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, superAdminRuntimeHealth{}, ErrOrgNotFound
	}
	if err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("lock tenant lifecycle: %w", err)
	}
	if rec.LifecycleState != orgLifecycleActive || rec.LifecycleRevision != expectedRevision {
		return nil, superAdminRuntimeHealth{}, ErrOrgLifecycleConflict
	}

	if _, err := tx.ExecContext(ctx, `UPDATE demo.org_registry
		SET app_id = $2,
		    lifecycle_state = 'deletion_pending',
		    lifecycle_revision = lifecycle_revision + 1,
		    session_valid_after = $3,
		    deleted_at = $4,
		    deleted_by_hmac = $5,
		    delete_reason = $6,
		    recovery_expires_at = $7
		WHERE tenant_id = $1`, tenantID, tombstoneAppID, sessionValidAfter, now, actorHMAC, reason, recoveryExpiresAt); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("schedule tenant deletion: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE demo.refresh_tokens
		SET revoked_at = COALESCE(revoked_at, $2)
		WHERE tenant_id = $1`, tenantID, now); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("revoke tenant refresh credentials: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE demo.fleet_devices
		SET revoked_at = COALESCE(revoked_at, $2),
		    device_credential_id = 'recovery'
		WHERE tenant_id = $1`, tenantID, now); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("revoke tenant devices: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE demo.org_invitations
		SET revoked_at = COALESCE(revoked_at, $2),
		    revoke_reason = COALESCE(revoke_reason, 'tenant_deletion_pending')
		WHERE tenant_id = $1 AND consumed_at IS NULL`, tenantID, now); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("revoke tenant invitations: %w", err)
	}
	rpmPrefix := "budget:rpm:" + tenantID + ":"
	tokenPrefix := "budget:tokens:" + tenantID + ":"
	if _, err := tx.ExecContext(ctx, `DELETE FROM demo.gateway_budget_counters
		WHERE left(counter_key, length($1)) = $1
		   OR left(counter_key, length($2)) = $2`, rpmPrefix, tokenPrefix); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("clear tenant budget counters: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.audit_admin
		(tenant_id, actor_hmac, action, target, reason, version_from, version_to, outcome)
		VALUES ($1, $2, 'super_admin.tenant_schedule_delete', $1, $3, $4, $5, 'ok')`,
		tenantID, actorHMAC, reason, strconv.FormatInt(rec.LifecycleRevision, 10),
		strconv.FormatInt(rec.LifecycleRevision+1, 10)); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("audit tenant scheduled deletion: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("commit tenant scheduled deletion: %w", err)
	}

	rec.AppID = tombstoneAppID
	rec.LifecycleState = orgLifecycleDeletionPending
	rec.LifecycleRevision++
	rec.SessionValidAfter = sessionValidAfter
	deletedAt := now
	rec.DeletedAt = &deletedAt
	rec.DeletedByHMAC = append([]byte(nil), actorHMAC...)
	rec.DeleteReason = reason
	rec.RecoveryExpiresAt = &recoveryExpiresAt
	runtimeHealth := s.evictTenantRuntime(tenantID)
	return rec, runtimeHealth, nil
}

func (s *superAdminService) restoreTenant(ctx context.Context, tenantID string, expectedRevision int64, reason, operator string) (*OrgRecord, superAdminRuntimeHealth, error) {
	db, err := s.lifecycleDB()
	if err != nil {
		return nil, superAdminRuntimeHealth{}, err
	}
	now := s.config.now().UTC()
	sessionValidAfter := nextJWTSecond(now)
	newAppID := generateAppID()
	actorHMAC := demoAuditPseudonym(s.server.rt.auditHMACKey, tenantID, "super_admin", operator)

	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("begin tenant restore: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rec, err := scanOrgRow(tx.QueryRowContext(ctx, `SELECT `+orgRegistrySelectColumns+`
		FROM demo.org_registry WHERE tenant_id = $1 FOR UPDATE`, tenantID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, superAdminRuntimeHealth{}, ErrOrgNotFound
	}
	if err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("lock tenant lifecycle: %w", err)
	}
	if rec.LifecycleState != orgLifecycleDeletionPending || rec.LifecycleRevision != expectedRevision {
		return nil, superAdminRuntimeHealth{}, ErrOrgLifecycleConflict
	}
	if rec.RecoveryExpiresAt == nil || !now.Before(*rec.RecoveryExpiresAt) {
		return nil, superAdminRuntimeHealth{}, ErrOrgRecoveryExpired
	}
	if _, err := tx.ExecContext(ctx, `UPDATE demo.org_registry
		SET app_id = $2,
		    lifecycle_state = 'active',
		    lifecycle_revision = lifecycle_revision + 1,
		    session_valid_after = $3,
		    deleted_at = NULL,
		    deleted_by_hmac = NULL,
		    delete_reason = NULL,
		    recovery_expires_at = NULL
		WHERE tenant_id = $1`, tenantID, newAppID, sessionValidAfter); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("restore tenant: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.audit_admin
		(tenant_id, actor_hmac, action, target, reason, version_from, version_to, outcome)
		VALUES ($1, $2, 'super_admin.tenant_restore', $1, $3, $4, $5, 'ok')`,
		tenantID, actorHMAC, reason, strconv.FormatInt(rec.LifecycleRevision, 10),
		strconv.FormatInt(rec.LifecycleRevision+1, 10)); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("audit tenant restore: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, superAdminRuntimeHealth{}, fmt.Errorf("commit tenant restore: %w", err)
	}

	rec.AppID = newAppID
	rec.LifecycleState = orgLifecycleActive
	rec.LifecycleRevision++
	rec.SessionValidAfter = sessionValidAfter
	rec.DeletedAt = nil
	rec.DeletedByHMAC = nil
	rec.DeleteReason = ""
	rec.RecoveryExpiresAt = nil
	runtimeHealth := s.restoreTenantRuntime(rec)
	return rec, runtimeHealth, nil
}

func (s *superAdminService) evictTenantRuntime(tenantID string) superAdminRuntimeHealth {
	rt := s.server.rt
	health := superAdminRuntimeHealth{Ready: true, TenantCache: "evicted", RoleCache: "evicted"}
	if rt.tStore != nil {
		if _, err := rt.tStore.Remove(context.Background(), tenantID); err != nil {
			health.Ready = false
			health.TenantCache = "eviction_failed"
			if rt.logger != nil {
				rt.logger.Error("super_admin_tenant_cache_evict_failed", "tenant", tenantID, "error", err)
			}
		}
	} else {
		health.Ready = false
		health.TenantCache = "unavailable"
	}
	if rt.roleMgr != nil {
		rt.roleMgr.mu.Lock()
		delete(rt.roleMgr.tenantRoles, tenantID)
		delete(rt.roleMgr.tenantEngines, tenantID)
		rt.roleMgr.mu.Unlock()
	} else {
		health.Ready = false
		health.RoleCache = "unavailable"
	}
	return health
}

func (s *superAdminService) restoreTenantRuntime(rec *OrgRecord) superAdminRuntimeHealth {
	rt := s.server.rt
	health := superAdminRuntimeHealth{Ready: true, TenantCache: "ready", RoleCache: "ready"}
	if rt.tStore != nil {
		if err := rt.tStore.Upsert(buildTenantFromOrgRecord(rec)); err != nil {
			health.Ready = false
			health.TenantCache = "restore_failed"
			if rt.logger != nil {
				rt.logger.Error("super_admin_tenant_cache_restore_failed", "tenant", rec.TenantID, "error", err)
			}
		}
	} else {
		health.Ready = false
		health.TenantCache = "unavailable"
	}
	if rt.roleMgr != nil {
		if err := hydrateRoleManagerFromOrgs(context.Background(), rt.roleMgr, []*OrgRecord{rec}); err != nil {
			health.Ready = false
			health.RoleCache = "restore_failed"
			if rt.logger != nil {
				rt.logger.Error("super_admin_tenant_role_restore_failed", "tenant", rec.TenantID, "error", err)
			}
		}
	} else {
		health.Ready = false
		health.RoleCache = "unavailable"
	}
	return health
}

func (s *superAdminService) writeLifecycleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrOrgNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
	case errors.Is(err, ErrOrgLifecycleConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "tenant lifecycle changed; refresh and retry"})
	case errors.Is(err, ErrOrgRecoveryExpired):
		writeJSON(w, http.StatusGone, map[string]string{"error": "tenant recovery deadline has expired"})
	case errors.Is(err, errSuperAdminDurableLifecycleRequired):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "durable audited tenant lifecycle is unavailable"})
	default:
		if s.server != nil && s.server.rt != nil && s.server.rt.logger != nil {
			s.server.rt.logger.Error("super_admin_tenant_lifecycle_failed", "error", err)
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tenant lifecycle mutation failed"})
	}
}
