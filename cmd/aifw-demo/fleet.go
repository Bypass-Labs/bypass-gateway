// fleet.go — device registry + usage store for admin fleet visibility.
// Devices and Activity events are persisted in PostgreSQL when available.
// The in-memory fallback retains a bounded process-local event ring.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/controlplane"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// FleetDevice represents an enrolled client device.
type FleetDevice struct {
	DeviceID           string     `json:"device_id"`
	Hostname           string     `json:"hostname"`
	OS                 string     `json:"os"`
	OSVersion          string     `json:"os_version"`
	Username           string     `json:"username"`
	Email              string     `json:"email"`
	TenantID           string     `json:"tenant_id"`
	AppID              string     `json:"app_id"`
	DeviceCredentialID string     `json:"-"`
	EnrolledAt         time.Time  `json:"enrolled_at"`
	LastSeenAt         time.Time  `json:"last_seen_at"`
	RevokedAt          *time.Time `json:"revoked_at,omitempty"`
	// Aggregated counters.
	TotalRequests  int    `json:"total_requests"`
	TotalTokensIn  int    `json:"total_tokens_in"`
	TotalTokensOut int    `json:"total_tokens_out"`
	Version        string `json:"version,omitempty"`
	// EnrollmentVersion is trusted schema-one enrollment metadata. Usage
	// telemetry may update Version for fleet display, but must never update this
	// compatibility selector provenance.
	EnrollmentVersion string `json:"-"`
	Role              string `json:"role,omitempty"` // assigned enforcement role name
}

// UsageEvent is a single AI usage report from a client.
type UsageEvent struct {
	UsageSchemaVersion int    `json:"usage_schema_version,omitempty"`
	RequestID          string `json:"request_id"`
	DeviceID           string `json:"device_id"`
	Hostname           string `json:"hostname"`
	Username           string `json:"username"`
	// PolicyRole is the server-derived device role at event ingestion time.
	// Keeping it on the immutable Activity record prevents later device-role
	// changes from rewriting historical per-policy metrics in the browser.
	PolicyRole               string                        `json:"policy_role,omitempty"`
	TenantID                 string                        `json:"tenant_id"`
	Source                   string                        `json:"source"` // extension | macos | windows | linux | unknown
	Timestamp                time.Time                     `json:"timestamp"`
	Version                  string                        `json:"version,omitempty"`
	Provider                 string                        `json:"provider"`
	Model                    string                        `json:"model,omitempty"`
	Host                     string                        `json:"host"`
	Path                     string                        `json:"path"`
	StatusCode               int                           `json:"status_code"`
	DurationMs               int64                         `json:"duration_ms"`
	InputTokens              int                           `json:"input_tokens,omitempty"`
	OutputTokens             int                           `json:"output_tokens,omitempty"`
	TotalTokens              int                           `json:"total_tokens,omitempty"`
	TokenUsageEstimated      bool                          `json:"token_usage_estimated,omitempty"`
	UserPrompt               string                        `json:"user_prompt,omitempty"`
	AIResponse               string                        `json:"ai_response,omitempty"`
	RequestBody              string                        `json:"request_body,omitempty"`
	ResponseBody             string                        `json:"response_body,omitempty"`
	RequestBodyTruncated     bool                          `json:"request_body_truncated,omitempty"`
	ResponseBodyTruncated    bool                          `json:"response_body_truncated,omitempty"`
	Streaming                bool                          `json:"streaming,omitempty"`
	CaptureProtocol          string                        `json:"capture_protocol,omitempty"`
	CaptureRequestStatus     string                        `json:"capture_request_status,omitempty"`
	CaptureResponseStatus    string                        `json:"capture_response_status,omitempty"`
	Verdict                  string                        `json:"verdict,omitempty"`
	Detection                string                        `json:"detection,omitempty"`
	ContentHandling          string                        `json:"content_handling,omitempty"`
	RedactionCount           int                           `json:"redaction_count,omitempty"`
	RedactionCategories      []string                      `json:"redaction_categories,omitempty"`
	MatchedRules             []string                      `json:"matched_rules,omitempty"`
	PolicyVersion            string                        `json:"policy_version,omitempty"`
	CatalogVersion           string                        `json:"catalog_version,omitempty"`
	BundleVersion            string                        `json:"bundle_version,omitempty"`
	ApplicationPolicyVersion string                        `json:"application_policy_version,omitempty"`
	ApplicationID            string                        `json:"application_id,omitempty"`
	ApplicationIntent        applicationpolicy.Intent      `json:"application_intent,omitempty"`
	ApplicationDisposition   applicationpolicy.Disposition `json:"application_disposition,omitempty"`
	ApplicationReason        string                        `json:"application_reason,omitempty"`
	RuleOutcomes             []runtimeRuleOutcome          `json:"rule_outcomes,omitempty"`
	RoleBudget               *clientRoleBudgetEvidence     `json:"role_budget,omitempty"`
	ShadowAI                 bool                          `json:"shadow_ai,omitempty"`
	ShadowAIReason           string                        `json:"shadow_ai_reason,omitempty"`
	EvidenceTrust            string                        `json:"evidence_trust,omitempty"`
}

type clientRoleBudgetEvidence struct {
	Role              string `json:"role"`
	ReasonCode        string `json:"reason_code"`
	RequestsPerMinute int    `json:"requests_per_minute,omitempty"`
	TokensPerDay      int    `json:"tokens_per_day,omitempty"`
	RetryAfterSeconds int64  `json:"retry_after_seconds,omitempty"`
}

// FleetStore stores fleet devices and usage events in PG or memory.
type FleetStore struct {
	db *sql.DB // nil = in-memory mode

	mu      sync.RWMutex
	devices map[string]*FleetDevice // in-memory fallback
	events  []UsageEvent            // in-memory ring buffer, newest last
	// seenUsage provides bounded idempotency in the in-memory fallback. The
	// PostgreSQL store uses durable demo.fleet_usage_receipts instead.
	seenUsage      map[string][sha256.Size]byte
	seenUsageOrder []string
}

var (
	errDeviceRevoked                = errors.New("device enrollment revoked")
	errClientEnrollmentRegistration = errors.New("client enrollment device registration failed")
	errClientEnrollmentAppChanged   = errors.New("client enrollment App ID is no longer current")
	errClientEnrollmentTokenIssue   = errors.New("client enrollment refresh token issuance failed")
	errUsageConflict                = errors.New("usage request_id was reused with different data")
)

const (
	legacyDeviceCredentialID   = "legacy"
	recoveryDeviceCredentialID = "recovery"
	deviceCredentialClaim      = "device_credential_id"
)

func isIssuedDeviceCredentialID(value string) bool {
	parsed, err := uuid.Parse(value)
	return err == nil && parsed != uuid.Nil && parsed.String() == value
}

type sqlContextExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

const maxFleetEvents = 1000

const verifiedPolicyEvidenceTrust = "client_reported_policy_verified"

const maxMemoryUsageReceipts = 4096

const maxUsageContentRunes = 4096

const maxUsageFallbackBodyRunes = 8192

const (
	maxClientUsageBodyBytes        = 128 << 10
	clientUsageAuditTimeout        = 2 * time.Second
	clientUsageSchemaVersion       = 2
	applicationPolicyMatchedRuleID = "application-policy"
)

type clientUsageApplicationEvidence struct {
	PolicyVersion string
	ApplicationID string
	Intent        applicationpolicy.Intent
	Disposition   applicationpolicy.Disposition
	Reason        string
}

func NewFleetStore() *FleetStore {
	return &FleetStore{
		devices:   make(map[string]*FleetDevice),
		seenUsage: make(map[string][sha256.Size]byte),
	}
}

// NewPGFleetStore creates a PostgreSQL-backed fleet store.
func NewPGFleetStore(db *sql.DB) *FleetStore {
	return &FleetStore{db: db}
}

func fleetDeviceKey(tenantID, deviceID string) string {
	return tenantID + "\x00" + deviceID
}

// RegisterDevice upserts a device record. Used during enrollment.
func (fs *FleetStore) RegisterDevice(dev *FleetDevice) error {
	if fs == nil || dev == nil {
		return errors.New("fleet device is required")
	}
	if dev.DeviceCredentialID != "" && !isIssuedDeviceCredentialID(dev.DeviceCredentialID) {
		return errors.New("invalid device credential ID")
	}
	if fs.db != nil {
		return fs.registerDevicePG(dev)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	key := fleetDeviceKey(dev.TenantID, dev.DeviceID)
	if existing, ok := fs.devices[key]; ok {
		if existing.RevokedAt != nil {
			return errDeviceRevoked
		}
		existing.Hostname = dev.Hostname
		existing.OS = dev.OS
		existing.OSVersion = dev.OSVersion
		existing.Username = dev.Username
		existing.Email = dev.Email
		if dev.Version != "" {
			existing.Version = dev.Version
		}
		if dev.EnrollmentVersion != "" {
			existing.EnrollmentVersion = dev.EnrollmentVersion
		}
		existing.TenantID = dev.TenantID
		existing.AppID = dev.AppID
		if dev.DeviceCredentialID != "" {
			existing.DeviceCredentialID = dev.DeviceCredentialID
		}
		existing.LastSeenAt = dev.LastSeenAt
	} else {
		stored := cloneFleetDevice(dev)
		if stored.DeviceCredentialID == "" {
			stored.DeviceCredentialID = legacyDeviceCredentialID
		}
		fs.devices[key] = stored
	}
	return nil
}

func (fs *FleetStore) registerDevicePG(dev *FleetDevice) error {
	return registerFleetDevicePGContext(context.Background(), fs.db, dev)
}

func registerFleetDevicePGContext(ctx context.Context, exec sqlContextExecer, dev *FleetDevice) error {
	result, err := exec.ExecContext(ctx, `
		INSERT INTO demo.fleet_devices (device_id, hostname, os, os_version, username, email, tenant_id, app_id, enrolled_at, last_seen_at, device_credential_id, version, enrollment_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, COALESCE(NULLIF($11, ''), 'legacy'), NULLIF($12, ''), NULLIF($13, ''))
		ON CONFLICT (tenant_id, device_id) DO UPDATE SET
			hostname = EXCLUDED.hostname,
			os = EXCLUDED.os,
			os_version = EXCLUDED.os_version,
			username = EXCLUDED.username,
			email = EXCLUDED.email,
			tenant_id = EXCLUDED.tenant_id,
			app_id = EXCLUDED.app_id,
			last_seen_at = EXCLUDED.last_seen_at,
			device_credential_id = CASE
				WHEN $11 = '' THEN demo.fleet_devices.device_credential_id
				ELSE EXCLUDED.device_credential_id
			END,
			version = COALESCE(EXCLUDED.version, demo.fleet_devices.version),
			enrollment_version = COALESCE(EXCLUDED.enrollment_version, demo.fleet_devices.enrollment_version),
			revoked_at = CASE WHEN $11 = '' THEN demo.fleet_devices.revoked_at ELSE NULL END
		WHERE demo.fleet_devices.revoked_at IS NULL
		   OR (demo.fleet_devices.device_credential_id = 'recovery' AND $11 <> '')`,
		dev.DeviceID, dev.Hostname, dev.OS, dev.OSVersion, dev.Username, dev.Email,
		dev.TenantID, dev.AppID, dev.EnrolledAt, dev.LastSeenAt, dev.DeviceCredentialID, dev.Version, dev.EnrollmentVersion)
	if err != nil {
		return fmt.Errorf("register fleet device: %w", err)
	}
	if updated, err := result.RowsAffected(); err != nil {
		return fmt.Errorf("register fleet device result: %w", err)
	} else if updated != 1 {
		return errDeviceRevoked
	}
	return nil
}

// registerClientEnrollmentContext commits the fleet record and its initial
// device refresh credential as one operation. Re-enrollment supersedes only
// refresh families issued to the opaque device subject; human sessions bound
// to the same device remain independent.
func registerClientEnrollmentContext(ctx context.Context, fleetStore *FleetStore, refreshStore *RefreshStore, dev *FleetDevice) (string, error) {
	if ctx == nil {
		return "", fmt.Errorf("%w: context is required", errClientEnrollmentTokenIssue)
	}
	if fleetStore == nil || refreshStore == nil || dev == nil {
		return "", fmt.Errorf("%w: enrollment stores are unavailable", errClientEnrollmentTokenIssue)
	}
	if dev.TenantID == "" || !validAppID.MatchString(dev.AppID) || !validDeviceID.MatchString(dev.DeviceID) ||
		!isIssuedDeviceCredentialID(dev.DeviceCredentialID) {
		return "", fmt.Errorf("%w: invalid device scope", errClientEnrollmentRegistration)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errClientEnrollmentTokenIssue, err)
	}

	token, digest, err := newRefreshToken()
	if err != nil {
		return "", fmt.Errorf("%w: %w", errClientEnrollmentTokenIssue, err)
	}
	familyID := uuid.NewString()
	now := time.Now()
	subject := deviceSubject(dev.TenantID, dev.DeviceID)
	roles := []string{"device"}

	if fleetStore.db != nil || refreshStore.db != nil {
		if fleetStore.db == nil || refreshStore.db == nil || fleetStore.db != refreshStore.db {
			return "", fmt.Errorf("%w: enrollment stores do not share a database", errClientEnrollmentTokenIssue)
		}
		rolesJSON, err := json.Marshal(roles)
		if err != nil {
			return "", fmt.Errorf("%w: marshal roles: %w", errClientEnrollmentTokenIssue, err)
		}
		tx, err := fleetStore.db.BeginTx(ctx, nil)
		if err != nil {
			return "", fmt.Errorf("%w: begin: %w", errClientEnrollmentTokenIssue, err)
		}
		defer func() { _ = tx.Rollback() }()

		if err := lockClientEnrollmentOrgPG(ctx, tx, dev.TenantID, dev.AppID); err != nil {
			return "", fmt.Errorf("%w: %w", errClientEnrollmentRegistration, err)
		}
		if err := registerFleetDevicePGContext(ctx, tx, dev); err != nil {
			return "", fmt.Errorf("%w: %w", errClientEnrollmentRegistration, err)
		}
		if err := revokeEnrollmentRefreshFamiliesPG(ctx, tx, dev.TenantID, dev.DeviceID, subject, now); err != nil {
			return "", fmt.Errorf("%w: supersede prior credentials: %w", errClientEnrollmentTokenIssue, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO demo.refresh_tokens
			(token, app_id, email, tenant_id, device_id, family_id, generation, roles, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, 0, $7, $8)`,
			digest, dev.AppID, subject, dev.TenantID, dev.DeviceID, familyID, rolesJSON, now.Add(7*24*time.Hour)); err != nil {
			return "", fmt.Errorf("%w: store: %w", errClientEnrollmentTokenIssue, err)
		}
		if err := tx.Commit(); err != nil {
			return "", fmt.Errorf("%w: commit: %w", errClientEnrollmentTokenIssue, err)
		}
		return token, nil
	}

	return registerClientEnrollmentMemory(ctx, fleetStore, refreshStore, dev, subject, roles, token, digest, familyID, now)
}

// lockClientEnrollmentOrgPG makes App-ID validation and device registration
// atomic with provider recovery. A recovery transaction either waits for this
// enrollment and then revokes it, or wins first and makes the stale App ID fail.
func lockClientEnrollmentOrgPG(ctx context.Context, tx *sql.Tx, tenantID, appID string) error {
	var lockedTenantID string
	err := tx.QueryRowContext(ctx, `SELECT tenant_id FROM demo.org_registry
		WHERE tenant_id = $1 AND app_id = $2 AND lifecycle_state = 'active'
		FOR SHARE`, tenantID, appID).Scan(&lockedTenantID)
	if errors.Is(err, sql.ErrNoRows) {
		return errClientEnrollmentAppChanged
	}
	if err != nil {
		return fmt.Errorf("lock enrollment organization: %w", err)
	}
	return nil
}

func registerClientEnrollmentMemory(ctx context.Context, fleetStore *FleetStore, refreshStore *RefreshStore, dev *FleetDevice, subject string, roles []string, token, digest, familyID string, now time.Time) (string, error) {
	fleetStore.mu.Lock()
	defer fleetStore.mu.Unlock()
	refreshStore.mu.Lock()
	defer refreshStore.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errClientEnrollmentTokenIssue, err)
	}
	key := fleetDeviceKey(dev.TenantID, dev.DeviceID)
	existing, existed := fleetStore.devices[key]
	var previous *FleetDevice
	if existed {
		previous = cloneFleetDevice(existing)
		if existing.RevokedAt != nil && existing.DeviceCredentialID != recoveryDeviceCredentialID {
			return "", errDeviceRevoked
		}
		existing.Hostname = dev.Hostname
		existing.OS = dev.OS
		existing.OSVersion = dev.OSVersion
		existing.Username = dev.Username
		existing.Email = dev.Email
		if dev.Version != "" {
			existing.Version = dev.Version
		}
		if dev.EnrollmentVersion != "" {
			existing.EnrollmentVersion = dev.EnrollmentVersion
		}
		existing.AppID = dev.AppID
		existing.DeviceCredentialID = dev.DeviceCredentialID
		existing.LastSeenAt = dev.LastSeenAt
		existing.RevokedAt = nil
	} else {
		fleetStore.devices[key] = cloneFleetDevice(dev)
	}

	// Request cancellation can race with an in-memory registration. Restore the
	// prior fleet state before returning so a failed issuance is never visible.
	if err := ctx.Err(); err != nil {
		if existed {
			fleetStore.devices[key] = previous
		} else {
			delete(fleetStore.devices, key)
		}
		return "", fmt.Errorf("%w: %w", errClientEnrollmentTokenIssue, err)
	}
	if refreshStore.entries == nil {
		refreshStore.entries = make(map[string]*refreshEntry)
	}
	revokeEnrollmentRefreshFamiliesMem(refreshStore.entries, dev.TenantID, dev.DeviceID, subject, now)
	refreshStore.entries[digest] = &refreshEntry{
		AppID: dev.AppID, Email: subject, Roles: append([]string(nil), roles...),
		TenantID: dev.TenantID, DeviceID: dev.DeviceID, FamilyID: familyID,
		ExpiresAt: now.Add(7 * 24 * time.Hour),
	}
	return token, nil
}

func revokeEnrollmentRefreshFamiliesPG(ctx context.Context, exec sqlContextExecer, tenantID, deviceID, subject string, now time.Time) error {
	_, err := exec.ExecContext(ctx, `WITH enrollment_families AS (
		SELECT DISTINCT family_id FROM demo.refresh_tokens
		WHERE tenant_id = $2 AND email = $3
		  AND (device_id = $4 OR device_id IS NULL) AND family_id IS NOT NULL
	)
	UPDATE demo.refresh_tokens AS token
	SET revoked_at = COALESCE(token.revoked_at, $1)
	WHERE token.tenant_id = $2
	  AND ((token.email = $3 AND (token.device_id = $4 OR token.device_id IS NULL))
	       OR token.family_id IN (SELECT family_id FROM enrollment_families))`,
		now, tenantID, subject, deviceID)
	if err != nil {
		return fmt.Errorf("revoke prior enrollment refresh families: %w", err)
	}
	return nil
}

func revokeEnrollmentRefreshFamiliesMem(entries map[string]*refreshEntry, tenantID, deviceID, subject string, now time.Time) {
	families := make(map[string]struct{})
	for _, entry := range entries {
		if refreshEntryBelongsToEnrollment(entry, tenantID, deviceID, subject) && entry.FamilyID != "" {
			families[entry.FamilyID] = struct{}{}
		}
	}
	for _, entry := range entries {
		_, familyMatch := families[entry.FamilyID]
		if entry.TenantID == tenantID && (refreshEntryBelongsToEnrollment(entry, tenantID, deviceID, subject) || familyMatch) && entry.RevokedAt == nil {
			revokedAt := now
			entry.RevokedAt = &revokedAt
		}
	}
}

func refreshEntryBelongsToEnrollment(entry *refreshEntry, tenantID, deviceID, subject string) bool {
	return entry != nil && entry.TenantID == tenantID && entry.Email == subject &&
		(entry.DeviceID == deviceID || entry.DeviceID == "")
}

func cloneFleetDevice(dev *FleetDevice) *FleetDevice {
	if dev == nil {
		return nil
	}
	clone := *dev
	if dev.RevokedAt != nil {
		revokedAt := *dev.RevokedAt
		clone.RevokedAt = &revokedAt
	}
	return &clone
}

// RecordUsage ingests a usage event and updates device metadata.
func (fs *FleetStore) RecordUsage(ev UsageEvent) error {
	return fs.RecordUsageContext(context.Background(), ev)
}

// RecordUsageContext is the cancellable form of RecordUsage. A repeated
// RequestID with identical data is a successful no-op; reuse with different
// data is rejected so counters cannot silently diverge from the audit record.
func (fs *FleetStore) RecordUsageContext(ctx context.Context, ev UsageEvent) error {
	_, err := fs.RecordUsageAcceptedContext(ctx, ev)
	return err
}

// SeedActivityEvents adds trusted demo-only Activity without changing device
// counters or usage receipts. PostgreSQL seeds share the same durable,
// tenant-scoped history as real client events and are idempotent by request ID.
// Only the reserved Meridian fixtures without genuine usage receipts refresh
// on conflict, keeping the fictional demo inside its rolling display window.
func (fs *FleetStore) SeedActivityEvents(events []UsageEvent) error {
	if fs == nil || len(events) == 0 {
		return nil
	}
	prepared := make([]UsageEvent, 0, len(events))
	for i, ev := range events {
		ev.Source = normalizedStoredUsageSource(ev.Source)
		if strings.TrimSpace(ev.RequestID) == "" {
			ev.RequestID = uuid.NewString()
		}
		if strings.TrimSpace(ev.TenantID) == "" {
			return fmt.Errorf("seed fleet activity event %d: tenant_id is required", i)
		}
		if strings.TrimSpace(ev.DeviceID) == "" {
			return fmt.Errorf("seed fleet activity event %d: device_id is required", i)
		}
		if _, err := uuid.Parse(ev.RequestID); err != nil {
			return fmt.Errorf("seed fleet activity event %d: invalid request_id: %w", i, err)
		}
		prepared = append(prepared, ev)
	}
	if fs.db != nil {
		return fs.seedActivityEventsPG(context.Background(), prepared)
	}

	fs.mu.Lock()
	defer fs.mu.Unlock()
	for _, ev := range prepared {
		if len(fs.events) >= maxFleetEvents {
			fs.events = fs.events[1:]
		}
		fs.events = append(fs.events, ev)
	}
	return nil
}

func (fs *FleetStore) seedActivityEventsPG(ctx context.Context, events []UsageEvent) error {
	byTenant := make(map[string][]UsageEvent)
	for _, ev := range events {
		byTenant[ev.TenantID] = append(byTenant[ev.TenantID], ev)
	}
	tenantIDs := make([]string, 0, len(byTenant))
	for tenantID := range byTenant {
		tenantIDs = append(tenantIDs, tenantID)
	}
	sort.Strings(tenantIDs)

	for _, tenantID := range tenantIDs {
		if err := fs.seedTenantActivityEventsPG(ctx, tenantID, byTenant[tenantID]); err != nil {
			return err
		}
	}
	return nil
}

func (fs *FleetStore) seedTenantActivityEventsPG(ctx context.Context, tenantID string, events []UsageEvent) error {
	if len(events) > maxFleetEvents {
		events = events[len(events)-maxFleetEvents:]
	}
	tx, err := fs.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin fleet activity seed transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended('fleet_activity:' || $1, 0))`,
		tenantID,
	); err != nil {
		return fmt.Errorf("lock tenant fleet activity seed: %w", err)
	}
	values := make([]string, 0, len(events))
	args := make([]any, 0, len(events)*6)
	for i, ev := range events {
		eventPayload, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("encode fleet activity seed: %w", err)
		}
		param := i*6 + 1
		values = append(values, fmt.Sprintf(
			"($%d,$%d,$%d,$%d,$%d,$%d)",
			param, param+1, param+2, param+3, param+4, param+5,
		))
		args = append(args, ev.TenantID, ev.RequestID, ev.DeviceID, ev.Timestamp, ev.Source, string(eventPayload))
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO demo.fleet_activity_events AS existing
			(tenant_id, request_id, device_id, observed_at, source, event_payload)
		VALUES `+strings.Join(values, ",")+`
		ON CONFLICT (tenant_id, request_id) DO UPDATE SET
			observed_at = EXCLUDED.observed_at,
			source = EXCLUDED.source,
			event_payload = EXCLUDED.event_payload
		WHERE existing.tenant_id = 'meridian'
		  AND existing.request_id::text LIKE '00000000-0000-4000-8000-%'
		  AND existing.device_id LIKE 'seed-device-%'
		  AND existing.device_id = EXCLUDED.device_id
		  AND NOT EXISTS (
			SELECT 1 FROM demo.fleet_usage_receipts r
			WHERE r.tenant_id = existing.tenant_id AND r.request_id = existing.request_id
		  )`,
		args...,
	); err != nil {
		return fmt.Errorf("persist fleet activity seed: %w", err)
	}
	if err := pruneFleetActivityTx(ctx, tx, tenantID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit fleet activity seed: %w", err)
	}
	return nil
}

// RecordUsageAcceptedContext reports whether this call committed a new event.
// Identical idempotent retries return accepted=false so downstream counters do
// not double-count evidence that was already persisted.
func (fs *FleetStore) RecordUsageAcceptedContext(ctx context.Context, ev UsageEvent) (bool, error) {
	ev.Source = normalizedStoredUsageSource(ev.Source)
	// Public ingestion assigns this before reaching the store. Preserve the
	// older direct-store API for internal callers while ensuring every durable
	// Activity row has a stable primary key.
	if strings.TrimSpace(ev.RequestID) == "" {
		ev.RequestID = uuid.NewString()
	}
	if len(ev.RuleOutcomes) > 0 && ev.EvidenceTrust != verifiedPolicyEvidenceTrust {
		return false, errors.New("structured policy evidence is not verified")
	}
	if fs.db != nil {
		return fs.recordUsagePG(ctx, ev)
	}
	accepted, err := fs.recordUsageMem(ev)
	if err != nil {
		return false, err
	}
	if !accepted {
		return false, nil
	}

	// The in-memory fallback keeps the same bounded newest-first read model as
	// PostgreSQL without pretending to survive a process restart.
	fs.mu.Lock()
	if len(fs.events) >= maxFleetEvents {
		fs.events = fs.events[1:]
	}
	fs.events = append(fs.events, ev)
	fs.mu.Unlock()
	return true, nil
}

func (fs *FleetStore) recordUsagePG(ctx context.Context, ev UsageEvent) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	eventPayload, err := json.Marshal(ev)
	if err != nil {
		return false, fmt.Errorf("encode fleet activity event: %w", err)
	}
	tx, err := fs.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin fleet usage transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Serialize one tenant's bounded Activity window across replicas. This
	// makes the 1,000-row retention boundary exact without blocking unrelated
	// tenants.
	if _, err := tx.ExecContext(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended('fleet_activity:' || $1, 0))`,
		ev.TenantID,
	); err != nil {
		return false, fmt.Errorf("lock tenant fleet activity: %w", err)
	}

	if ev.RequestID != "" {
		fingerprint := usageFingerprint(ev)
		result, err := tx.ExecContext(ctx, `
			INSERT INTO demo.fleet_usage_receipts (tenant_id, request_id, device_id, payload_hash, recorded_at)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, request_id) DO NOTHING`,
			ev.TenantID, ev.RequestID, ev.DeviceID, fingerprint[:], ev.Timestamp)
		if err != nil {
			return false, fmt.Errorf("insert fleet usage receipt: %w", err)
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("inspect fleet usage receipt: %w", err)
		}
		if inserted == 0 {
			var existing []byte
			if err := tx.QueryRowContext(ctx, `
				SELECT payload_hash FROM demo.fleet_usage_receipts
				WHERE tenant_id = $1 AND request_id = $2`, ev.TenantID, ev.RequestID).Scan(&existing); err != nil {
				return false, fmt.Errorf("read fleet usage receipt: %w", err)
			}
			if !bytes.Equal(existing, fingerprint[:]) {
				return false, errUsageConflict
			}
			// Receipts created by an older binary predate the durable Activity
			// read model. An identical client retry can safely backfill the
			// missing event without incrementing fleet counters again.
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO demo.fleet_activity_events
					(tenant_id, request_id, device_id, observed_at, source, event_payload)
				VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (tenant_id, request_id) DO NOTHING`,
				ev.TenantID, ev.RequestID, ev.DeviceID, ev.Timestamp, ev.Source, string(eventPayload),
			); err != nil {
				return false, fmt.Errorf("backfill fleet activity event: %w", err)
			}
			if err := pruneFleetActivityTx(ctx, tx, ev.TenantID); err != nil {
				return false, err
			}
			if err := tx.Commit(); err != nil {
				return false, fmt.Errorf("commit duplicate fleet usage: %w", err)
			}
			return false, nil
		}
	}
	for _, outcome := range ev.RuleOutcomes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO demo.policy_rule_evidence
			(tenant_id, request_id, device_id, policy_version, bundle_version, rule_id, rule_version,
			 configured_action, effective_action, outcome, override_applied, evidence_trust, observed_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			ev.TenantID, ev.RequestID, ev.DeviceID, ev.PolicyVersion, ev.BundleVersion, outcome.RuleID, outcome.RuleVersion,
			outcome.ConfiguredAction, outcome.EffectiveAction, outcome.Outcome, outcome.OverrideApplied, ev.EvidenceTrust, ev.Timestamp); err != nil {
			return false, fmt.Errorf("persist policy rule evidence: %w", err)
		}
	}

	result, err := tx.ExecContext(ctx, `
		INSERT INTO demo.fleet_devices (device_id, hostname, os, os_version, username, email, tenant_id, app_id, enrolled_at, last_seen_at, total_requests, total_tokens_in, total_tokens_out, version)
		VALUES ($1, $2, '', '', $3, '', $4, '', $5, $5, 1, $6, $7, $8)
		ON CONFLICT (tenant_id, device_id) DO UPDATE SET
			last_seen_at = $5,
			total_requests = demo.fleet_devices.total_requests + 1,
			total_tokens_in = demo.fleet_devices.total_tokens_in + $6,
			total_tokens_out = demo.fleet_devices.total_tokens_out + $7,
			hostname = CASE WHEN $2 != '' THEN $2 ELSE demo.fleet_devices.hostname END,
			username = CASE WHEN $3 != '' THEN $3 ELSE demo.fleet_devices.username END,
			version = CASE WHEN $8 != '' THEN $8 ELSE demo.fleet_devices.version END
		WHERE demo.fleet_devices.revoked_at IS NULL`,
		ev.DeviceID, ev.Hostname, ev.Username, ev.TenantID, ev.Timestamp, ev.InputTokens, ev.OutputTokens, ev.Version)
	if err != nil {
		return false, fmt.Errorf("record fleet usage: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("inspect fleet usage result: %w", err)
	}
	if updated != 1 {
		return false, errDeviceRevoked
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO demo.fleet_activity_events
			(tenant_id, request_id, device_id, observed_at, source, event_payload)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		ev.TenantID, ev.RequestID, ev.DeviceID, ev.Timestamp, ev.Source, string(eventPayload),
	); err != nil {
		return false, fmt.Errorf("persist fleet activity event: %w", err)
	}
	if err := pruneFleetActivityTx(ctx, tx, ev.TenantID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit fleet usage: %w", err)
	}
	return true, nil
}

func pruneFleetActivityTx(ctx context.Context, tx *sql.Tx, tenantID string) error {
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM demo.fleet_activity_events
		WHERE tenant_id = $1
		  AND request_id IN (
			SELECT request_id
			FROM demo.fleet_activity_events
			WHERE tenant_id = $1
			ORDER BY observed_at DESC, request_id DESC
			OFFSET $2
		  )`,
		tenantID, maxFleetEvents,
	); err != nil {
		return fmt.Errorf("prune fleet activity history: %w", err)
	}
	return nil
}

func (fs *FleetStore) recordUsageMem(ev UsageEvent) (bool, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	var (
		receiptKey  string
		fingerprint [sha256.Size]byte
	)
	if ev.RequestID != "" {
		receiptKey = fleetDeviceKey(ev.TenantID, ev.RequestID)
		fingerprint = usageFingerprint(ev)
		if existing, ok := fs.seenUsage[receiptKey]; ok {
			if existing != fingerprint {
				return false, errUsageConflict
			}
			return false, nil
		}
	}
	key := fleetDeviceKey(ev.TenantID, ev.DeviceID)
	dev, ok := fs.devices[key]
	if !ok {
		dev = &FleetDevice{
			DeviceID:   ev.DeviceID,
			Hostname:   ev.Hostname,
			Username:   ev.Username,
			TenantID:   ev.TenantID,
			EnrolledAt: ev.Timestamp,
		}
		fs.devices[key] = dev
	}
	if dev.RevokedAt != nil {
		return false, errDeviceRevoked
	}
	dev.LastSeenAt = ev.Timestamp
	dev.TotalRequests++
	dev.TotalTokensIn += ev.InputTokens
	dev.TotalTokensOut += ev.OutputTokens
	if ev.Hostname != "" {
		dev.Hostname = ev.Hostname
	}
	if ev.Username != "" {
		dev.Username = ev.Username
		// Email is set only during enrollment (RegisterDevice); don't overwrite
		// it with the raw username from usage events.
	}
	if ev.Version != "" {
		dev.Version = ev.Version
	}
	if receiptKey != "" {
		if fs.seenUsage == nil {
			fs.seenUsage = make(map[string][sha256.Size]byte)
		}
		fs.seenUsage[receiptKey] = fingerprint
		fs.seenUsageOrder = append(fs.seenUsageOrder, receiptKey)
		if len(fs.seenUsageOrder) > maxMemoryUsageReceipts {
			oldest := fs.seenUsageOrder[0]
			fs.seenUsageOrder = fs.seenUsageOrder[1:]
			delete(fs.seenUsage, oldest)
		}
	}
	return true, nil
}

func usageFingerprint(ev UsageEvent) [sha256.Size]byte {
	// Timestamp is assigned by the gateway and may change when an admitted
	// request is retried. Everything reported by the client remains covered.
	ev.Timestamp = time.Time{}
	payload, _ := json.Marshal(ev)
	return sha256.Sum256(payload)
}

// Devices returns all devices for a tenant, sorted by last_seen descending.
// Returns empty if tenantID is empty (never leak cross-tenant data).
func (fs *FleetStore) Devices(tenantID string) []FleetDevice {
	devices, _ := fs.DevicesContext(context.Background(), tenantID)
	return devices
}

// AppIDPreviouslyEnrolledContext distinguishes a random unknown credential
// from a formerly valid enrollment credential retained on a fleet tombstone.
// Recovery rotates App IDs without erasing device history, so returning a
// specific expired-credential response gives an administrator an actionable
// recovery path without storing or logging an additional plaintext secret.
func (fs *FleetStore) AppIDPreviouslyEnrolledContext(ctx context.Context, appID string) (bool, error) {
	if fs == nil || !validAppID.MatchString(appID) {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if fs.db != nil {
		var known bool
		if err := fs.db.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM demo.fleet_devices WHERE app_id = $1)`, appID).Scan(&known); err != nil {
			return false, fmt.Errorf("look up prior enrollment credential: %w", err)
		}
		return known, nil
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, device := range fs.devices {
		if device != nil && device.AppID == appID {
			return true, nil
		}
	}
	return false, nil
}

// DevicesContext returns active tenant devices and surfaces persistence errors
// so HTTP handlers never present a database outage as an empty fleet.
func (fs *FleetStore) DevicesContext(ctx context.Context, tenantID string) ([]FleetDevice, error) {
	if tenantID == "" {
		return nil, nil
	}
	if fs.db != nil {
		return fs.devicesPG(ctx, tenantID)
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	var out []FleetDevice
	for _, d := range fs.devices {
		if d.TenantID == tenantID && d.RevokedAt == nil {
			out = append(out, *d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt.After(out[j].LastSeenAt)
	})
	return out, nil
}

func (fs *FleetStore) devicesPG(ctx context.Context, tenantID string) ([]FleetDevice, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := fs.db.QueryContext(ctx, `SELECT device_id, hostname, os, os_version, username, email,
			tenant_id, app_id, enrolled_at, last_seen_at, total_requests, total_tokens_in,
			total_tokens_out, COALESCE(version, ''), COALESCE(enrollment_version, ''), COALESCE(role, '')
			FROM demo.fleet_devices WHERE tenant_id = $1 AND revoked_at IS NULL ORDER BY last_seen_at DESC`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list fleet devices: %w", err)
	}
	defer rows.Close()
	var out []FleetDevice
	for rows.Next() {
		var d FleetDevice
		if err := rows.Scan(&d.DeviceID, &d.Hostname, &d.OS, &d.OSVersion, &d.Username, &d.Email,
			&d.TenantID, &d.AppID, &d.EnrolledAt, &d.LastSeenAt, &d.TotalRequests, &d.TotalTokensIn,
			&d.TotalTokensOut, &d.Version, &d.EnrollmentVersion, &d.Role); err != nil {
			return nil, fmt.Errorf("scan fleet device: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate fleet devices: %w", err)
	}
	return out, nil
}

// SetDeviceVersion updates the version field on a device.
func (fs *FleetStore) SetDeviceVersion(tenantID, deviceID, version string) {
	_, _ = fs.SetDeviceVersionContext(context.Background(), tenantID, deviceID, version)
}

func (fs *FleetStore) SetDeviceVersionContext(ctx context.Context, tenantID, deviceID, version string) (bool, error) {
	if fs == nil || tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return false, nil
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		res, err := fs.db.ExecContext(ctx, `UPDATE demo.fleet_devices SET version = $1 WHERE tenant_id = $2 AND device_id = $3 AND revoked_at IS NULL`, version, tenantID, deviceID)
		if err != nil {
			return false, fmt.Errorf("set fleet device version: %w", err)
		}
		updated, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("inspect fleet device version update: %w", err)
		}
		return updated == 1, nil
	}
	fs.mu.Lock()
	dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]
	active := ok && dev.RevokedAt == nil
	if active {
		dev.Version = version
	}
	fs.mu.Unlock()
	return active, nil
}

// GetDeviceVersionContext returns the latest display version for one active
// tenant-scoped device. This value may be updated by usage telemetry; callers
// that need trusted enrollment provenance must use
// GetDeviceEnrollmentVersionContext.
func (fs *FleetStore) GetDeviceVersionContext(ctx context.Context, tenantID, deviceID string) (string, error) {
	if fs == nil || tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return "", nil
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		var version string
		err := fs.db.QueryRowContext(ctx, `SELECT COALESCE(version, '')
			FROM demo.fleet_devices
			WHERE tenant_id = $1 AND device_id = $2 AND revoked_at IS NULL`, tenantID, deviceID).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("get fleet device version: %w", err)
		}
		return version, nil
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]; ok && dev.RevokedAt == nil {
		return dev.Version, nil
	}
	return "", nil
}

// GetDeviceEnrollmentVersionContext returns trusted schema-one enrollment
// metadata for one active tenant-scoped device. Empty means that the device has
// not completed a versioned enrollment; storage errors are always propagated.
func (fs *FleetStore) GetDeviceEnrollmentVersionContext(ctx context.Context, tenantID, deviceID string) (string, error) {
	if fs == nil || tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return "", nil
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		var version string
		err := fs.db.QueryRowContext(ctx, `SELECT COALESCE(enrollment_version, '')
			FROM demo.fleet_devices
			WHERE tenant_id = $1 AND device_id = $2 AND revoked_at IS NULL`, tenantID, deviceID).Scan(&version)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("get fleet device enrollment version: %w", err)
		}
		return version, nil
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]; ok && dev.RevokedAt == nil {
		return dev.EnrollmentVersion, nil
	}
	return "", nil
}

// SetDeviceRole updates the role field on a device.
func (fs *FleetStore) SetDeviceRole(tenantID, deviceID, role string) bool {
	updated, _ := fs.SetDeviceRoleContext(context.Background(), tenantID, deviceID, role)
	return updated
}

func (fs *FleetStore) SetDeviceRoleContext(ctx context.Context, tenantID, deviceID, role string) (bool, error) {
	if tenantID == "" {
		return false, nil
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		res, err := fs.db.ExecContext(ctx, `UPDATE demo.fleet_devices SET role = $1 WHERE tenant_id = $2 AND device_id = $3 AND revoked_at IS NULL`, role, tenantID, deviceID)
		if err != nil {
			return false, fmt.Errorf("set fleet device role: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("inspect fleet device role update: %w", err)
		}
		return n > 0, nil
	}
	fs.mu.Lock()
	dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]
	active := ok && dev.RevokedAt == nil
	if active {
		dev.Role = role
	}
	fs.mu.Unlock()
	return active, nil
}

// GetDeviceRole returns the assigned enforcement role for a device, or "".
func (fs *FleetStore) GetDeviceRole(tenantID, deviceID string) string {
	role, _ := fs.GetDeviceRoleContext(context.Background(), tenantID, deviceID)
	return role
}

func (fs *FleetStore) GetDeviceRoleContext(ctx context.Context, tenantID, deviceID string) (string, error) {
	if tenantID == "" {
		return "", nil
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		var role sql.NullString
		err := fs.db.QueryRowContext(ctx, `SELECT role FROM demo.fleet_devices WHERE tenant_id = $1 AND device_id = $2 AND revoked_at IS NULL`, tenantID, deviceID).Scan(&role)
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		if err != nil {
			return "", fmt.Errorf("get fleet device role: %w", err)
		}
		return role.String, nil
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	if dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]; ok && dev.RevokedAt == nil {
		return dev.Role, nil
	}
	return "", nil
}

// HasDevice reports whether a stable device is enrolled in the tenant.
func (fs *FleetStore) HasDevice(tenantID, deviceID string) bool {
	exists, _ := fs.HasDeviceContext(context.Background(), tenantID, deviceID)
	return exists
}

func (fs *FleetStore) HasDeviceContext(ctx context.Context, tenantID, deviceID string) (bool, error) {
	_, active, err := fs.DeviceCredentialContext(ctx, tenantID, deviceID)
	return active, err
}

// DeviceCredentialContext returns the credential generation for one active
// device. Empty in-memory values are treated as the legacy sentinel so devices
// created by older tests/builds retain the same compatibility rule as migrated
// PostgreSQL rows.
func (fs *FleetStore) DeviceCredentialContext(ctx context.Context, tenantID, deviceID string) (string, bool, error) {
	if tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return "", false, nil
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		var credentialID string
		err := fs.db.QueryRowContext(ctx, `SELECT device_credential_id
			FROM demo.fleet_devices
			WHERE tenant_id = $1 AND device_id = $2 AND revoked_at IS NULL`, tenantID, deviceID).Scan(&credentialID)
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		if err != nil {
			return "", false, fmt.Errorf("check fleet device credential: %w", err)
		}
		return credentialID, true, nil
	}
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]
	if !ok || dev.RevokedAt != nil {
		return "", false, nil
	}
	credentialID := dev.DeviceCredentialID
	if credentialID == "" {
		credentialID = legacyDeviceCredentialID
	}
	return credentialID, true, nil
}

// RevokeDevice durably disables one tenant-scoped device. The tombstone is
// retained so enrollment cannot recreate the device and revive old JWTs.
func (fs *FleetStore) RevokeDevice(ctx context.Context, tenantID, deviceID string) (bool, error) {
	if tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return false, errors.New("invalid device scope")
	}
	if fs.db != nil {
		return revokeFleetDevicePG(ctx, fs.db, tenantID, deviceID, time.Now())
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	dev, ok := fs.devices[fleetDeviceKey(tenantID, deviceID)]
	if !ok || dev.RevokedAt != nil {
		return false, nil
	}
	now := time.Now()
	dev.RevokedAt = &now
	return true, nil
}

func revokeFleetDevicePG(ctx context.Context, exec sqlContextExecer, tenantID, deviceID string, now time.Time) (bool, error) {
	result, err := exec.ExecContext(ctx, `UPDATE demo.fleet_devices
		SET revoked_at = $1
		WHERE tenant_id = $2 AND device_id = $3 AND revoked_at IS NULL`, now, tenantID, deviceID)
	if err != nil {
		return false, fmt.Errorf("revoke fleet device: %w", err)
	}
	updated, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("revoke fleet device result: %w", err)
	}
	return updated == 1, nil
}

func (s *demoServer) revokeClientDevice(ctx context.Context, tenantID, deviceID string) (bool, error) {
	if tenantID == "" || !validDeviceID.MatchString(deviceID) {
		return false, errors.New("invalid device scope")
	}
	if s.rt == nil || s.rt.fleetStore == nil || s.rt.refreshStore == nil {
		return false, errors.New("device revocation stores unavailable")
	}
	s.deviceAuthMu.Lock()
	defer s.deviceAuthMu.Unlock()
	fleetStore, refreshStore := s.rt.fleetStore, s.rt.refreshStore
	if fleetStore.db != nil || refreshStore.db != nil {
		if fleetStore.db == nil || refreshStore.db == nil || fleetStore.db != refreshStore.db {
			return false, errors.New("device revocation stores do not share a database")
		}
		tx, err := fleetStore.db.BeginTx(ctx, nil)
		if err != nil {
			return false, fmt.Errorf("begin device revocation: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		now := time.Now()
		found, err := revokeFleetDevicePG(ctx, tx, tenantID, deviceID, now)
		if err != nil || !found {
			return found, err
		}
		if err := revokeRefreshDevicePG(ctx, tx, tenantID, deviceID, now); err != nil {
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, fmt.Errorf("commit device revocation: %w", err)
		}
		return true, nil
	}

	found, err := fleetStore.RevokeDevice(ctx, tenantID, deviceID)
	if err != nil || !found {
		return found, err
	}
	if err := refreshStore.RevokeDevice(ctx, tenantID, deviceID); err != nil {
		return false, err
	}
	return true, nil
}

// RecentActivity returns the most recent n events for a tenant.
// Returns empty if tenantID is empty (never leak cross-tenant data).
func (fs *FleetStore) RecentActivity(tenantID string, n int) []UsageEvent {
	events, _ := fs.RecentActivityContext(context.Background(), tenantID, n)
	return events
}

// RecentActivityContext returns the tenant's bounded Activity history from
// the shared PostgreSQL read model, or from the process-local memory fallback.
func (fs *FleetStore) RecentActivityContext(ctx context.Context, tenantID string, n int) ([]UsageEvent, error) {
	if tenantID == "" || n <= 0 {
		return nil, nil
	}
	if n > maxFleetEvents {
		n = maxFleetEvents
	}
	if fs.db != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		rows, err := fs.db.QueryContext(ctx, `
			SELECT request_id::text, device_id, observed_at, source, event_payload
			FROM demo.fleet_activity_events
			WHERE tenant_id = $1
			ORDER BY observed_at DESC, request_id DESC
			LIMIT $2`,
			tenantID, n,
		)
		if err != nil {
			return nil, fmt.Errorf("query fleet activity: %w", err)
		}
		defer rows.Close()

		events := make([]UsageEvent, 0, n)
		for rows.Next() {
			var (
				requestID, deviceID, source string
				observedAt                  time.Time
				payload                     []byte
			)
			if err := rows.Scan(&requestID, &deviceID, &observedAt, &source, &payload); err != nil {
				return nil, fmt.Errorf("scan fleet activity: %w", err)
			}
			var event UsageEvent
			if err := json.Unmarshal(payload, &event); err != nil {
				return nil, fmt.Errorf("decode fleet activity event: %w", err)
			}
			// Tenant and identity columns are authoritative partition keys.
			// Rebind them after JSON decoding so a malformed stored payload
			// cannot escape its tenant or disagree with the durable key.
			event.TenantID = tenantID
			event.RequestID = requestID
			event.DeviceID = deviceID
			event.Source = source
			event.Timestamp = observedAt.UTC()
			events = append(events, event)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("read fleet activity: %w", err)
		}
		return events, nil
	}

	fs.mu.RLock()
	defer fs.mu.RUnlock()
	out := make([]UsageEvent, 0, min(n, len(fs.events)))
	for i := len(fs.events) - 1; i >= 0 && len(out) < n; i-- {
		ev := fs.events[i]
		if ev.TenantID == tenantID {
			out = append(out, ev)
		}
	}
	return out, nil
}

// RecentActivityFiltered returns filtered and paginated events.
// Also returns the total count of matching events (before offset/limit).
func (fs *FleetStore) RecentActivityFiltered(tenantID string, limit, offset int, provider, model, user, source, status, verdict, ruleOutcome, search string) ([]UsageEvent, int) {
	allEvents, _ := fs.RecentActivityContext(context.Background(), tenantID, maxFleetEvents)
	return filterRecentActivity(allEvents, limit, offset, provider, model, user, source, status, verdict, ruleOutcome, search)
}

func filterRecentActivity(allEvents []UsageEvent, limit, offset int, provider, model, user, source, status, verdict, ruleOutcome, search string) ([]UsageEvent, int) {
	searchLower := strings.ToLower(search)
	var matched []UsageEvent
	for _, ev := range allEvents {
		if provider != "" && !strings.EqualFold(ev.Provider, provider) {
			continue
		}
		if model != "" && !strings.EqualFold(ev.Model, model) {
			continue
		}
		if user != "" && !strings.EqualFold(ev.Username, user) {
			continue
		}
		if source != "" && !strings.EqualFold(ev.Source, source) {
			continue
		}
		if status == "ok" && ev.StatusCode >= 400 {
			continue
		}
		if status == "error" && (ev.StatusCode == 0 || ev.StatusCode < 400) {
			continue
		}
		if verdict != "" && !strings.EqualFold(ev.Verdict, verdict) {
			continue
		}
		if ruleOutcome != "" && !usageEventHasRuleOutcome(ev, ruleOutcome) {
			continue
		}
		if searchLower != "" {
			ruleOutcomeIDs := make([]string, 0, len(ev.RuleOutcomes))
			for _, outcome := range ev.RuleOutcomes {
				ruleOutcomeIDs = append(ruleOutcomeIDs, outcome.RuleID)
			}
			hay := strings.ToLower(ev.RequestID + " " + ev.DeviceID + " " + ev.Provider + " " + ev.Model + " " + ev.Username + " " + ev.Source + " " +
				ev.Host + " " + ev.Path + " " + ev.UserPrompt + " " + ev.AIResponse + " " + ev.Verdict + " " + ev.Detection + " " +
				strings.Join(ev.MatchedRules, " ") + " " + strings.Join(ruleOutcomeIDs, " "))
			if !strings.Contains(hay, searchLower) {
				continue
			}
		}
		matched = append(matched, ev)
	}
	total := len(matched)
	if offset >= total {
		return nil, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return matched[offset:end], total
}

func usageEventHasRuleOutcome(event UsageEvent, wanted string) bool {
	for _, outcome := range event.RuleOutcomes {
		if strings.EqualFold(outcome.Outcome, wanted) {
			return true
		}
	}
	return false
}

// --- HTTP handlers ---

// handleClientUsage ingests usage reports from WCF clients.
// POST /api/client/usage
func (s *demoServer) handleClientUsage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}

	var req struct {
		UsageSchemaVersion       int                            `json:"usage_schema_version,omitempty"`
		RequestID                string                         `json:"request_id,omitempty"`
		DeviceID                 string                         `json:"device_id"`
		Hostname                 string                         `json:"hostname"`
		Username                 string                         `json:"username"`
		PolicyRole               string                         `json:"policy_role,omitempty"`
		AppID                    string                         `json:"app_id"`
		Source                   string                         `json:"source,omitempty"`
		Version                  string                         `json:"version,omitempty"`
		Provider                 string                         `json:"provider"`
		Model                    string                         `json:"model,omitempty"`
		Host                     string                         `json:"host"`
		Path                     string                         `json:"path"`
		StatusCode               int                            `json:"status_code"`
		DurationMs               int64                          `json:"duration_ms"`
		InputTokens              int                            `json:"input_tokens,omitempty"`
		OutputTokens             int                            `json:"output_tokens,omitempty"`
		TotalTokens              int                            `json:"total_tokens,omitempty"`
		TokenUsageEstimated      bool                           `json:"token_usage_estimated,omitempty"`
		UserPrompt               string                         `json:"user_prompt,omitempty"`
		AIResponse               string                         `json:"ai_response,omitempty"`
		RequestBody              string                         `json:"request_body,omitempty"`
		ResponseBody             string                         `json:"response_body,omitempty"`
		RequestBodyTruncated     bool                           `json:"request_body_truncated,omitempty"`
		ResponseBodyTruncated    bool                           `json:"response_body_truncated,omitempty"`
		Streaming                bool                           `json:"streaming,omitempty"`
		CaptureProtocol          string                         `json:"capture_protocol,omitempty"`
		CaptureRequestStatus     string                         `json:"capture_request_status,omitempty"`
		CaptureResponseStatus    string                         `json:"capture_response_status,omitempty"`
		Verdict                  string                         `json:"verdict,omitempty"`
		Detection                string                         `json:"detection,omitempty"`
		ContentHandling          string                         `json:"content_handling,omitempty"`
		RedactionCount           int                            `json:"redaction_count,omitempty"`
		RedactionCategories      []string                       `json:"redaction_categories,omitempty"`
		MatchedRules             []string                       `json:"matched_rules,omitempty"`
		PolicyVersion            string                         `json:"policy_version,omitempty"`
		BundleVersion            string                         `json:"bundle_version,omitempty"`
		ApplicationPolicyVersion *string                        `json:"application_policy_version,omitempty"`
		ApplicationID            *string                        `json:"application_id,omitempty"`
		ApplicationIntent        *applicationpolicy.Intent      `json:"application_intent,omitempty"`
		ApplicationDisposition   *applicationpolicy.Disposition `json:"application_disposition,omitempty"`
		ApplicationReason        *string                        `json:"application_reason,omitempty"`
		RuleOutcomes             []runtimeRuleOutcome           `json:"rule_outcomes,omitempty"`
		RoleBudget               *clientRoleBudgetEvidence      `json:"role_budget,omitempty"`
		ShadowAI                 bool                           `json:"shadow_ai,omitempty"`
		ShadowAIReason           string                         `json:"shadow_ai_reason,omitempty"`
		EvidenceProof            *evidenceProof                 `json:"evidence_proof,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxClientUsageBodyBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "usage payload too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body must contain one json object"})
		return
	}
	req.AppID = strings.TrimSpace(req.AppID)
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.ContentHandling = strings.TrimSpace(strings.ToLower(req.ContentHandling))
	if req.ContentHandling != "" && req.ContentHandling != "redacted" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "content_handling must be redacted when present"})
		return
	}
	if req.RedactionCount < 0 || req.RedactionCount > 10000 || len(req.RedactionCategories) > 16 ||
		(req.ContentHandling == "redacted" && req.RedactionCount == 0) ||
		(req.ContentHandling == "" && (req.RedactionCount != 0 || len(req.RedactionCategories) != 0)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid redaction evidence"})
		return
	}
	for i := range req.RedactionCategories {
		req.RedactionCategories[i] = strings.TrimSpace(req.RedactionCategories[i])
		if req.RedactionCategories[i] == "" || len(req.RedactionCategories[i]) > 64 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid redaction category"})
			return
		}
	}
	if req.AppID == "" {
		writeJSON(w, 400, map[string]string{"error": "app_id is required"})
		return
	}
	if !validDeviceID.MatchString(req.DeviceID) {
		writeJSON(w, 400, map[string]string{"error": "valid device_id is required"})
		return
	}
	req.Provider = strings.TrimSpace(req.Provider)
	req.Model = strings.TrimSpace(req.Model)
	req.Hostname = strings.TrimSpace(req.Hostname)
	req.Username = strings.TrimSpace(req.Username)
	req.PolicyRole = strings.TrimSpace(req.PolicyRole)
	req.Version = strings.TrimSpace(req.Version)
	req.Detection = strings.TrimSpace(req.Detection)
	req.ShadowAIReason = strings.TrimSpace(strings.ToLower(req.ShadowAIReason))
	req.CaptureProtocol = strings.TrimSpace(strings.ToLower(req.CaptureProtocol))
	req.CaptureRequestStatus = strings.TrimSpace(strings.ToLower(req.CaptureRequestStatus))
	req.CaptureResponseStatus = strings.TrimSpace(strings.ToLower(req.CaptureResponseStatus))
	req.PolicyVersion = strings.TrimSpace(req.PolicyVersion)
	req.BundleVersion = strings.TrimSpace(req.BundleVersion)
	source, err := normalizeClientUsageSource(req.UsageSchemaVersion, req.Source)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_usage_schema"})
		return
	}
	if req.UsageSchemaVersion == 0 && usageApplicationFieldsPresent(
		req.ApplicationPolicyVersion,
		req.ApplicationID,
		req.ApplicationIntent,
		req.ApplicationDisposition,
		req.ApplicationReason,
	) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "application evidence requires usage_schema_version=2", "code": "invalid_usage_schema"})
		return
	}
	req.Source = source
	if req.Provider == "" || len(req.Provider) > 64 || len(req.Model) > 128 || len(req.Path) > 2048 ||
		len(req.Hostname) > 255 || len(req.Username) > 320 || len(req.Version) > 64 || len(req.Detection) > 512 ||
		len(req.PolicyVersion) > 128 || len(req.BundleVersion) > 128 || len(req.PolicyRole) > 128 ||
		containsControlRune(req.PolicyRole) || len(req.ShadowAIReason) > 64 {
		writeJSON(w, 400, map[string]string{"error": "usage field too long"})
		return
	}
	if req.PolicyRole != "" && (req.UsageSchemaVersion != clientUsageSchemaVersion || req.PolicyVersion == "" || req.BundleVersion == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy_role requires current verified policy evidence", "code": "invalid_policy_evidence"})
		return
	}
	if err := validateShadowAIUsage(
		req.UsageSchemaVersion, req.Source, req.Provider, req.ApplicationID,
		req.ShadowAI, req.ShadowAIReason, req.CaptureProtocol, req.CaptureRequestStatus, req.UserPrompt,
	); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_shadow_ai_evidence"})
		return
	}
	if err := validateCaptureHealth(req.CaptureProtocol, req.CaptureRequestStatus, req.CaptureResponseStatus); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateUsageFallbackBodies(
		req.UsageSchemaVersion,
		req.UserPrompt, req.AIResponse,
		req.RequestBody, req.ResponseBody,
		req.RequestBodyTruncated, req.ResponseBodyTruncated,
		req.CaptureRequestStatus, req.CaptureResponseStatus,
	); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	normalizedHost, err := normalizeToolDomain(req.Host)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid host is required"})
		return
	}
	req.Host = normalizedHost
	if req.Path != "" && (!strings.HasPrefix(req.Path, "/") || containsControlRune(req.Path)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid usage path"})
		return
	}
	req.Verdict = strings.ToLower(strings.TrimSpace(req.Verdict))
	if !validReportedUsageVerdict(req.Verdict) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid reported verdict"})
		return
	}
	var matchedRules []string
	if req.UsageSchemaVersion == clientUsageSchemaVersion {
		matchedRules, err = normalizeCurrentUsageRules(req.MatchedRules)
	} else {
		matchedRules, err = normalizeUsageRules(req.MatchedRules)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.MatchedRules = matchedRules
	var ruleOutcomes []runtimeRuleOutcome
	if req.UsageSchemaVersion == clientUsageSchemaVersion {
		ruleOutcomes, err = normalizeCurrentUsageRuleOutcomes(req.PolicyVersion, req.RuleOutcomes)
	} else {
		ruleOutcomes, err = normalizeUsageRuleOutcomes(req.PolicyVersion, req.RuleOutcomes)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.RuleOutcomes = ruleOutcomes
	var applicationEvidence *clientUsageApplicationEvidence
	if req.UsageSchemaVersion == clientUsageSchemaVersion {
		applicationEvidence, err = normalizeUsageApplicationEvidence(
			req.PolicyVersion,
			req.MatchedRules,
			req.ApplicationPolicyVersion,
			req.ApplicationID,
			req.ApplicationIntent,
			req.ApplicationDisposition,
			req.ApplicationReason,
		)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_policy_evidence"})
			return
		}
		if err := validateCurrentUsageRuleIdentity(req.MatchedRules, req.RuleOutcomes); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_policy_evidence"})
			return
		}
	} else {
		for _, outcome := range ruleOutcomes {
			if !containsFold(req.MatchedRules, outcome.RuleID) {
				req.MatchedRules = append(req.MatchedRules, outcome.RuleID)
			}
		}
		sort.Strings(req.MatchedRules)
	}
	if req.InputTokens < 0 || req.OutputTokens < 0 || req.TotalTokens < 0 ||
		req.InputTokens > 100_000_000 || req.OutputTokens > 100_000_000 || req.TotalTokens > 200_000_000 ||
		req.DurationMs < 0 || req.DurationMs > int64((24*time.Hour)/time.Millisecond) ||
		req.StatusCode < 0 || req.StatusCode > 599 {
		writeJSON(w, 400, map[string]string{"error": "invalid usage metrics"})
		return
	}
	if req.TotalTokens == 0 && (req.InputTokens != 0 || req.OutputTokens != 0) {
		req.TotalTokens = req.InputTokens + req.OutputTokens
	}
	if req.TokenUsageEstimated && (req.UsageSchemaVersion != clientUsageSchemaVersion ||
		req.CaptureProtocol != "gemini_web" || req.TotalTokens == 0) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid estimated token evidence"})
		return
	}
	if err := normalizeClientRoleBudgetEvidence(
		req.UsageSchemaVersion, req.Source, req.Verdict, req.StatusCode,
		req.PolicyVersion, req.BundleVersion, req.Detection, req.RoleBudget,
	); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "code": "invalid_role_budget_evidence"})
		return
	}

	// Resolve tenant from app_id.
	rec, err := s.rt.orgRegistry.LookupByAppID(r.Context(), req.AppID)
	if errors.Is(err, ErrOrgNotFound) {
		writeJSON(w, 401, map[string]string{"error": "invalid app_id"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "organization registry unavailable"})
		return
	}
	// Require a bearer token scoped to this tenant.
	if err := s.authClientDevice(r, rec, req.DeviceID); err != nil {
		if errors.Is(err, errClientAuthUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "client authentication unavailable"})
			return
		}
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	currentPolicyRole, err := s.rt.fleetStore.GetDeviceRoleContext(r.Context(), rec.TenantID, req.DeviceID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "device policy attribution unavailable"})
		return
	}
	policyRole := ""
	if req.PolicyRole != "" && req.PolicyRole == strings.TrimSpace(currentPolicyRole) {
		policyRole = req.PolicyRole
	}
	if req.PolicyVersion == "" && (req.BundleVersion != "" || req.EvidenceProof != nil) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy_version is required with policy evidence", "code": "invalid_policy_evidence"})
		return
	}
	if req.PolicyVersion != "" {
		evidenceSurface, validBundleVersion := evidenceSurfaceForBundleVersion(req.BundleVersion)
		if !validBundleVersion {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid bundle_version is required with policy_version", "code": "invalid_bundle_version"})
			return
		}
		if s.rt.policyStore == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy evidence verification unavailable", "code": "policy_evidence_unavailable"})
			return
		}
		if err := verifyEvidenceProof(
			s.rt.orgSigner,
			req.EvidenceProof,
			rec.TenantID,
			req.DeviceID,
			evidenceSurface,
			req.PolicyVersion,
			req.BundleVersion,
		); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "reported policy evidence proof is invalid", "code": "policy_evidence_proof_mismatch"})
			return
		}
		verifyPolicyEvidence := s.verifyUsagePolicyEvidence
		if req.UsageSchemaVersion == clientUsageSchemaVersion {
			verifyPolicyEvidence = s.verifyCurrentUsagePolicyEvidence
		}
		if err := verifyPolicyEvidence(r.Context(), rec.TenantID, req.PolicyVersion, req.RuleOutcomes); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "reported policy evidence does not match the published policy", "code": "policy_evidence_mismatch"})
			return
		}
		if req.UsageSchemaVersion == clientUsageSchemaVersion {
			if s.rt.toolsStore == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "application policy evidence verification unavailable", "code": "policy_evidence_unavailable"})
				return
			}
			if err := s.verifyUsageApplicationEvidence(
				r.Context(), rec.TenantID, req.PolicyVersion, req.Host, applicationEvidence,
			); err != nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "reported application evidence does not match the published policy", "code": "application_evidence_mismatch"})
				return
			}
		}
	}
	requestID, err := normalizeUsageRequestID(req.RequestID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request_id must be a non-zero UUID"})
		return
	}

	userPrompt, aiResponse, requestBody, responseBody := "", "", "", ""
	// Conversation visibility is a core product capability. Capture content by
	// default and retain an explicit emergency opt-out for deployments whose
	// local policy requires metadata-only Activity records.
	if conversationContentCaptureEnabled() {
		userPrompt = truncateUsageContent(req.UserPrompt)
		aiResponse = truncateUsageContent(req.AIResponse)
		requestBody = truncateUsageFallbackBody(req.RequestBody)
		responseBody = truncateUsageFallbackBody(req.ResponseBody)
	}
	ev := UsageEvent{
		UsageSchemaVersion:    req.UsageSchemaVersion,
		RequestID:             requestID,
		DeviceID:              req.DeviceID,
		Hostname:              req.Hostname,
		Username:              req.Username,
		PolicyRole:            strings.TrimSpace(policyRole),
		TenantID:              rec.TenantID,
		Source:                source,
		Timestamp:             time.Now(),
		Version:               req.Version,
		Provider:              req.Provider,
		Model:                 req.Model,
		Host:                  req.Host,
		Path:                  req.Path,
		StatusCode:            req.StatusCode,
		DurationMs:            req.DurationMs,
		InputTokens:           req.InputTokens,
		OutputTokens:          req.OutputTokens,
		TotalTokens:           req.TotalTokens,
		TokenUsageEstimated:   req.TokenUsageEstimated,
		UserPrompt:            userPrompt,
		AIResponse:            aiResponse,
		RequestBody:           requestBody,
		ResponseBody:          responseBody,
		RequestBodyTruncated:  requestBody != "" && req.RequestBodyTruncated,
		ResponseBodyTruncated: responseBody != "" && req.ResponseBodyTruncated,
		Streaming:             req.Streaming,
		CaptureProtocol:       req.CaptureProtocol,
		CaptureRequestStatus:  req.CaptureRequestStatus,
		CaptureResponseStatus: req.CaptureResponseStatus,
		Verdict:               req.Verdict,
		Detection:             req.Detection,
		ContentHandling:       req.ContentHandling,
		RedactionCount:        req.RedactionCount,
		RedactionCategories:   append([]string(nil), req.RedactionCategories...),
		MatchedRules:          req.MatchedRules,
		PolicyVersion:         req.PolicyVersion,
		BundleVersion:         req.BundleVersion,
		RuleOutcomes:          req.RuleOutcomes,
		RoleBudget:            req.RoleBudget,
		ShadowAI:              req.ShadowAI,
		ShadowAIReason:        req.ShadowAIReason,
		EvidenceTrust:         usageEvidenceTrust(req.PolicyVersion),
	}
	if applicationEvidence != nil {
		ev.ApplicationPolicyVersion = applicationEvidence.PolicyVersion
		ev.ApplicationID = applicationEvidence.ApplicationID
		ev.ApplicationIntent = applicationEvidence.Intent
		ev.ApplicationDisposition = applicationEvidence.Disposition
		ev.ApplicationReason = applicationEvidence.Reason
	}

	// Commit the append-only observation first. If fleet persistence then fails,
	// an identical retry reuses the canonical audit row and can finish the fleet
	// transaction without duplicating either side.
	auditPersisted := false
	if s.rt.auditWriter != nil {
		if err := s.writeUsageAuditRecord(r.Context(), ev, rec); err != nil {
			logger := s.rt.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("usage audit persistence failed", "tenant", rec.TenantID, "request_id", ev.RequestID, "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit persistence unavailable"})
			return
		}
		auditPersisted = true
	}

	accepted, err := s.rt.fleetStore.RecordUsageAcceptedContext(r.Context(), ev)
	if err != nil {
		switch {
		case errors.Is(err, errDeviceRevoked):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "device enrollment revoked"})
		case errors.Is(err, errUsageConflict):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "request_id already used for different usage data"})
		default:
			logger := s.rt.logger
			if logger == nil {
				logger = slog.Default()
			}
			logger.Error("fleet usage persistence failed", "tenant", rec.TenantID, "request_id", ev.RequestID, "err", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "usage persistence unavailable"})
		}
		return
	}
	if accepted {
		s.rt.operationalMetrics().recordRuleOutcomes(rec.TenantID, ev.RuleOutcomes)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"request_id":      ev.RequestID,
		"audit_persisted": auditPersisted,
	})
}

func conversationContentCaptureEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("AIFW_DEMO_CAPTURE_CONTENT"))) {
	case "0", "false", "off", "disabled":
		return false
	default:
		return true
	}
}

func normalizeUsageRequestID(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return uuid.NewString(), nil
	}
	id, err := uuid.Parse(raw)
	if err != nil || id == uuid.Nil {
		return "", errors.New("invalid usage request id")
	}
	return id.String(), nil
}

func validReportedUsageVerdict(verdict string) bool {
	switch verdict {
	case "", "allow", "allow_restricted", "block", "would_block", "observe", "monitor", "error":
		return true
	default:
		return false
	}
}

func normalizeClientRoleBudgetEvidence(
	schemaVersion int,
	source, verdict string,
	statusCode int,
	policyVersion, bundleVersion, detection string,
	evidence *clientRoleBudgetEvidence,
) error {
	if evidence == nil {
		return nil
	}
	if schemaVersion != clientUsageSchemaVersion {
		return errors.New("role_budget requires usage_schema_version=2")
	}
	if source != "windows" && source != "macos" && source != "linux" {
		return errors.New("role_budget requires a desktop client source")
	}
	if verdict != "block" || policyVersion == "" || bundleVersion == "" || detection == "" {
		return errors.New("role_budget requires a blocked request with policy and reason evidence")
	}
	evidence.Role = strings.TrimSpace(evidence.Role)
	evidence.ReasonCode = strings.ToLower(strings.TrimSpace(evidence.ReasonCode))
	if evidence.Role == "" || len(evidence.Role) > 128 || containsControlRune(evidence.Role) {
		return errors.New("invalid role_budget role")
	}
	if evidence.RequestsPerMinute < 0 || evidence.RequestsPerMinute > 1_000_000 ||
		evidence.TokensPerDay < 0 || evidence.TokensPerDay > 1_000_000_000 ||
		evidence.RetryAfterSeconds < 0 || evidence.RetryAfterSeconds > 3600 {
		return errors.New("invalid role_budget limits")
	}
	switch evidence.ReasonCode {
	case "role_rate_limit_exceeded":
		if statusCode != http.StatusTooManyRequests || evidence.RequestsPerMinute == 0 || evidence.RetryAfterSeconds == 0 {
			return errors.New("invalid request-rate role_budget evidence")
		}
	case "role_token_budget_exceeded":
		if statusCode != http.StatusTooManyRequests || evidence.TokensPerDay == 0 || evidence.RetryAfterSeconds != 0 {
			return errors.New("invalid daily-token role_budget evidence")
		}
	case "role_quota_unavailable":
		if statusCode != http.StatusServiceUnavailable ||
			(evidence.RequestsPerMinute == 0 && evidence.TokensPerDay == 0) || evidence.RetryAfterSeconds != 0 {
			return errors.New("invalid unavailable role_budget evidence")
		}
	default:
		return errors.New("invalid role_budget reason_code")
	}
	return nil
}

const (
	shadowAIProviderLabel      = "Shadow AI"
	shadowAIUnregisteredReason = "unregistered_ai_application"
)

func validateShadowAIUsage(
	schemaVersion int,
	source, provider string,
	applicationID *string,
	shadowAI bool,
	reason, captureProtocol, captureRequestStatus, userPrompt string,
) error {
	if !shadowAI {
		if reason != "" || (schemaVersion == clientUsageSchemaVersion && strings.EqualFold(provider, shadowAIProviderLabel)) {
			return errors.New("shadow AI provider requires explicit classification evidence")
		}
		return nil
	}
	if schemaVersion != clientUsageSchemaVersion {
		return errors.New("shadow_ai requires usage_schema_version=2")
	}
	if source != "windows" && source != "macos" && source != "linux" {
		return errors.New("shadow_ai requires a desktop client source")
	}
	if provider != shadowAIProviderLabel || reason != shadowAIUnregisteredReason {
		return errors.New("invalid shadow_ai classification")
	}
	if applicationID != nil && strings.TrimSpace(*applicationID) != "" {
		return errors.New("shadow_ai cannot identify a registered application")
	}
	if strings.TrimSpace(userPrompt) == "" || captureRequestStatus != "parsed" {
		return errors.New("shadow_ai requires a parsed user prompt")
	}
	switch captureProtocol {
	case "openai_chat_completions", "openai_responses", "anthropic_messages",
		"gemini_generate_content", "gemini_interactions", "perplexity_sonar", "generic_web_chat":
		return nil
	default:
		return errors.New("shadow_ai requires a recognized generation protocol")
	}
}

func validateCaptureHealth(protocol, requestStatus, responseStatus string) error {
	if protocol == "" && requestStatus == "" && responseStatus == "" {
		return nil
	}
	if protocol == "" || requestStatus == "" || responseStatus == "" || len(protocol) > 64 {
		return errors.New("incomplete capture health")
	}
	for _, char := range protocol {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
			return errors.New("invalid capture protocol")
		}
	}
	if requestStatus != "parsed" && requestStatus != "missing" {
		return errors.New("invalid capture request status")
	}
	switch responseStatus {
	case "parsed", "missing", "http_error":
		return nil
	default:
		return errors.New("invalid capture response status")
	}
}

func validateUsageFallbackBodies(
	schemaVersion int,
	userPrompt, aiResponse, requestBody, responseBody string,
	requestTruncated, responseTruncated bool,
	requestStatus, responseStatus string,
) error {
	hasRequest := strings.TrimSpace(requestBody) != ""
	hasResponse := strings.TrimSpace(responseBody) != ""
	if !hasRequest && !hasResponse && !requestTruncated && !responseTruncated {
		return nil
	}
	if schemaVersion != clientUsageSchemaVersion {
		return errors.New("raw usage bodies require usage_schema_version=2")
	}
	if (requestTruncated && !hasRequest) || (responseTruncated && !hasResponse) {
		return errors.New("truncated raw usage body is missing")
	}
	if len([]rune(requestBody)) > maxUsageFallbackBodyRunes || len([]rune(responseBody)) > maxUsageFallbackBodyRunes {
		return errors.New("raw usage body is too long")
	}
	if hasRequest && (strings.TrimSpace(userPrompt) != "" || requestStatus != "missing") {
		return errors.New("request_body is only accepted when structured prompt extraction is unavailable")
	}
	if hasResponse && (strings.TrimSpace(aiResponse) != "" || (responseStatus != "missing" && responseStatus != "http_error")) {
		return errors.New("response_body is only accepted when structured response extraction is unavailable")
	}
	return nil
}

func normalizeClientUsageSource(schemaVersion int, raw string) (string, error) {
	if schemaVersion != 0 && schemaVersion != clientUsageSchemaVersion {
		return "", errors.New("unsupported usage_schema_version")
	}
	source := strings.ToLower(strings.TrimSpace(raw))
	if source == "" {
		if schemaVersion == clientUsageSchemaVersion {
			return "", errors.New("source is required for usage_schema_version=2")
		}
		return "unknown", nil
	}
	switch source {
	case "extension", "macos", "windows", "linux", "unknown":
		return source, nil
	default:
		return "", errors.New("invalid usage source")
	}
}

func normalizedStoredUsageSource(raw string) string {
	source, err := normalizeClientUsageSource(0, raw)
	if err != nil {
		return "unknown"
	}
	return source
}

func normalizeUsageRules(rules []string) ([]string, error) {
	if len(rules) > 64 {
		return nil, errors.New("too many matched_rules")
	}
	seen := make(map[string]struct{}, len(rules))
	out := make([]string, 0, len(rules))
	for _, raw := range rules {
		rule := strings.TrimSpace(raw)
		if rule == "" || len([]rune(rule)) > 128 || containsControlRune(rule) {
			return nil, errors.New("invalid matched_rules")
		}
		if _, exists := seen[rule]; exists {
			continue
		}
		seen[rule] = struct{}{}
		out = append(out, rule)
	}
	return out, nil
}

func normalizeCurrentUsageRules(rules []string) ([]string, error) {
	// The application-policy observation is separate from the maximum 64
	// managed/custom outcomes carried by the client.
	if len(rules) > maxSensorRuleIDs+1 {
		return nil, errors.New("too many matched_rules")
	}
	seen := make(map[string]struct{}, len(rules))
	out := make([]string, 0, len(rules))
	for _, raw := range rules {
		rule := strings.TrimSpace(raw)
		if rule == "" || len([]rune(rule)) > maxSensorRuleIDRunes || containsControlRune(rule) {
			return nil, errors.New("invalid matched_rules")
		}
		if _, exists := seen[rule]; exists {
			return nil, errors.New("duplicate matched_rules")
		}
		seen[rule] = struct{}{}
		out = append(out, rule)
	}
	return out, nil
}

func normalizeUsageRuleOutcomes(policyVersion string, outcomes []runtimeRuleOutcome) ([]runtimeRuleOutcome, error) {
	return normalizeUsageRuleOutcomesOrdered(policyVersion, outcomes, false)
}

func normalizeCurrentUsageRuleOutcomes(policyVersion string, outcomes []runtimeRuleOutcome) ([]runtimeRuleOutcome, error) {
	return normalizeUsageRuleOutcomesOrdered(policyVersion, outcomes, true)
}

func normalizeUsageRuleOutcomesOrdered(policyVersion string, outcomes []runtimeRuleOutcome, preserveOrder bool) ([]runtimeRuleOutcome, error) {
	if len(outcomes) == 0 {
		if policyVersion != "" && !validPolicyIdentifier(policyVersion, 128) {
			return nil, errors.New("invalid policy_version")
		}
		return nil, nil
	}
	if !validPolicyIdentifier(policyVersion, 128) || len(outcomes) > maxSensorRuleIDs {
		return nil, errors.New("valid policy_version is required for rule_outcomes")
	}
	seen := make(map[string]struct{}, len(outcomes))
	result := make([]runtimeRuleOutcome, 0, len(outcomes))
	for _, outcome := range outcomes {
		outcome.RuleID = strings.TrimSpace(outcome.RuleID)
		outcome.RuleVersion = strings.TrimSpace(outcome.RuleVersion)
		if !validPolicyIdentifier(outcome.RuleID, maxSensorRuleIDRunes) ||
			!validPolicyIdentifier(outcome.RuleVersion, 128) ||
			!validRuleAction(outcome.ConfiguredAction) || !validRuleAction(outcome.EffectiveAction) ||
			outcome.Outcome != string(outcome.EffectiveAction) {
			return nil, errors.New("invalid rule_outcomes")
		}
		if _, duplicate := seen[outcome.RuleID]; duplicate {
			return nil, errors.New("duplicate rule_outcomes")
		}
		seen[outcome.RuleID] = struct{}{}
		result = append(result, outcome)
	}
	if !preserveOrder {
		sort.Slice(result, func(i, j int) bool { return result[i].RuleID < result[j].RuleID })
	}
	return result, nil
}

func validateCurrentUsageRuleIdentity(matchedRules []string, outcomes []runtimeRuleOutcome) error {
	ruleIDs := make([]string, 0, len(matchedRules))
	for _, ruleID := range matchedRules {
		if ruleID != applicationPolicyMatchedRuleID {
			ruleIDs = append(ruleIDs, ruleID)
		}
	}
	if len(ruleIDs) != len(outcomes) {
		return errors.New("matched_rules and rule_outcomes must identify the same managed/custom rules")
	}
	for index, outcome := range outcomes {
		if ruleIDs[index] != outcome.RuleID {
			return errors.New("matched_rules and rule_outcomes must use the same order")
		}
	}
	return nil
}

func usageApplicationFieldsPresent(
	policyVersion, applicationID *string,
	intent *applicationpolicy.Intent,
	disposition *applicationpolicy.Disposition,
	reason *string,
) bool {
	return policyVersion != nil || applicationID != nil || intent != nil || disposition != nil || reason != nil
}

func normalizeUsageApplicationEvidence(
	policyVersion string,
	matchedRules []string,
	applicationPolicyVersion, applicationID *string,
	intent *applicationpolicy.Intent,
	disposition *applicationpolicy.Disposition,
	reason *string,
) (*clientUsageApplicationEvidence, error) {
	hasMarker := false
	for _, ruleID := range matchedRules {
		if ruleID == applicationPolicyMatchedRuleID {
			hasMarker = true
			break
		}
	}
	hasFields := usageApplicationFieldsPresent(applicationPolicyVersion, applicationID, intent, disposition, reason)
	if !hasFields {
		if hasMarker {
			return nil, errors.New("application-policy matched rule requires complete application evidence")
		}
		return nil, nil
	}
	if applicationPolicyVersion == nil || applicationID == nil || intent == nil || disposition == nil || reason == nil {
		return nil, errors.New("application observation requires complete application evidence")
	}
	if policyVersion == "" {
		return nil, errors.New("application evidence requires policy_version")
	}
	evidence := &clientUsageApplicationEvidence{
		PolicyVersion: strings.TrimSpace(*applicationPolicyVersion),
		ApplicationID: strings.TrimSpace(*applicationID),
		Intent:        *intent,
		Disposition:   *disposition,
		Reason:        strings.TrimSpace(*reason),
	}
	if evidence.PolicyVersion == "" || len(evidence.PolicyVersion) > 128 || containsControlRune(evidence.PolicyVersion) ||
		(evidence.ApplicationID != "" && !validPolicyIdentifier(evidence.ApplicationID, 128)) ||
		!applicationpolicy.ValidIntent(evidence.Intent) ||
		(evidence.Disposition != applicationpolicy.DispositionAllow &&
			evidence.Disposition != applicationpolicy.DispositionBlock &&
			evidence.Disposition != applicationpolicy.DispositionMonitor) ||
		!validUsageApplicationReason(evidence.Reason) {
		return nil, errors.New("invalid application policy evidence")
	}
	if hasMarker && evidence.Disposition == applicationpolicy.DispositionAllow {
		return nil, errors.New("allowed application evidence must not use an application-policy matched rule")
	}
	if !hasMarker && evidence.Disposition != applicationpolicy.DispositionAllow {
		return nil, errors.New("non-allow application evidence requires an application-policy matched rule")
	}
	return evidence, nil
}

func validUsageApplicationReason(reason string) bool {
	switch reason {
	case "application_allowlisted", "application_not_denylisted",
		"application_not_allowlisted", "application_denylisted", "application_monitor_only":
		return true
	default:
		return false
	}
}

func usageEvidenceTrust(policyVersion string) string {
	if policyVersion == "" {
		return ""
	}
	return verifiedPolicyEvidenceTrust
}

func validClientBundleVersion(version string) bool {
	surface, valid := evidenceSurfaceForBundleVersion(version)
	return valid && surface == evidenceSurfacePB
}

func evidenceSurfaceForBundleVersion(version string) (string, bool) {
	if len(version) != 35 || version[2] != '_' {
		return "", false
	}
	surface := version[:2]
	if surface != evidenceSurfacePB && surface != evidenceSurfaceSB {
		return "", false
	}
	for _, r := range version[3:] {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", false
		}
	}
	return surface, true
}

func (s *demoServer) verifyUsagePolicyEvidence(ctx context.Context, tenantID, version string, outcomes []runtimeRuleOutcome) error {
	return s.verifyUsagePolicyEvidenceContract(ctx, tenantID, version, outcomes, false)
}

func (s *demoServer) verifyCurrentUsagePolicyEvidence(ctx context.Context, tenantID, version string, outcomes []runtimeRuleOutcome) error {
	return s.verifyUsagePolicyEvidenceContract(ctx, tenantID, version, outcomes, true)
}

type usageRulePrecedence struct {
	priority        int
	effectiveAction ruleAction
	ruleID          string
}

func usageRulePrecedes(left, right usageRulePrecedence) bool {
	if left.priority != right.priority {
		return left.priority < right.priority
	}
	leftBlocks := left.effectiveAction == ruleActionBlock
	rightBlocks := right.effectiveAction == ruleActionBlock
	if leftBlocks != rightBlocks {
		return leftBlocks
	}
	return left.ruleID < right.ruleID
}

func (s *demoServer) verifyUsagePolicyEvidenceContract(
	ctx context.Context,
	tenantID, version string,
	outcomes []runtimeRuleOutcome,
	requireSignedOrder bool,
) error {
	parts := strings.Split(version, "_")
	if len(parts) != 3 || parts[0] != "pv" || len(parts[2]) != 16 {
		return errors.New("invalid policy version")
	}
	revision, ok := parsePositiveInt(parts[1])
	if !ok {
		return errors.New("invalid policy revision")
	}
	snapshot, _, err := s.rt.policyStore.Version(ctx, tenantID, int64(revision))
	if err != nil || snapshot.Version != version {
		return errors.New("unknown policy version")
	}
	managedPackVersion := builtin.MustLoad().Version
	var previous usageRulePrecedence
	hasPrevious := false
	for _, outcome := range outcomes {
		var precedence usageRulePrecedence
		severity, failClosed, managed := managedRuleDefinition(outcome.RuleID)
		if managed {
			configured := managedRuleDefaultAction(severity, failClosed)
			status := ruleStatusActive
			priority := rules.DefaultPriority(severity)
			if control, exists := snapshot.Document.ManagedRules[outcome.RuleID]; exists {
				configured, status = control.ConfiguredAction, control.Status
				if control.Priority > 0 {
					priority = control.Priority
				}
			}
			// failClosed seeds the managed pack's default action; it does not
			// lock evidence to that default after an explicit tenant publication.
			effective, overridden := effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, false)
			if status != ruleStatusActive || outcome.RuleVersion != managedPackVersion ||
				outcome.ConfiguredAction != configured || outcome.EffectiveAction != effective || outcome.OverrideApplied != overridden {
				return errors.New("managed rule evidence mismatch")
			}
			precedence = usageRulePrecedence{priority: priority, effectiveAction: effective, ruleID: outcome.RuleID}
		} else {
			var matched *tenantRule
			for i := range snapshot.Document.Rules {
				if snapshot.Document.Rules[i].ID == outcome.RuleID {
					matched = &snapshot.Document.Rules[i]
					break
				}
			}
			if matched == nil || matched.Status != ruleStatusActive || outcome.RuleVersion != fmt.Sprintf("%d", matched.Version) {
				return errors.New("custom rule evidence mismatch")
			}
			effective, overridden := effectiveRuleAction(matched.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
			if outcome.ConfiguredAction != matched.ConfiguredAction || outcome.EffectiveAction != effective || outcome.OverrideApplied != overridden {
				return errors.New("custom rule action mismatch")
			}
			priority := ruleDefaultPriority(matched.Severity)
			if matched.Priority > 0 {
				priority = matched.Priority
			}
			precedence = usageRulePrecedence{priority: priority, effectiveAction: effective, ruleID: outcome.RuleID}
		}
		if requireSignedOrder && hasPrevious && usageRulePrecedes(precedence, previous) {
			return errors.New("rule evidence is not in signed precedence order")
		}
		previous = precedence
		hasPrevious = true
	}
	return nil
}

func (s *demoServer) verifyUsageApplicationEvidence(
	ctx context.Context,
	tenantID, policyVersion, host string,
	evidence *clientUsageApplicationEvidence,
) error {
	parts := strings.Split(policyVersion, "_")
	if len(parts) != 3 || parts[0] != "pv" {
		return errors.New("invalid application policy revision")
	}
	revision, ok := parsePositiveInt(parts[1])
	if !ok {
		return errors.New("invalid application policy revision")
	}
	snapshot, _, err := s.rt.policyStore.Version(ctx, tenantID, int64(revision))
	if err != nil || snapshot.Version != policyVersion {
		return errors.New("unknown application policy version")
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return err
	}
	applications, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		return err
	}
	applicationBytes, err := json.Marshal(applications.Services)
	if err != nil {
		return err
	}
	applicationHash := sha256.Sum256(applicationBytes)
	applications.Version = snapshot.Version + ".apps_" + hex.EncodeToString(applicationHash[:6])
	decision, err := applicationpolicy.Evaluate(applications, host)
	if err != nil {
		return errors.New("application decision unavailable")
	}
	if decision.Disposition != applicationpolicy.DispositionAllow && evidence == nil {
		return errors.New("application decision evidence is missing")
	}
	if evidence == nil {
		return nil
	}
	if applications.Version != evidence.PolicyVersion || decision.ServiceID != evidence.ApplicationID ||
		decision.Intent != evidence.Intent || decision.Disposition != evidence.Disposition || decision.ReasonCode != evidence.Reason {
		return errors.New("application decision mismatch")
	}
	return nil
}

func containsControlRune(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func truncateUsageContent(value string) string {
	runes := []rune(value)
	if len(runes) <= maxUsageContentRunes {
		return value
	}
	return string(runes[:maxUsageContentRunes])
}

func truncateUsageFallbackBody(value string) string {
	runes := []rune(value)
	if len(runes) <= maxUsageFallbackBodyRunes {
		return value
	}
	return string(runes[:maxUsageFallbackBodyRunes])
}

// writeUsageAuditRecord bridges client usage events into the audit store so
// the dashboard works for provisioned tenants (stats, decisions, etc.).
func (s *demoServer) writeUsageAuditRecord(ctx context.Context, ev UsageEvent, rec *OrgRecord) error {
	// Client verdict/detection fields are useful telemetry but are not trusted
	// enforcement evidence. Store the bridge record as an observation so a
	// modified client cannot fabricate blocks or compliance satisfaction.
	const (
		verdict    = "observe"
		reasonCode = "client_telemetry_unverified"
	)
	identHMAC := demoAuditPseudonym(s.rt.auditHMACKey, rec.TenantID, "identity", ev.DeviceID)
	if len(identHMAC) == 0 {
		return errors.New("usage audit pseudonym key unavailable")
	}

	model := ev.Model
	if model == "" {
		model = ev.Provider
	}

	ar := &audit.Record{
		ID:                    uuid.NewSHA1(uuid.NameSpaceURL, []byte("aifw://client-usage/"+rec.TenantID+"/"+ev.RequestID)).String(),
		Ts:                    ev.Timestamp,
		Tenant:                rec.TenantID,
		IdentityHMAC:          identHMAC,
		AuthMethod:            "client_token",
		SessionID:             ev.RequestID,
		Role:                  "device",
		PolicyVersion:         usageAuditPolicyVersion(ev.PolicyVersion),
		CatalogVersion:        "client",
		Model:                 model,
		ToolsRequested:        []string{},
		ToolsStripped:         []string{},
		ToolCallsEmitted:      []audit.ToolCallEntry{},
		DetectionVerdict:      "unverified",
		DetectionRulesMatched: []string{},
		Verdict:               verdict,
		VerdictSource:         "client_unverified",
		VerdictReasonCode:     reasonCode,
		LatencyMs:             int(ev.DurationMs),
	}
	enqueueCtx, cancel := context.WithTimeout(ctx, clientUsageAuditTimeout)
	defer cancel()
	if err := s.rt.auditWriter.EnqueueDurable(enqueueCtx, ar); err != nil {
		return fmt.Errorf("persist client usage audit: %w", err)
	}
	return nil
}

func usageAuditPolicyVersion(version string) string {
	if version == "" {
		return "client"
	}
	return version
}

// handleAdminDevices lists active devices or revokes one tenant-scoped device.
// GET /api/admin/devices?tenant_id=...
// DELETE /api/admin/devices?tenant_id=...&device_id=...
func (s *demoServer) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
		deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
		if tenantID == "" || !validDeviceID.MatchString(deviceID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id and valid device_id are required"})
			return
		}
		if !controlplane.AuthorizeTenant(r.Context(), tenantID) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
			return
		}
		revoked, err := s.revokeClientDevice(r.Context(), tenantID, deviceID)
		if err != nil {
			s.rt.logger.Error("revoke client device", "tenant", tenantID, "device_id", deviceID, "err", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to revoke device"})
			return
		}
		if !revoked {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tenant_id": tenantID, "device_id": deviceID})
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id is required"})
		return
	}
	if !controlplane.AuthorizeTenant(r.Context(), tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	if s.rt.fleetStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "fleet persistence unavailable"})
		return
	}
	devices, err := s.rt.fleetStore.DevicesContext(r.Context(), tenantID)
	if err != nil {
		logger := s.rt.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("list fleet devices", "tenant", tenantID, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "fleet persistence unavailable"})
		return
	}
	if devices == nil {
		devices = []FleetDevice{}
	}
	writeJSON(w, 200, map[string]any{
		"devices": devices,
		"total":   len(devices),
	})
}

// handleAdminActivity returns recent AI usage events with optional filtering.
// GET /api/admin/activity?tenant_id=...&limit=50&provider=...&model=...&user=...&status=...
func (s *demoServer) handleAdminActivity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id is required"})
		return
	}
	if !controlplane.AuthorizeTenant(r.Context(), tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	if s.rt.fleetStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "activity buffer unavailable"})
		return
	}
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		n, ok := parsePositiveInt(l)
		if !ok || n > 500 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 500"})
			return
		}
		limit = n
	}
	offset := 0
	if o := r.URL.Query().Get("offset"); o != "" {
		n, ok := parseNonNegativeInt(o)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
			return
		}
		offset = n
	}

	filterProvider := strings.TrimSpace(r.URL.Query().Get("provider"))
	filterModel := strings.TrimSpace(r.URL.Query().Get("model"))
	filterUser := strings.TrimSpace(r.URL.Query().Get("user"))
	filterSource := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("source")))
	filterStatus := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("status")))   // "ok" or "error"
	filterVerdict := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("verdict"))) // "allow", "block", etc.
	filterRuleOutcome := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("rule_outcome")))
	filterSearch := strings.TrimSpace(r.URL.Query().Get("search"))
	if len(filterProvider) > 64 || len(filterModel) > 128 || len(filterUser) > 320 || len(filterSource) > 16 || len(filterSearch) > 256 ||
		containsControlRune(filterProvider+filterModel+filterUser+filterSource+filterSearch) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid activity filter"})
		return
	}
	if filterSource != "" {
		if _, err := normalizeClientUsageSource(0, filterSource); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid source filter"})
			return
		}
	}
	if filterStatus != "" && filterStatus != "ok" && filterStatus != "error" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status must be ok or error"})
		return
	}
	if !validReportedUsageVerdict(filterVerdict) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid verdict filter"})
		return
	}
	if filterRuleOutcome != "" && filterRuleOutcome != "monitor" && filterRuleOutcome != "block" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rule_outcome must be monitor or block"})
		return
	}

	allEvents, err := s.rt.fleetStore.RecentActivityContext(r.Context(), tenantID, maxFleetEvents)
	if err != nil {
		logger := s.rt.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("list fleet activity", "tenant", tenantID, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "activity persistence unavailable"})
		return
	}
	events, matchedTotal := filterRecentActivity(allEvents, limit, offset, filterProvider, filterModel, filterUser, filterSource, filterStatus, filterVerdict, filterRuleOutcome, filterSearch)
	if events == nil {
		events = []UsageEvent{}
	}

	// Collect unique values for filter dropdowns.
	providers := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Provider })
	models := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Model })
	users := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Username })
	sources := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Source })
	verdicts := uniqueStrings(allEvents, func(e UsageEvent) string { return e.Verdict })
	ruleOutcomes := []string{"monitor", "block"}
	totalUnfiltered := len(allEvents)
	historyScope := "current_gateway_process"
	if s.rt.fleetStore.db != nil {
		historyScope = "durable_tenant_history"
	}

	writeJSON(w, 200, map[string]any{
		"events":        events,
		"total":         len(events),
		"matched_total": matchedTotal,
		"all_total":     totalUnfiltered,
		"history_scope": historyScope,
		"buffer_limit":  maxFleetEvents,
		"filters": map[string]any{
			"providers":     providers,
			"models":        models,
			"users":         users,
			"sources":       sources,
			"verdicts":      verdicts,
			"rule_outcomes": ruleOutcomes,
		},
	})
}

func uniqueStrings(events []UsageEvent, extract func(UsageEvent) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, ev := range events {
		v := extract(ev)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// PUT /api/admin/device-role — assign an enforcement role to a device.
func (s *demoServer) handleAdminDeviceRole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		DeviceID string `json:"device_id"`
		TenantID string `json:"tenant_id"`
		Role     string `json:"role"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body must contain one json object"})
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.Role = strings.TrimSpace(req.Role)
	if !validDeviceID.MatchString(req.DeviceID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid device_id required"})
		return
	}
	if req.TenantID == "" {
		writeJSON(w, 400, map[string]string{"error": "tenant_id required"})
		return
	}
	if !controlplane.AuthorizeTenant(r.Context(), req.TenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	if len([]rune(req.Role)) > 128 || containsControlRune(req.Role) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid role"})
		return
	}
	if req.Role != "" {
		rm := s.rt.roleMgr
		if rm == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy persistence unavailable"})
			return
		}
		rm.mu.RLock()
		roles := rm.getRolesForTenant(req.TenantID)
		roleExists := false
		for i := range roles {
			if roles[i].Name == req.Role {
				roleExists = true
				break
			}
		}
		rm.mu.RUnlock()
		if !roleExists {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role does not exist for tenant"})
			return
		}
	}
	if s.rt.fleetStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "fleet persistence unavailable"})
		return
	}
	updated, err := s.rt.fleetStore.SetDeviceRoleContext(r.Context(), req.TenantID, req.DeviceID, req.Role)
	if err != nil {
		logger := s.rt.logger
		if logger == nil {
			logger = slog.Default()
		}
		logger.Error("set fleet device role", "tenant", req.TenantID, "device_id", req.DeviceID, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "fleet persistence unavailable"})
		return
	}
	if !updated {
		writeJSON(w, 404, map[string]string{"error": "device not found"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "device_id": req.DeviceID, "role": req.Role})
}

func parsePositiveInt(s string) (int, bool) {
	n, ok := parseNonNegativeInt(s)
	return n, ok && n > 0
}

func parseNonNegativeInt(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		if n > (int(^uint(0)>>1)-int(c-'0'))/10 {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// MonitoredTool represents an AI tool/domain visible in a tenant inventory.
type MonitoredTool struct {
	ID              string    `json:"id"`
	Domain          string    `json:"domain"`
	Name            string    `json:"name"`
	Category        string    `json:"category"` // "sanctioned", "unsanctioned", "blocked"
	DefaultCategory string    `json:"default_category"`
	AddedBy         string    `json:"added_by,omitempty"`
	AddedAt         time.Time `json:"added_at"`
	TenantID        string    `json:"tenant_id"`
	IsBuiltin       bool      `json:"is_builtin"`
	IsOverridden    bool      `json:"is_overridden"`
}

// MonitoredToolUpdate is a partial update. Nil fields retain their current
// values, while present fields are normalized using the same rules as Add.
type MonitoredToolUpdate struct {
	Domain   *string `json:"domain,omitempty"`
	Name     *string `json:"name,omitempty"`
	Category *string `json:"category,omitempty"`
}

// builtinTools are the default AI services we monitor out of the box.
var builtinTools = []MonitoredTool{
	{ID: "chatgpt", Domain: "chatgpt.com", Name: "ChatGPT", Category: "sanctioned", IsBuiltin: true},
	{ID: "claude", Domain: "claude.ai", Name: "Claude", Category: "sanctioned", IsBuiltin: true},
	{ID: "gemini", Domain: "gemini.google.com", Name: "Gemini", Category: "sanctioned", IsBuiltin: true},
	{ID: "copilot", Domain: "copilot.microsoft.com", Name: "Microsoft Copilot", Category: "sanctioned", IsBuiltin: true},
	{ID: "perplexity", Domain: "perplexity.ai", Name: "Perplexity", Category: "sanctioned", IsBuiltin: true},
	{ID: "deepseek", Domain: "chat.deepseek.com", Name: "DeepSeek", Category: "unsanctioned", IsBuiltin: true},
	{ID: "grok", Domain: "grok.com", Name: "Grok", Category: "sanctioned", IsBuiltin: true},
	{ID: "groq", Domain: "groq.com", Name: "Groq", Category: "sanctioned", IsBuiltin: true},
	{ID: "mistral", Domain: "chat.mistral.ai", Name: "Mistral", Category: "sanctioned", IsBuiltin: true},
	{ID: "poe", Domain: "poe.com", Name: "Poe", Category: "unsanctioned", IsBuiltin: true},
	{ID: "you", Domain: "you.com", Name: "You.com", Category: "unsanctioned", IsBuiltin: true},
	{ID: "aistudio", Domain: "aistudio.google.com", Name: "AI Studio", Category: "sanctioned", IsBuiltin: true},
	{ID: "cohere", Domain: "dashboard.cohere.com", Name: "Cohere", Category: "sanctioned", IsBuiltin: true},
	{ID: "openrouter", Domain: "openrouter.ai", Name: "OpenRouter", Category: "unsanctioned", IsBuiltin: true},
	{ID: "kimi", Domain: "kimi.com", Name: "Kimi", Category: "unsanctioned", IsBuiltin: true},
}

var (
	errInvalidMonitoredTool          = errors.New("invalid monitored tool")
	errToolDomainExists              = errors.New("monitored tool domain already exists")
	errBuiltinToolImmutable          = errors.New("built-in tool name and domain are immutable")
	errApplicationReferencedByPolicy = errors.New("application identity is referenced by policy history")
	errPolicyReferenceUnavailable    = errors.New("policy reference check unavailable")
	errPolicyCatalogStoreMismatch    = errors.New("policy and application catalogs do not share a database")
)

// ToolsStore manages tenant-scoped monitored AI tools. Built-in identity is
// code-defined, while tenants may override built-in categories.
type ToolsStore struct {
	db *sql.DB // nil = in-memory mode

	mu        sync.RWMutex
	tools     map[string][]MonitoredTool // tenantID → custom tools
	overrides map[string]map[string]string
}

func NewToolsStore() *ToolsStore {
	return &ToolsStore{
		tools:     make(map[string][]MonitoredTool),
		overrides: make(map[string]map[string]string),
	}
}

func NewPGToolsStore(db *sql.DB) *ToolsStore {
	return &ToolsStore{
		db:        db,
		tools:     make(map[string][]MonitoredTool),
		overrides: make(map[string]map[string]string),
	}
}

func (ts *ToolsStore) List(ctx context.Context, tenantID string) ([]MonitoredTool, error) {
	tenantID, err := normalizeToolTenant(tenantID)
	if err != nil {
		return nil, err
	}
	var custom []MonitoredTool
	var overrides map[string]string
	if ts.db != nil {
		custom, err = ts.listPG(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		overrides, err = ts.listBuiltinOverridesPG(ctx, tenantID)
		if err != nil {
			return nil, err
		}
	} else {
		ts.mu.RLock()
		custom = append([]MonitoredTool(nil), ts.tools[tenantID]...)
		overrides = cloneToolOverrides(ts.overrides[tenantID])
		ts.mu.RUnlock()
	}

	out := make([]MonitoredTool, 0, len(builtinTools)+len(custom))
	for _, builtin := range builtinTools {
		if builtinToolShadowedByCustomDomain(builtin, custom) {
			// Built-in catalogs can grow after a tenant has already registered the
			// same service. Preserve that tenant-owned identity because immutable
			// policy history and active rules may reference its stable ID. New
			// writes still reject built-in collisions, so this is an upgrade-only
			// compatibility path rather than permission to create duplicates.
			continue
		}
		tool := materializeBuiltinTool(builtin, tenantID, overrides[builtin.ID])
		out = append(out, tool)
	}
	out = append(out, custom...)
	return out, nil
}

func (ts *ToolsStore) listPG(ctx context.Context, tenantID string) ([]MonitoredTool, error) {
	rows, err := ts.db.QueryContext(ctx, `SELECT id, domain, name, category, added_by, added_at
		FROM demo.monitored_tools WHERE tenant_id = $1 ORDER BY added_at, id`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list monitored tools: %w", err)
	}
	defer rows.Close()
	var custom []MonitoredTool
	for rows.Next() {
		var tool MonitoredTool
		if err := rows.Scan(&tool.ID, &tool.Domain, &tool.Name, &tool.Category, &tool.AddedBy, &tool.AddedAt); err != nil {
			return nil, fmt.Errorf("scan monitored tool: %w", err)
		}
		tool.TenantID = tenantID
		custom = append(custom, tool)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list monitored tools rows: %w", err)
	}
	return custom, nil
}

func (ts *ToolsStore) listBuiltinOverridesPG(ctx context.Context, tenantID string) (map[string]string, error) {
	rows, err := ts.db.QueryContext(ctx, `SELECT tool_id, category
		FROM demo.monitored_tool_overrides WHERE tenant_id = $1`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list monitored tool overrides: %w", err)
	}
	defer rows.Close()
	overrides := make(map[string]string)
	for rows.Next() {
		var toolID, category string
		if err := rows.Scan(&toolID, &category); err != nil {
			return nil, fmt.Errorf("scan monitored tool override: %w", err)
		}
		overrides[toolID] = category
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list monitored tool override rows: %w", err)
	}
	return overrides, nil
}

func (ts *ToolsStore) Add(ctx context.Context, tenantID string, tool MonitoredTool) (MonitoredTool, error) {
	var err error
	tenantID, err = normalizeToolTenant(tenantID)
	if err != nil {
		return MonitoredTool{}, err
	}
	tool, err = normalizeMonitoredTool(tool)
	if err != nil {
		return MonitoredTool{}, err
	}
	if isBuiltinToolDomain(tool.Domain) {
		return MonitoredTool{}, fmt.Errorf("%w: %s", errToolDomainExists, tool.Domain)
	}
	tool.ID = uuid.NewString()
	tool.TenantID = tenantID
	tool.AddedAt = time.Now().UTC()
	tool.IsBuiltin = false

	if ts.db != nil {
		err := ts.db.QueryRowContext(ctx, `INSERT INTO demo.monitored_tools
			(tenant_id, id, domain, name, category, added_by, added_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, domain) DO NOTHING
			RETURNING added_at`,
			tool.TenantID, tool.ID, tool.Domain, tool.Name, tool.Category, tool.AddedBy, tool.AddedAt).
			Scan(&tool.AddedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return MonitoredTool{}, fmt.Errorf("%w: %s", errToolDomainExists, tool.Domain)
		}
		if err != nil {
			return MonitoredTool{}, fmt.Errorf("add monitored tool: %w", err)
		}
		return tool, nil
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	for _, existing := range ts.tools[tenantID] {
		if existing.Domain == tool.Domain {
			return MonitoredTool{}, fmt.Errorf("%w: %s", errToolDomainExists, tool.Domain)
		}
	}
	ts.tools[tenantID] = append(ts.tools[tenantID], tool)
	return tool, nil
}

// Update applies a partial edit and returns the resulting tenant view. Custom
// records may change domain, name, and category. Built-ins accept category
// overrides only; their canonical name and domain never enter tenant storage.
func (ts *ToolsStore) Update(ctx context.Context, tenantID, toolID string, update MonitoredToolUpdate) (MonitoredTool, bool, error) {
	var err error
	tenantID, err = normalizeToolTenant(tenantID)
	if err != nil {
		return MonitoredTool{}, false, err
	}
	toolID, err = normalizeToolID(toolID)
	if err != nil {
		return MonitoredTool{}, false, err
	}
	if update.Domain == nil && update.Name == nil && update.Category == nil {
		return MonitoredTool{}, false, fmt.Errorf("%w: at least one update field is required", errInvalidMonitoredTool)
	}
	if builtin, ok := builtinToolByID(toolID); ok {
		return ts.updateBuiltin(ctx, tenantID, builtin, update)
	}
	return ts.updateCustom(ctx, tenantID, toolID, update)
}

// UpdateWithPolicyGuard makes a custom domain change atomic with the immutable
// policy-history reference check. Name/category edits and built-in category
// overrides cannot change identity and retain the ordinary update path.
func (ts *ToolsStore) UpdateWithPolicyGuard(ctx context.Context, policies *PolicyLifecycleStore, tenantID, toolID string, update MonitoredToolUpdate) (MonitoredTool, bool, error) {
	if policies == nil || update.Domain == nil {
		return ts.Update(ctx, tenantID, toolID, update)
	}
	var err error
	tenantID, err = normalizeToolTenant(tenantID)
	if err != nil {
		return MonitoredTool{}, false, err
	}
	toolID, err = normalizeToolID(toolID)
	if err != nil {
		return MonitoredTool{}, false, err
	}
	if _, builtin := builtinToolByID(toolID); builtin {
		return ts.Update(ctx, tenantID, toolID, update)
	}
	if ts.db != policies.db {
		return MonitoredTool{}, false, errPolicyCatalogStoreMismatch
	}

	var result MonitoredTool
	var updated bool
	var operationErr error
	err = policies.withSemanticMutation(ctx, tenantID, func(ctx context.Context, normalizedTenant string, tx *sql.Tx) error {
		guard := func(current, candidate MonitoredTool) error {
			if current.Domain == candidate.Domain {
				return nil
			}
			var referenced bool
			var refErr error
			if tx != nil {
				referenced, refErr = applicationReferencedPG(ctx, tx, normalizedTenant, toolID)
			} else {
				policies.mu.Lock()
				_, refErr = policies.ensureMemoryLocked(normalizedTenant)
				if refErr == nil {
					referenced = policies.applicationReferencedMemoryLocked(normalizedTenant, toolID)
				}
				policies.mu.Unlock()
			}
			if refErr != nil {
				return fmt.Errorf("%w: %v", errPolicyReferenceUnavailable, refErr)
			}
			if referenced {
				return errApplicationReferencedByPolicy
			}
			return nil
		}
		if tx != nil {
			result, updated, operationErr = ts.updateCustomPGTx(ctx, tx, normalizedTenant, toolID, update, guard)
		} else {
			result, updated, operationErr = ts.updateCustomMemory(normalizedTenant, toolID, update, guard)
		}
		return operationErr
	})
	if err != nil && operationErr == nil && !errors.Is(err, errInvalidPolicyMutation) {
		err = fmt.Errorf("%w: %v", errPolicyReferenceUnavailable, err)
	}
	return result, updated, err
}

type monitoredToolIdentityGuard func(current, candidate MonitoredTool) error

func (ts *ToolsStore) updateCustom(ctx context.Context, tenantID, toolID string, update MonitoredToolUpdate) (MonitoredTool, bool, error) {
	if ts.db != nil {
		return ts.updateCustomPG(ctx, tenantID, toolID, update)
	}
	return ts.updateCustomMemory(tenantID, toolID, update, nil)
}

func (ts *ToolsStore) updateCustomMemory(tenantID, toolID string, update MonitoredToolUpdate, guard monitoredToolIdentityGuard) (MonitoredTool, bool, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	list := ts.tools[tenantID]
	for i, current := range list {
		if current.ID != toolID {
			continue
		}
		updated, err := applyMonitoredToolUpdate(current, update)
		if err != nil {
			return MonitoredTool{}, false, err
		}
		if guard != nil {
			if err := guard(current, updated); err != nil {
				return MonitoredTool{}, false, err
			}
		}
		if isBuiltinToolDomain(updated.Domain) {
			return MonitoredTool{}, false, fmt.Errorf("%w: %s", errToolDomainExists, updated.Domain)
		}
		for _, other := range list {
			if other.ID != toolID && other.Domain == updated.Domain {
				return MonitoredTool{}, false, fmt.Errorf("%w: %s", errToolDomainExists, updated.Domain)
			}
		}
		ts.tools[tenantID][i] = updated
		return updated, true, nil
	}
	return MonitoredTool{}, false, nil
}

func (ts *ToolsStore) updateCustomPG(ctx context.Context, tenantID, toolID string, update MonitoredToolUpdate) (MonitoredTool, bool, error) {
	tx, err := ts.db.BeginTx(ctx, nil)
	if err != nil {
		return MonitoredTool{}, false, fmt.Errorf("begin monitored tool update: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	updated, found, err := ts.updateCustomPGTx(ctx, tx, tenantID, toolID, update, nil)
	if err != nil || !found {
		return updated, found, err
	}
	if err := tx.Commit(); err != nil {
		return MonitoredTool{}, false, fmt.Errorf("commit monitored tool update: %w", err)
	}
	return updated, true, nil
}

func (ts *ToolsStore) updateCustomPGTx(ctx context.Context, tx *sql.Tx, tenantID, toolID string, update MonitoredToolUpdate, guard monitoredToolIdentityGuard) (MonitoredTool, bool, error) {
	current := MonitoredTool{ID: toolID, TenantID: tenantID}
	err := tx.QueryRowContext(ctx, `SELECT domain, name, category, added_by, added_at
		FROM demo.monitored_tools WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, toolID).
		Scan(&current.Domain, &current.Name, &current.Category, &current.AddedBy, &current.AddedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return MonitoredTool{}, false, nil
	}
	if err != nil {
		return MonitoredTool{}, false, fmt.Errorf("load monitored tool for update: %w", err)
	}
	updated, err := applyMonitoredToolUpdate(current, update)
	if err != nil {
		return MonitoredTool{}, false, err
	}
	if guard != nil {
		if err := guard(current, updated); err != nil {
			return MonitoredTool{}, false, err
		}
	}
	if isBuiltinToolDomain(updated.Domain) {
		return MonitoredTool{}, false, fmt.Errorf("%w: %s", errToolDomainExists, updated.Domain)
	}
	err = tx.QueryRowContext(ctx, `UPDATE demo.monitored_tools
		SET domain = $1, name = $2, category = $3
		WHERE tenant_id = $4 AND id = $5
		RETURNING domain, name, category, added_by, added_at`,
		updated.Domain, updated.Name, updated.Category, tenantID, toolID).
		Scan(&updated.Domain, &updated.Name, &updated.Category, &updated.AddedBy, &updated.AddedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return MonitoredTool{}, false, fmt.Errorf("%w: %s", errToolDomainExists, updated.Domain)
		}
		return MonitoredTool{}, false, fmt.Errorf("update monitored tool: %w", err)
	}
	return updated, true, nil
}

func (ts *ToolsStore) updateBuiltin(ctx context.Context, tenantID string, builtin MonitoredTool, update MonitoredToolUpdate) (MonitoredTool, bool, error) {
	if update.Domain != nil {
		domain, err := normalizeToolDomain(*update.Domain)
		if err != nil {
			return MonitoredTool{}, false, err
		}
		if domain != builtin.Domain {
			return MonitoredTool{}, false, errBuiltinToolImmutable
		}
	}
	if update.Name != nil {
		name, err := normalizeToolName(*update.Name, builtin.Domain)
		if err != nil {
			return MonitoredTool{}, false, err
		}
		if name != builtin.Name {
			return MonitoredTool{}, false, errBuiltinToolImmutable
		}
	}

	if ts.db != nil {
		return ts.updateBuiltinPG(ctx, tenantID, builtin, update.Category)
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()
	category := ts.overrides[tenantID][builtin.ID]
	if update.Category != nil {
		var err error
		category, err = normalizeToolCategory(*update.Category)
		if err != nil {
			return MonitoredTool{}, false, err
		}
		if category == builtin.Category {
			delete(ts.overrides[tenantID], builtin.ID)
			category = ""
		} else {
			if ts.overrides[tenantID] == nil {
				ts.overrides[tenantID] = make(map[string]string)
			}
			ts.overrides[tenantID][builtin.ID] = category
		}
	}
	return materializeBuiltinTool(builtin, tenantID, category), true, nil
}

func (ts *ToolsStore) updateBuiltinPG(ctx context.Context, tenantID string, builtin MonitoredTool, categoryUpdate *string) (MonitoredTool, bool, error) {
	category := ""
	if categoryUpdate == nil {
		err := ts.db.QueryRowContext(ctx, `SELECT category FROM demo.monitored_tool_overrides
			WHERE tenant_id = $1 AND tool_id = $2`, tenantID, builtin.ID).Scan(&category)
		if errors.Is(err, sql.ErrNoRows) {
			return materializeBuiltinTool(builtin, tenantID, ""), true, nil
		}
		if err != nil {
			return MonitoredTool{}, false, fmt.Errorf("load monitored tool override: %w", err)
		}
		return materializeBuiltinTool(builtin, tenantID, category), true, nil
	}

	var err error
	category, err = normalizeToolCategory(*categoryUpdate)
	if err != nil {
		return MonitoredTool{}, false, err
	}
	if category == builtin.Category {
		if _, err := ts.db.ExecContext(ctx, `DELETE FROM demo.monitored_tool_overrides
			WHERE tenant_id = $1 AND tool_id = $2`, tenantID, builtin.ID); err != nil {
			return MonitoredTool{}, false, fmt.Errorf("reset monitored tool override: %w", err)
		}
		return materializeBuiltinTool(builtin, tenantID, ""), true, nil
	}
	if _, err := ts.db.ExecContext(ctx, `INSERT INTO demo.monitored_tool_overrides
		(tenant_id, tool_id, category, updated_at) VALUES ($1, $2, $3, now())
		ON CONFLICT (tenant_id, tool_id) DO UPDATE
		SET category = EXCLUDED.category, updated_at = EXCLUDED.updated_at`, tenantID, builtin.ID, category); err != nil {
		return MonitoredTool{}, false, fmt.Errorf("upsert monitored tool override: %w", err)
	}
	return materializeBuiltinTool(builtin, tenantID, category), true, nil
}

func applyMonitoredToolUpdate(current MonitoredTool, update MonitoredToolUpdate) (MonitoredTool, error) {
	candidate := current
	if update.Domain != nil {
		candidate.Domain = *update.Domain
	}
	if update.Name != nil {
		candidate.Name = *update.Name
	}
	if update.Category != nil {
		candidate.Category = *update.Category
	}
	normalized, err := normalizeMonitoredTool(candidate)
	if err != nil {
		return MonitoredTool{}, err
	}
	normalized.ID = current.ID
	normalized.TenantID = current.TenantID
	normalized.AddedAt = current.AddedAt
	normalized.IsBuiltin = false
	return normalized, nil
}

func (ts *ToolsStore) Remove(ctx context.Context, tenantID, toolID string) (bool, error) {
	var err error
	tenantID, err = normalizeToolTenant(tenantID)
	if err != nil {
		return false, err
	}
	toolID, err = normalizeToolID(toolID)
	if err != nil {
		return false, err
	}
	if isBuiltinToolID(toolID) {
		return false, nil
	}
	if ts.db != nil {
		result, err := ts.db.ExecContext(ctx, `DELETE FROM demo.monitored_tools WHERE tenant_id = $1 AND id = $2`, tenantID, toolID)
		if err != nil {
			return false, fmt.Errorf("remove monitored tool: %w", err)
		}
		removed, err := result.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("remove monitored tool result: %w", err)
		}
		return removed == 1, nil
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	list := ts.tools[tenantID]
	for i, tool := range list {
		if tool.ID == toolID {
			ts.tools[tenantID] = append(list[:i], list[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

// RemoveWithPolicyGuard performs the immutable-history check and deletion
// under the same policy semantic lock (and PostgreSQL transaction, when used).
func (ts *ToolsStore) RemoveWithPolicyGuard(ctx context.Context, policies *PolicyLifecycleStore, tenantID, toolID string) (bool, error) {
	if policies == nil {
		return ts.Remove(ctx, tenantID, toolID)
	}
	var err error
	tenantID, err = normalizeToolTenant(tenantID)
	if err != nil {
		return false, err
	}
	toolID, err = normalizeToolID(toolID)
	if err != nil {
		return false, err
	}
	if isBuiltinToolID(toolID) {
		return false, nil
	}
	if ts.db != policies.db {
		return false, errPolicyCatalogStoreMismatch
	}

	removed := false
	var operationErr error
	err = policies.withSemanticMutation(ctx, tenantID, func(ctx context.Context, normalizedTenant string, tx *sql.Tx) error {
		var referenced bool
		var refErr error
		if tx != nil {
			referenced, refErr = applicationReferencedPG(ctx, tx, normalizedTenant, toolID)
		} else {
			policies.mu.Lock()
			_, refErr = policies.ensureMemoryLocked(normalizedTenant)
			if refErr == nil {
				referenced = policies.applicationReferencedMemoryLocked(normalizedTenant, toolID)
			}
			policies.mu.Unlock()
		}
		if refErr != nil {
			operationErr = fmt.Errorf("%w: %v", errPolicyReferenceUnavailable, refErr)
			return operationErr
		}
		if referenced {
			operationErr = errApplicationReferencedByPolicy
			return operationErr
		}
		if tx == nil {
			removed, operationErr = ts.Remove(ctx, normalizedTenant, toolID)
			return operationErr
		}
		result, execErr := tx.ExecContext(ctx, `DELETE FROM demo.monitored_tools WHERE tenant_id = $1 AND id = $2`, normalizedTenant, toolID)
		if execErr != nil {
			operationErr = fmt.Errorf("remove monitored tool: %w", execErr)
			return operationErr
		}
		rows, rowsErr := result.RowsAffected()
		if rowsErr != nil {
			operationErr = fmt.Errorf("remove monitored tool result: %w", rowsErr)
			return operationErr
		}
		removed = rows == 1
		return nil
	})
	if err != nil && operationErr == nil && !errors.Is(err, errInvalidPolicyMutation) {
		err = fmt.Errorf("%w: %v", errPolicyReferenceUnavailable, err)
	}
	return removed, err
}

func (ts *ToolsStore) UpdateCategory(ctx context.Context, tenantID, toolID, category string) (bool, error) {
	_, updated, err := ts.Update(ctx, tenantID, toolID, MonitoredToolUpdate{Category: &category})
	return updated, err
}

func cloneToolOverrides(source map[string]string) map[string]string {
	cloned := make(map[string]string, len(source))
	for toolID, category := range source {
		cloned[toolID] = category
	}
	return cloned
}

func materializeBuiltinTool(builtin MonitoredTool, tenantID, override string) MonitoredTool {
	tool := builtin
	tool.TenantID = tenantID
	tool.DefaultCategory = builtin.Category
	// A stored row represents explicit tenant intent even if a later catalog
	// default happens to match it. Keep it visible so another default change
	// cannot silently reactivate a previously hidden classification.
	tool.IsOverridden = override != ""
	if tool.IsOverridden {
		tool.Category = override
	}
	return tool
}

func normalizeMonitoredTool(tool MonitoredTool) (MonitoredTool, error) {
	domain, err := normalizeToolDomain(tool.Domain)
	if err != nil {
		return MonitoredTool{}, err
	}
	name, err := normalizeToolName(tool.Name, domain)
	if err != nil {
		return MonitoredTool{}, err
	}
	category, err := normalizeToolCategory(tool.Category)
	if err != nil {
		return MonitoredTool{}, err
	}
	addedBy := strings.TrimSpace(tool.AddedBy)
	if len([]rune(addedBy)) > 320 {
		return MonitoredTool{}, fmt.Errorf("%w: added_by is too long", errInvalidMonitoredTool)
	}
	for _, r := range addedBy {
		if unicode.IsControl(r) {
			return MonitoredTool{}, fmt.Errorf("%w: added_by contains control characters", errInvalidMonitoredTool)
		}
	}
	return MonitoredTool{Domain: domain, Name: name, Category: category, AddedBy: addedBy}, nil
}

func normalizeToolName(raw, fallback string) (string, error) {
	name := strings.Join(strings.Fields(raw), " ")
	if name == "" {
		name = fallback
	}
	if len([]rune(name)) > 128 {
		return "", fmt.Errorf("%w: name is too long", errInvalidMonitoredTool)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: name contains control characters", errInvalidMonitoredTool)
		}
	}
	return name, nil
}

func normalizeToolDomain(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(raw))
	domain = strings.TrimSuffix(domain, ".")
	if len(domain) == 0 || len(domain) > 253 || net.ParseIP(domain) != nil || strings.ContainsAny(domain, "/:@?#[]") {
		return "", fmt.Errorf("%w: invalid domain", errInvalidMonitoredTool)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("%w: domain must be a hostname", errInvalidMonitoredTool)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: invalid domain label", errInvalidMonitoredTool)
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", fmt.Errorf("%w: invalid domain character", errInvalidMonitoredTool)
			}
		}
	}
	return domain, nil
}

func normalizeToolCategory(raw string) (string, error) {
	category := strings.ToLower(strings.TrimSpace(raw))
	if category == "" {
		category = "unsanctioned"
	}
	switch category {
	case "sanctioned", "unsanctioned", "blocked":
		return category, nil
	default:
		return "", fmt.Errorf("%w: unsupported category", errInvalidMonitoredTool)
	}
}

func normalizeToolTenant(raw string) (string, error) {
	tenantID := strings.ToLower(strings.TrimSpace(raw))
	if tenantID == "" || len(tenantID) > 128 {
		return "", fmt.Errorf("%w: invalid tenant", errInvalidMonitoredTool)
	}
	for _, r := range tenantID {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: invalid tenant", errInvalidMonitoredTool)
		}
	}
	return tenantID, nil
}

func normalizeToolID(raw string) (string, error) {
	toolID := strings.TrimSpace(raw)
	if toolID == "" || len(toolID) > 64 {
		return "", fmt.Errorf("%w: invalid tool id", errInvalidMonitoredTool)
	}
	for _, r := range toolID {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("%w: invalid tool id", errInvalidMonitoredTool)
		}
	}
	return toolID, nil
}

func isBuiltinToolID(toolID string) bool {
	_, ok := builtinToolByID(toolID)
	return ok
}

func builtinToolByID(toolID string) (MonitoredTool, bool) {
	for _, tool := range builtinTools {
		if tool.ID == toolID {
			return tool, true
		}
	}
	return MonitoredTool{}, false
}

func builtinToolShadowedByCustomDomain(builtin MonitoredTool, custom []MonitoredTool) bool {
	for _, tool := range custom {
		if toolDomainConflictsWithBuiltin(tool.Domain, builtin) {
			return true
		}
	}
	return false
}

func toolDomainConflictsWithBuiltin(domain string, builtin MonitoredTool) bool {
	if builtin.Domain == domain {
		return true
	}
	for _, alias := range builtinApplicationAliases[builtin.ID] {
		if alias == domain {
			return true
		}
	}
	for _, dependency := range builtinApplicationDependencies[builtin.ID] {
		if dependency.Domain == domain || strings.HasSuffix(domain, "."+dependency.Domain) ||
			strings.HasSuffix(dependency.Domain, "."+domain) {
			return true
		}
	}
	return false
}

func isBuiltinToolDomain(domain string) bool {
	for _, tool := range builtinTools {
		if toolDomainConflictsWithBuiltin(domain, tool) {
			return true
		}
	}
	return false
}

// handleAdminTools manages the list of monitored AI tools.
// GET    /api/admin/tools?tenant_id=...
// POST   /api/admin/tools  {"domain":"...", "name":"...", "category":"..."}
// PUT    /api/admin/tools  {"id":"...", "domain":"...", "name":"...", "category":"..."}
// DELETE /api/admin/tools?tenant_id=...&id=...
func (s *demoServer) handleAdminTools(w http.ResponseWriter, r *http.Request) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		writeJSON(w, 400, map[string]string{"error": "tenant_id required"})
		return
	}
	if !controlplane.AuthorizeTenant(r.Context(), tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	if s.rt.toolsStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "monitored tools unavailable"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		tools, err := s.rt.toolsStore.List(r.Context(), tenantID)
		if err != nil {
			s.logToolsStoreError("list", tenantID, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load monitored tools"})
			return
		}
		writeJSON(w, 200, map[string]any{"tools": tools, "total": len(tools)})

	case http.MethodPost:
		var req struct {
			Domain   string `json:"domain"`
			Name     string `json:"name"`
			Category string `json:"category"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		addedBy := ""
		if principal, ok := controlplane.PrincipalFromContext(r.Context()); ok {
			addedBy = principal.Subject
		}
		tool, err := s.rt.toolsStore.Add(r.Context(), tenantID, MonitoredTool{
			Domain:   req.Domain,
			Name:     req.Name,
			Category: req.Category,
			AddedBy:  addedBy,
		})
		if errors.Is(err, errInvalidMonitoredTool) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, errToolDomainExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "domain is already monitored"})
			return
		}
		if err != nil {
			s.logToolsStoreError("add", tenantID, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to add monitored tool"})
			return
		}
		writeJSON(w, 201, tool)

	case http.MethodPut:
		var req struct {
			ID       string  `json:"id"`
			Domain   *string `json:"domain"`
			Name     *string `json:"name"`
			Category *string `json:"category"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
			return
		}
		if s.rt.policyStore != nil {
			s.rt.policyStore.BindReferenceCatalogs(s.rt.toolsStore, s.rt.roleMgr)
		}
		tool, updated, err := s.rt.toolsStore.UpdateWithPolicyGuard(r.Context(), s.rt.policyStore, tenantID, req.ID, MonitoredToolUpdate{
			Domain: req.Domain, Name: req.Name, Category: req.Category,
		})
		if errors.Is(err, errInvalidMonitoredTool) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, errToolDomainExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "domain is already monitored"})
			return
		}
		if errors.Is(err, errBuiltinToolImmutable) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, errApplicationReferencedByPolicy) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "application domain is retained by policy history; add a new application identity instead", "code": "application_referenced_by_policy"})
			return
		}
		if errors.Is(err, errPolicyReferenceUnavailable) || errors.Is(err, errPolicyCatalogStoreMismatch) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy reference check unavailable", "code": "policy_reference_unavailable"})
			return
		}
		if err != nil {
			s.logToolsStoreError("update", tenantID, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update monitored tool"})
			return
		}
		if !updated {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tool not found"})
			return
		}
		writeJSON(w, http.StatusOK, tool)

	case http.MethodDelete:
		toolID := strings.TrimSpace(r.URL.Query().Get("id"))
		if toolID == "" {
			writeJSON(w, 400, map[string]string{"error": "id required"})
			return
		}
		if isBuiltinToolID(toolID) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "built-in tools are immutable"})
			return
		}
		if s.rt.policyStore != nil {
			s.rt.policyStore.BindReferenceCatalogs(s.rt.toolsStore, s.rt.roleMgr)
		}
		removed, err := s.rt.toolsStore.RemoveWithPolicyGuard(r.Context(), s.rt.policyStore, tenantID, toolID)
		if errors.Is(err, errInvalidMonitoredTool) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, errApplicationReferencedByPolicy) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "application is retained by policy history and cannot be deleted", "code": "application_referenced_by_policy"})
			return
		}
		if errors.Is(err, errPolicyReferenceUnavailable) || errors.Is(err, errPolicyCatalogStoreMismatch) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy reference check unavailable", "code": "policy_reference_unavailable"})
			return
		}
		if err != nil {
			s.logToolsStoreError("remove", tenantID, err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to remove monitored tool"})
			return
		}
		if !removed {
			writeJSON(w, 404, map[string]string{"error": "tool not found"})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})

	default:
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
	}
}

func (s *demoServer) logToolsStoreError(operation, tenantID string, err error) {
	if s.rt != nil && s.rt.logger != nil {
		s.rt.logger.Error("monitored tools store", "operation", operation, "tenant", tenantID, "err", err)
	}
}

// handleAdminFleetSummary returns aggregated fleet stats.
// GET /api/admin/fleet?tenant_id=...
func (s *demoServer) handleAdminFleetSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	tenantID := r.URL.Query().Get("tenant_id")
	devices := s.rt.fleetStore.Devices(tenantID)

	var totalReqs, totalIn, totalOut, online int
	providerCounts := map[string]int{}
	cutoff := time.Now().Add(-5 * time.Minute)
	for _, d := range devices {
		totalReqs += d.TotalRequests
		totalIn += d.TotalTokensIn
		totalOut += d.TotalTokensOut
		if d.LastSeenAt.After(cutoff) {
			online++
		}
	}

	// Count by provider from recent events.
	events := s.rt.fleetStore.RecentActivity(tenantID, 500)
	for _, ev := range events {
		if ev.Provider != "" {
			providerCounts[ev.Provider]++
		}
	}

	// Build sorted provider list.
	type provEntry struct {
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	var providers []provEntry
	for k, v := range providerCounts {
		providers = append(providers, provEntry{k, v})
	}
	sort.Slice(providers, func(i, j int) bool { return providers[i].Count > providers[j].Count })

	writeJSON(w, 200, map[string]any{
		"total_devices":    len(devices),
		"online_devices":   online,
		"total_requests":   totalReqs,
		"total_tokens_in":  totalIn,
		"total_tokens_out": totalOut,
		"providers":        providers,
	})
}
