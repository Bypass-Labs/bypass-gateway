package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	individualProfileActive = "active"
	individualProfileJoined = "joined"

	onboardingJoinedNow   = "joined_now"
	onboardingJoinedLater = "joined_later"
)

var (
	ErrIndividualProfileNotFound = errors.New("individual profile not found")
	ErrIndividualProfileJoined   = errors.New("individual profile already joined an organization")
)

// IndividualProfile is the durable identity-to-workspace mapping used when a
// signed-in user postpones organization enrollment. Email addresses are never
// persisted in this store; records are keyed by a provider-separated digest.
type IndividualProfile struct {
	TenantID       string     `json:"tenant_id"`
	JoinedTenantID string     `json:"joined_tenant_id,omitempty"`
	AuthSource     string     `json:"auth_source"`
	State          string     `json:"state"`
	Revision       int64      `json:"revision"`
	SkippedAt      *time.Time `json:"skipped_at,omitempty"`
	JoinedAt       *time.Time `json:"joined_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type OrganizationMembership struct {
	TenantID string    `json:"tenant_id"`
	Role     string    `json:"role"`
	Source   string    `json:"source"`
	JoinedAt time.Time `json:"joined_at"`
}

type OrganizationInvitation struct {
	ID           string
	TenantID     string
	InviteeHash  []byte
	Role         string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	ConsumedAt   *time.Time
	ConsumedBy   []byte
	RevokedAt    *time.Time
	RevokeReason string
}

type onboardingIdempotencyReceipt struct {
	RequestHash []byte
	Result      OrganizationJoinResult
}

// IndividualProfileEvent is retained by the memory implementation and mirrors
// the non-sensitive onboarding events written to audit_admin by PostgreSQL.
type IndividualProfileEvent struct {
	Action    string
	Kind      string
	Target    string
	Outcome   string
	ErrorCode string
	At        time.Time
}

// IndividualProfileStore has matching memory and PostgreSQL implementations so
// the individual evaluation flow behaves consistently in local demos and
// durable deployments.
type IndividualProfileStore struct {
	db *sql.DB

	mu          sync.RWMutex
	profiles    map[string]IndividualProfile
	memberships map[string]OrganizationMembership
	invitations map[string]OrganizationInvitation
	idempotency map[string]onboardingIdempotencyReceipt
	events      []IndividualProfileEvent
	newTenantID func() (string, error)
}

func NewIndividualProfileStore() *IndividualProfileStore {
	return &IndividualProfileStore{
		profiles:    make(map[string]IndividualProfile),
		memberships: make(map[string]OrganizationMembership),
		invitations: make(map[string]OrganizationInvitation),
		idempotency: make(map[string]onboardingIdempotencyReceipt),
		newTenantID: generateIndividualTenantID,
	}
}

func NewPGIndividualProfileStore(db *sql.DB) *IndividualProfileStore {
	if db == nil {
		return NewIndividualProfileStore()
	}
	return &IndividualProfileStore{db: db, newTenantID: generateIndividualTenantID}
}

// Get returns the profile owned by the verified email/authentication-provider
// pair. The caller must pass an identity obtained from authOnboardingUser.
func (s *IndividualProfileStore) Get(ctx context.Context, email, authSource string) (IndividualProfile, error) {
	key, source, err := individualProfileIdentity(email, authSource)
	if err != nil {
		return IndividualProfile{}, err
	}
	if s == nil {
		return IndividualProfile{}, errors.New("individual profile store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return IndividualProfile{}, err
	}

	if s.db != nil {
		return getIndividualProfilePG(ctx, s.db, key, source)
	}

	s.mu.RLock()
	profile, ok := s.profiles[hex.EncodeToString(key)]
	s.mu.RUnlock()
	if !ok || profile.AuthSource != source {
		return IndividualProfile{}, ErrIndividualProfileNotFound
	}
	return profile, nil
}

// Skip creates the caller's personal workspace exactly once. Repeated requests
// are idempotent and do not create duplicate analytics events.
func (s *IndividualProfileStore) Skip(ctx context.Context, email, authSource string, actorHMAC []byte) (IndividualProfile, bool, error) {
	key, source, err := individualProfileIdentity(email, authSource)
	if err != nil {
		return IndividualProfile{}, false, err
	}
	if err := validateOnboardingActor(actorHMAC); err != nil {
		return IndividualProfile{}, false, err
	}
	if s == nil {
		return IndividualProfile{}, false, errors.New("individual profile store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return IndividualProfile{}, false, err
	}
	if s.db != nil {
		return s.skipPG(ctx, key, source, actorHMAC)
	}
	return s.skipMemory(ctx, key, source)
}

// RecordJoinFailure records only a safe failure code. Invite values and App IDs
// are deliberately excluded from logs and analytics.
func (s *IndividualProfileStore) RecordJoinFailure(ctx context.Context, email, authSource, errorCode string, actorHMAC []byte) error {
	_, _, err := individualProfileIdentity(email, authSource)
	if err != nil {
		return err
	}
	if err := validateOnboardingActor(actorHMAC); err != nil {
		return err
	}
	errorCode = strings.TrimSpace(errorCode)
	if errorCode == "" || len(errorCode) > 64 {
		return errors.New("invalid onboarding error code")
	}
	for _, char := range errorCode {
		if !(char == '_' || (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9')) {
			return errors.New("invalid onboarding error code")
		}
	}
	if s == nil {
		return errors.New("individual profile store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.db != nil {
		_, err = s.db.ExecContext(ctx, `INSERT INTO public.audit_admin
			(tenant_id, actor_hmac, action, target, reason, outcome, error_code)
			VALUES (NULL, $1, 'onboarding.join', 'organization_join', 'failed_enrollment', 'error', $2)`,
			actorHMAC, errorCode)
		if err != nil {
			return fmt.Errorf("record organization join failure: %w", err)
		}
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, IndividualProfileEvent{
		Action: "onboarding.join", Kind: "failed_enrollment", Target: "organization_join",
		Outcome: "error", ErrorCode: errorCode, At: time.Now().UTC(),
	})
	return nil
}

// Events returns a copy of in-memory onboarding analytics. PostgreSQL-backed
// deployments query the append-only audit_admin table instead.
func (s *IndividualProfileStore) Events() []IndividualProfileEvent {
	if s == nil || s.db != nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]IndividualProfileEvent(nil), s.events...)
}

func (s *IndividualProfileStore) skipMemory(ctx context.Context, key []byte, source string) (IndividualProfile, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return IndividualProfile{}, false, err
	}
	mapKey := hex.EncodeToString(key)
	if current, ok := s.profiles[mapKey]; ok {
		if current.State == individualProfileJoined {
			return current, false, ErrIndividualProfileJoined
		}
		return current, false, nil
	}
	profile, err := s.newProfileLocked(source)
	if err != nil {
		return IndividualProfile{}, false, err
	}
	s.profiles[mapKey] = profile
	s.events = append(s.events, IndividualProfileEvent{
		Action: "onboarding.skip", Kind: "skipped", Target: profile.TenantID,
		Outcome: "ok", At: profile.CreatedAt,
	})
	return profile, true, nil
}

func (s *IndividualProfileStore) newProfileLocked(source string) (IndividualProfile, error) {
	for attempt := 0; attempt < 8; attempt++ {
		tenantID, err := s.newTenantID()
		if err != nil {
			return IndividualProfile{}, err
		}
		collision := false
		for _, profile := range s.profiles {
			if profile.TenantID == tenantID {
				collision = true
				break
			}
		}
		if collision {
			continue
		}
		now := time.Now().UTC()
		return IndividualProfile{
			TenantID: tenantID, AuthSource: source, State: individualProfileActive,
			Revision: 1, SkippedAt: &now, CreatedAt: now, UpdatedAt: now,
		}, nil
	}
	return IndividualProfile{}, errors.New("could not allocate an individual workspace")
}

func (s *IndividualProfileStore) skipPG(ctx context.Context, key []byte, source string, actorHMAC []byte) (IndividualProfile, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return IndividualProfile{}, false, fmt.Errorf("begin individual profile skip: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	profile, created, err := s.ensureProfilePG(ctx, tx, key, source)
	if err != nil {
		return IndividualProfile{}, false, err
	}
	if profile.State == individualProfileJoined {
		return profile, false, ErrIndividualProfileJoined
	}
	if created {
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.audit_admin
			(tenant_id, actor_hmac, action, target, reason, outcome)
			VALUES ($1, $2, 'onboarding.skip', $1, 'skipped', 'ok')`,
			profile.TenantID, actorHMAC); err != nil {
			return IndividualProfile{}, false, fmt.Errorf("audit individual profile skip: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return IndividualProfile{}, false, fmt.Errorf("commit individual profile skip: %w", err)
	}
	return profile, created, nil
}

func (s *IndividualProfileStore) ensureProfilePG(ctx context.Context, tx *sql.Tx, key []byte, source string) (IndividualProfile, bool, error) {
	for attempt := 0; attempt < 8; attempt++ {
		tenantID, err := s.newTenantID()
		if err != nil {
			return IndividualProfile{}, false, err
		}
		var profile IndividualProfile
		var joinedTenant sql.NullString
		err = tx.QueryRowContext(ctx, `INSERT INTO demo.individual_profiles
			(email_hash, tenant_id, auth_source, state, skipped_at)
			VALUES ($1, $2, $3, 'active', now())
			ON CONFLICT DO NOTHING
			RETURNING tenant_id, auth_source, state, revision, joined_tenant_id,
			          skipped_at, joined_at, created_at, updated_at`, key, tenantID, source).
			Scan(&profile.TenantID, &profile.AuthSource, &profile.State, &profile.Revision, &joinedTenant,
				&profile.SkippedAt, &profile.JoinedAt, &profile.CreatedAt, &profile.UpdatedAt)
		switch {
		case err == nil:
			profile.JoinedTenantID = joinedTenant.String
			return profile, true, nil
		case errors.Is(err, sql.ErrNoRows):
			profile, err = getIndividualProfilePG(ctx, tx, key, source)
			if errors.Is(err, ErrIndividualProfileNotFound) {
				// A generated tenant-ID collision was ignored by ON CONFLICT. Try a
				// fresh high-entropy ID without aborting the transaction.
				continue
			}
			return profile, false, err
		default:
			return IndividualProfile{}, false, fmt.Errorf("create individual profile: %w", err)
		}
	}
	return IndividualProfile{}, false, errors.New("could not allocate an individual workspace")
}

type individualProfileQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func getIndividualProfilePG(ctx context.Context, db individualProfileQueryer, key []byte, source string) (IndividualProfile, error) {
	var profile IndividualProfile
	var joinedTenant sql.NullString
	err := db.QueryRowContext(ctx, `SELECT tenant_id, auth_source, state, revision, joined_tenant_id,
		       skipped_at, joined_at, created_at, updated_at
		FROM demo.individual_profiles
		WHERE email_hash = $1 AND auth_source = $2`, key, source).
		Scan(&profile.TenantID, &profile.AuthSource, &profile.State, &profile.Revision, &joinedTenant,
			&profile.SkippedAt, &profile.JoinedAt, &profile.CreatedAt, &profile.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return IndividualProfile{}, ErrIndividualProfileNotFound
	}
	if err != nil {
		return IndividualProfile{}, fmt.Errorf("load individual profile: %w", err)
	}
	profile.JoinedTenantID = joinedTenant.String
	if err := validateStoredIndividualProfile(profile); err != nil {
		return IndividualProfile{}, err
	}
	return profile, nil
}

func individualProfileIdentity(email, authSource string) ([]byte, string, error) {
	email = normalizeIdentityEmail(email)
	if email == "" {
		return nil, "", errors.New("invalid individual profile email")
	}
	authSource = strings.ToLower(strings.TrimSpace(authSource))
	switch authSource {
	case authSourceBuiltin, authSourceFirebase, authSourceNative:
	default:
		return nil, "", errors.New("invalid individual profile authentication source")
	}
	sum := sha256.Sum256([]byte("wcf-individual-profile\x00" + authSource + "\x00" + email))
	return sum[:], authSource, nil
}

func generateIndividualTenantID() (string, error) {
	var random [10]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generate individual workspace ID: %w", err)
	}
	return "personal-" + hex.EncodeToString(random[:]), nil
}

func validateStoredIndividualProfile(profile IndividualProfile) error {
	if len(profile.TenantID) != len("personal-")+20 || !strings.HasPrefix(profile.TenantID, "personal-") {
		return errors.New("invalid stored individual workspace")
	}
	for _, char := range strings.TrimPrefix(profile.TenantID, "personal-") {
		if !((char >= '0' && char <= '9') || (char >= 'a' && char <= 'f')) {
			return errors.New("invalid stored individual workspace")
		}
	}
	switch profile.AuthSource {
	case authSourceBuiltin, authSourceFirebase, authSourceNative:
	default:
		return errors.New("invalid stored individual authentication source")
	}
	if profile.State != individualProfileActive && profile.State != individualProfileJoined {
		return errors.New("invalid stored individual profile state")
	}
	if profile.Revision < 1 {
		return errors.New("invalid stored individual profile revision")
	}
	if profile.State == individualProfileActive && (profile.SkippedAt == nil || profile.JoinedAt != nil || profile.JoinedTenantID != "") {
		return errors.New("invalid stored active individual profile")
	}
	if profile.State == individualProfileJoined && (profile.JoinedAt == nil || profile.JoinedTenantID == "") {
		return errors.New("invalid stored joined individual profile")
	}
	if profile.CreatedAt.IsZero() || profile.UpdatedAt.IsZero() || profile.UpdatedAt.Before(profile.CreatedAt) {
		return errors.New("invalid stored individual profile timestamps")
	}
	return nil
}

func normalizeOnboardingTarget(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" || len(value) > 128 || value == unassignedTenant || strings.HasPrefix(value, "personal-") {
		return "", errors.New("invalid organization tenant")
	}
	for _, char := range value {
		if unicode.IsControl(char) || unicode.IsSpace(char) || char == '/' || char == '?' || char == '#' {
			return "", errors.New("invalid organization tenant")
		}
	}
	return value, nil
}

func validateOnboardingActor(actorHMAC []byte) error {
	if len(actorHMAC) != sha256.Size {
		return errors.New("onboarding actor digest must be 32 bytes")
	}
	return nil
}
