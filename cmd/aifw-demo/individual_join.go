package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	organizationRoleMember = "member"
	organizationRoleViewer = "viewer"

	organizationJoinAppID      = "app_id"
	organizationJoinInvitation = "invitation"
)

var (
	ErrOrganizationAlreadyJoined  = errors.New("identity already joined an organization")
	ErrOnboardingRevisionConflict = errors.New("onboarding profile revision conflict")
	ErrOnboardingRequestConflict  = errors.New("idempotency key was reused for another request")
	ErrInvitationInvalid          = errors.New("organization invitation is invalid")
	ErrInvitationExpired          = errors.New("organization invitation expired")
	ErrInvitationUsed             = errors.New("organization invitation was already used")
	ErrInvitationIdentityMismatch = errors.New("organization invitation belongs to another identity")
)

type OrganizationInvitationPreview struct {
	TenantID  string    `json:"tenant_id"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
}

type OrganizationJoinResult struct {
	Profile    IndividualProfile      `json:"profile"`
	Membership OrganizationMembership `json:"membership"`
	Kind       string                 `json:"kind"`
	Changed    bool                   `json:"changed"`
	Replayed   bool                   `json:"replayed,omitempty"`
}

type organizationJoinCandidate struct {
	IdentityKey      []byte
	InviteeHash      []byte
	AuthSource       string
	TargetTenant     string
	Role             string
	JoinSource       string
	CredentialHash   []byte
	ExpectedRevision int64
	IdempotencyKey   string
	ActorHMAC        []byte
}

// CreateInvitation creates an email-bound, one-time organization invitation.
// The returned plaintext token is never persisted and must be shown once.
func (s *IndividualProfileStore) CreateInvitation(ctx context.Context, tenantID, inviteeEmail, role string, expiresAt time.Time, actorHMAC []byte) (string, OrganizationInvitationPreview, error) {
	if s == nil {
		return "", OrganizationInvitationPreview{}, errors.New("individual profile store is unavailable")
	}
	tenantID, err := normalizeOnboardingTarget(tenantID)
	if err != nil {
		return "", OrganizationInvitationPreview{}, err
	}
	inviteeHash, err := organizationInviteeHash(inviteeEmail)
	if err != nil {
		return "", OrganizationInvitationPreview{}, err
	}
	role, err = normalizeOrganizationRole(role)
	if err != nil {
		return "", OrganizationInvitationPreview{}, err
	}
	if err := validateOnboardingActor(actorHMAC); err != nil {
		return "", OrganizationInvitationPreview{}, err
	}
	now := time.Now().UTC()
	if expiresAt.Before(now.Add(5*time.Minute)) || expiresAt.After(now.Add(30*24*time.Hour)) {
		return "", OrganizationInvitationPreview{}, errors.New("invitation expiry must be between 5 minutes and 30 days")
	}
	token, tokenHash, err := generateOrganizationInvitationToken()
	if err != nil {
		return "", OrganizationInvitationPreview{}, err
	}
	preview := OrganizationInvitationPreview{TenantID: tenantID, Role: role, ExpiresAt: expiresAt.UTC()}

	if s.db != nil {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return "", OrganizationInvitationPreview{}, fmt.Errorf("begin invitation creation: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, `INSERT INTO demo.org_invitations
			(tenant_id, token_hash, invitee_hash, role, created_by_hmac, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, tenantID, tokenHash, inviteeHash, role, actorHMAC, preview.ExpiresAt); err != nil {
			return "", OrganizationInvitationPreview{}, fmt.Errorf("create organization invitation: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.audit_admin
			(tenant_id, actor_hmac, action, target, reason, outcome)
			VALUES ($1, $2, 'onboarding.invitation_create', $1, $3, 'ok')`,
			tenantID, actorHMAC, role); err != nil {
			return "", OrganizationInvitationPreview{}, fmt.Errorf("audit organization invitation: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return "", OrganizationInvitationPreview{}, fmt.Errorf("commit organization invitation: %w", err)
		}
		return token, preview, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	key := hex.EncodeToString(tokenHash)
	if _, exists := s.invitations[key]; exists {
		return "", OrganizationInvitationPreview{}, errors.New("invitation token collision")
	}
	s.invitations[key] = OrganizationInvitation{
		TenantID: tenantID, InviteeHash: append([]byte(nil), inviteeHash...), Role: role,
		CreatedAt: now, ExpiresAt: preview.ExpiresAt,
	}
	s.events = append(s.events, IndividualProfileEvent{
		Action: "onboarding.invitation_create", Kind: role, Target: tenantID,
		Outcome: "ok", At: now,
	})
	return token, preview, nil
}

func (s *IndividualProfileStore) PreviewInvitation(ctx context.Context, email, rawToken string) (OrganizationInvitationPreview, error) {
	if s == nil {
		return OrganizationInvitationPreview{}, errors.New("individual profile store is unavailable")
	}
	inviteeHash, err := organizationInviteeHash(email)
	if err != nil {
		return OrganizationInvitationPreview{}, err
	}
	tokenHash, err := organizationInvitationTokenHash(rawToken)
	if err != nil {
		return OrganizationInvitationPreview{}, ErrInvitationInvalid
	}
	now := time.Now().UTC()
	if s.db != nil {
		var invitation OrganizationInvitation
		var consumedAt sql.NullTime
		err := s.db.QueryRowContext(ctx, `SELECT tenant_id, invitee_hash, role, created_at, expires_at, consumed_at
			FROM demo.org_invitations WHERE token_hash = $1 AND revoked_at IS NULL`, tokenHash).
			Scan(&invitation.TenantID, &invitation.InviteeHash, &invitation.Role,
				&invitation.CreatedAt, &invitation.ExpiresAt, &consumedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return OrganizationInvitationPreview{}, ErrInvitationInvalid
		}
		if err != nil {
			return OrganizationInvitationPreview{}, fmt.Errorf("preview organization invitation: %w", err)
		}
		if consumedAt.Valid {
			return OrganizationInvitationPreview{}, ErrInvitationUsed
		}
		if !now.Before(invitation.ExpiresAt) {
			return OrganizationInvitationPreview{}, ErrInvitationExpired
		}
		if subtle.ConstantTimeCompare(invitation.InviteeHash, inviteeHash) != 1 {
			return OrganizationInvitationPreview{}, ErrInvitationIdentityMismatch
		}
		return OrganizationInvitationPreview{TenantID: invitation.TenantID, Role: invitation.Role, ExpiresAt: invitation.ExpiresAt}, nil
	}

	s.mu.RLock()
	invitation, ok := s.invitations[hex.EncodeToString(tokenHash)]
	s.mu.RUnlock()
	if !ok {
		return OrganizationInvitationPreview{}, ErrInvitationInvalid
	}
	if invitation.RevokedAt != nil {
		return OrganizationInvitationPreview{}, ErrInvitationInvalid
	}
	if invitation.ConsumedAt != nil {
		return OrganizationInvitationPreview{}, ErrInvitationUsed
	}
	if !now.Before(invitation.ExpiresAt) {
		return OrganizationInvitationPreview{}, ErrInvitationExpired
	}
	if subtle.ConstantTimeCompare(invitation.InviteeHash, inviteeHash) != 1 {
		return OrganizationInvitationPreview{}, ErrInvitationIdentityMismatch
	}
	return OrganizationInvitationPreview{TenantID: invitation.TenantID, Role: invitation.Role, ExpiresAt: invitation.ExpiresAt}, nil
}

// JoinByAppID records least-privilege membership after the handler has resolved
// the opaque App ID to a tenant. The App ID itself is represented only by a
// digest in idempotency state.
func (s *IndividualProfileStore) JoinByAppID(ctx context.Context, email, authSource, targetTenant, rawAppID string, expectedRevision int64, idempotencyKey string, actorHMAC []byte) (OrganizationJoinResult, error) {
	identityKey, source, err := individualProfileIdentity(email, authSource)
	if err != nil {
		return OrganizationJoinResult{}, err
	}
	targetTenant, err = normalizeOnboardingTarget(targetTenant)
	if err != nil {
		return OrganizationJoinResult{}, err
	}
	if !validAppID.MatchString(rawAppID) {
		return OrganizationJoinResult{}, ErrInvitationInvalid
	}
	credentialHash := sha256.Sum256([]byte("wcf-organization-app-id\x00" + rawAppID))
	candidate := organizationJoinCandidate{
		IdentityKey: identityKey, AuthSource: source, TargetTenant: targetTenant,
		Role: organizationRoleMember, JoinSource: organizationJoinAppID,
		CredentialHash: credentialHash[:], ExpectedRevision: expectedRevision,
		IdempotencyKey: idempotencyKey, ActorHMAC: actorHMAC,
	}
	return s.joinOrganization(ctx, candidate)
}

func (s *IndividualProfileStore) JoinByInvitation(ctx context.Context, email, authSource, rawToken string, expectedRevision int64, idempotencyKey string, actorHMAC []byte) (OrganizationJoinResult, error) {
	identityKey, source, err := individualProfileIdentity(email, authSource)
	if err != nil {
		return OrganizationJoinResult{}, err
	}
	inviteeHash, err := organizationInviteeHash(email)
	if err != nil {
		return OrganizationJoinResult{}, err
	}
	tokenHash, err := organizationInvitationTokenHash(rawToken)
	if err != nil {
		return OrganizationJoinResult{}, ErrInvitationInvalid
	}
	candidate := organizationJoinCandidate{
		IdentityKey: identityKey, InviteeHash: inviteeHash, AuthSource: source,
		Role: organizationRoleMember, JoinSource: organizationJoinInvitation,
		CredentialHash: tokenHash, ExpectedRevision: expectedRevision, IdempotencyKey: idempotencyKey,
		ActorHMAC: actorHMAC,
	}
	return s.joinOrganization(ctx, candidate)
}

func (s *IndividualProfileStore) Membership(ctx context.Context, email, authSource string) (OrganizationMembership, error) {
	identityKey, _, err := individualProfileIdentity(email, authSource)
	if err != nil {
		return OrganizationMembership{}, err
	}
	if s == nil {
		return OrganizationMembership{}, errors.New("individual profile store is unavailable")
	}
	if s.db != nil {
		var membership OrganizationMembership
		err := s.db.QueryRowContext(ctx, `SELECT tenant_id, role, source, joined_at
			FROM demo.org_memberships WHERE identity_hash = $1`, identityKey).
			Scan(&membership.TenantID, &membership.Role, &membership.Source, &membership.JoinedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return OrganizationMembership{}, ErrIndividualProfileNotFound
		}
		if err != nil {
			return OrganizationMembership{}, fmt.Errorf("load organization membership: %w", err)
		}
		return membership, nil
	}
	s.mu.RLock()
	membership, ok := s.memberships[hex.EncodeToString(identityKey)]
	s.mu.RUnlock()
	if !ok {
		return OrganizationMembership{}, ErrIndividualProfileNotFound
	}
	return membership, nil
}

func (s *IndividualProfileStore) joinOrganization(ctx context.Context, candidate organizationJoinCandidate) (OrganizationJoinResult, error) {
	if s == nil {
		return OrganizationJoinResult{}, errors.New("individual profile store is unavailable")
	}
	if candidate.ExpectedRevision < 0 {
		return OrganizationJoinResult{}, errors.New("expected revision cannot be negative")
	}
	if err := validateOnboardingActor(candidate.ActorHMAC); err != nil {
		return OrganizationJoinResult{}, err
	}
	if err := validateOnboardingIdempotencyKey(candidate.IdempotencyKey); err != nil {
		return OrganizationJoinResult{}, err
	}
	requestHash := organizationJoinRequestHash(candidate)
	if s.db != nil {
		return s.joinOrganizationPG(ctx, candidate, requestHash)
	}
	return s.joinOrganizationMemory(ctx, candidate, requestHash)
}

func (s *IndividualProfileStore) joinOrganizationMemory(ctx context.Context, candidate organizationJoinCandidate, requestHash []byte) (OrganizationJoinResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return OrganizationJoinResult{}, err
	}
	identityMapKey := hex.EncodeToString(candidate.IdentityKey)
	receiptKey := identityMapKey + "\x00" + candidate.IdempotencyKey
	if receipt, ok := s.idempotency[receiptKey]; ok {
		if subtle.ConstantTimeCompare(receipt.RequestHash, requestHash) != 1 {
			return OrganizationJoinResult{}, ErrOnboardingRequestConflict
		}
		result := receipt.Result
		result.Replayed = true
		return result, nil
	}

	profile, exists := s.profiles[identityMapKey]
	currentRevision := int64(0)
	if exists {
		currentRevision = profile.Revision
	}
	if candidate.ExpectedRevision != currentRevision {
		return OrganizationJoinResult{}, ErrOnboardingRevisionConflict
	}

	var invitationKey string
	var invitation OrganizationInvitation
	if candidate.JoinSource == organizationJoinInvitation {
		invitationKey = hex.EncodeToString(candidate.CredentialHash)
		var ok bool
		invitation, ok = s.invitations[invitationKey]
		if !ok {
			return OrganizationJoinResult{}, ErrInvitationInvalid
		}
		if invitation.RevokedAt != nil {
			return OrganizationJoinResult{}, ErrInvitationInvalid
		}
		if invitation.ConsumedAt != nil {
			return OrganizationJoinResult{}, ErrInvitationUsed
		}
		if !time.Now().UTC().Before(invitation.ExpiresAt) {
			return OrganizationJoinResult{}, ErrInvitationExpired
		}
		if subtle.ConstantTimeCompare(invitation.InviteeHash, candidate.InviteeHash) != 1 {
			return OrganizationJoinResult{}, ErrInvitationIdentityMismatch
		}
		candidate.TargetTenant = invitation.TenantID
		candidate.Role = invitation.Role
	}

	if exists && profile.State == individualProfileJoined {
		membership, ok := s.memberships[identityMapKey]
		if !ok || membership.TenantID != candidate.TargetTenant {
			return OrganizationJoinResult{}, ErrOrganizationAlreadyJoined
		}
		result := OrganizationJoinResult{Profile: profile, Membership: membership, Kind: onboardingJoinedLater, Changed: false}
		s.idempotency[receiptKey] = onboardingIdempotencyReceipt{RequestHash: append([]byte(nil), requestHash...), Result: result}
		return result, nil
	}

	now := time.Now().UTC()
	kind := onboardingJoinedLater
	if !exists {
		allocated, err := s.newProfileLocked(candidate.AuthSource)
		if err != nil {
			return OrganizationJoinResult{}, err
		}
		profile = allocated
		profile.State = individualProfileJoined
		profile.SkippedAt = nil
		profile.Revision = 1
		kind = onboardingJoinedNow
	} else {
		profile.Revision++
	}
	profile.State = individualProfileJoined
	profile.JoinedTenantID = candidate.TargetTenant
	profile.JoinedAt = &now
	profile.UpdatedAt = now
	membership := OrganizationMembership{
		TenantID: candidate.TargetTenant, Role: candidate.Role,
		Source: candidate.JoinSource, JoinedAt: now,
	}
	s.profiles[identityMapKey] = profile
	s.memberships[identityMapKey] = membership
	if invitationKey != "" {
		invitation.ConsumedAt = &now
		invitation.ConsumedBy = append([]byte(nil), candidate.IdentityKey...)
		s.invitations[invitationKey] = invitation
	}
	result := OrganizationJoinResult{Profile: profile, Membership: membership, Kind: kind, Changed: true}
	s.idempotency[receiptKey] = onboardingIdempotencyReceipt{RequestHash: append([]byte(nil), requestHash...), Result: result}
	s.events = append(s.events, IndividualProfileEvent{
		Action: "onboarding.join", Kind: kind, Target: candidate.TargetTenant,
		Outcome: "ok", At: now,
	})
	return result, nil
}

func (s *IndividualProfileStore) joinOrganizationPG(ctx context.Context, candidate organizationJoinCandidate, requestHash []byte) (OrganizationJoinResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OrganizationJoinResult{}, fmt.Errorf("begin organization join: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	profile, exists, err := lockIndividualProfilePG(ctx, tx, candidate.IdentityKey, candidate.AuthSource)
	if err != nil {
		return OrganizationJoinResult{}, err
	}
	if exists {
		if result, found, err := getOnboardingReceiptPG(ctx, tx, candidate.IdentityKey, candidate.IdempotencyKey, requestHash); err != nil {
			return OrganizationJoinResult{}, err
		} else if found {
			if err := tx.Commit(); err != nil {
				return OrganizationJoinResult{}, fmt.Errorf("commit replayed organization join: %w", err)
			}
			result.Replayed = true
			return result, nil
		}
	}
	currentRevision := int64(0)
	if exists {
		currentRevision = profile.Revision
	}
	if candidate.ExpectedRevision != currentRevision {
		return OrganizationJoinResult{}, ErrOnboardingRevisionConflict
	}

	var invitationID string
	if candidate.JoinSource == organizationJoinInvitation {
		var invitation OrganizationInvitation
		var consumedAt sql.NullTime
		var consumedBy []byte
		err := tx.QueryRowContext(ctx, `SELECT id, tenant_id, invitee_hash, role, created_at,
			       expires_at, consumed_at, consumed_by
			FROM demo.org_invitations WHERE token_hash = $1 AND revoked_at IS NULL FOR UPDATE`, candidate.CredentialHash).
			Scan(&invitationID, &invitation.TenantID, &invitation.InviteeHash, &invitation.Role,
				&invitation.CreatedAt, &invitation.ExpiresAt, &consumedAt, &consumedBy)
		if errors.Is(err, sql.ErrNoRows) {
			return OrganizationJoinResult{}, ErrInvitationInvalid
		}
		if err != nil {
			return OrganizationJoinResult{}, fmt.Errorf("lock organization invitation: %w", err)
		}
		if consumedAt.Valid {
			if result, found, receiptErr := getOnboardingReceiptPG(ctx, tx, candidate.IdentityKey, candidate.IdempotencyKey, requestHash); receiptErr != nil {
				return OrganizationJoinResult{}, receiptErr
			} else if found {
				if err := tx.Commit(); err != nil {
					return OrganizationJoinResult{}, fmt.Errorf("commit replayed invitation join: %w", err)
				}
				result.Replayed = true
				return result, nil
			}
			return OrganizationJoinResult{}, ErrInvitationUsed
		}
		if !time.Now().UTC().Before(invitation.ExpiresAt) {
			return OrganizationJoinResult{}, ErrInvitationExpired
		}
		if subtle.ConstantTimeCompare(invitation.InviteeHash, candidate.InviteeHash) != 1 {
			return OrganizationJoinResult{}, ErrInvitationIdentityMismatch
		}
		candidate.TargetTenant = invitation.TenantID
		candidate.Role = invitation.Role
	}

	if exists && profile.State == individualProfileJoined {
		membership, membershipErr := getOrganizationMembershipPG(ctx, tx, candidate.IdentityKey)
		if membershipErr != nil || membership.TenantID != candidate.TargetTenant {
			return OrganizationJoinResult{}, ErrOrganizationAlreadyJoined
		}
		result := OrganizationJoinResult{Profile: profile, Membership: membership, Kind: onboardingJoinedLater, Changed: false}
		if err := insertOnboardingReceiptPG(ctx, tx, candidate.IdentityKey, candidate.IdempotencyKey, requestHash, result); err != nil {
			return OrganizationJoinResult{}, err
		}
		if err := tx.Commit(); err != nil {
			return OrganizationJoinResult{}, fmt.Errorf("commit existing organization membership: %w", err)
		}
		return result, nil
	}

	now := time.Now().UTC()
	kind := onboardingJoinedLater
	if !exists {
		kind = onboardingJoinedNow
		for attempt := 0; attempt < 8; attempt++ {
			tenantID, idErr := s.newTenantID()
			if idErr != nil {
				return OrganizationJoinResult{}, idErr
			}
			var inserted bool
			var joinedTenant sql.NullString
			idErr = tx.QueryRowContext(ctx, `INSERT INTO demo.individual_profiles
				(email_hash, tenant_id, auth_source, state, joined_tenant_id, joined_at)
				VALUES ($1, $2, $3, 'joined', $4, $5)
				ON CONFLICT DO NOTHING
				RETURNING true, tenant_id, auth_source, state, revision, joined_tenant_id,
				          skipped_at, joined_at, created_at, updated_at`,
				candidate.IdentityKey, tenantID, candidate.AuthSource, candidate.TargetTenant, now).
				Scan(&inserted, &profile.TenantID, &profile.AuthSource, &profile.State, &profile.Revision,
					&joinedTenant, &profile.SkippedAt, &profile.JoinedAt, &profile.CreatedAt, &profile.UpdatedAt)
			if idErr == nil && inserted {
				profile.JoinedTenantID = joinedTenant.String
				break
			}
			if errors.Is(idErr, sql.ErrNoRows) {
				if _, found, lockErr := lockIndividualProfilePG(ctx, tx, candidate.IdentityKey, candidate.AuthSource); lockErr != nil {
					return OrganizationJoinResult{}, lockErr
				} else if found {
					if result, receiptFound, receiptErr := getOnboardingReceiptPG(ctx, tx, candidate.IdentityKey, candidate.IdempotencyKey, requestHash); receiptErr != nil {
						return OrganizationJoinResult{}, receiptErr
					} else if receiptFound {
						if err := tx.Commit(); err != nil {
							return OrganizationJoinResult{}, fmt.Errorf("commit concurrently replayed organization join: %w", err)
						}
						result.Replayed = true
						return result, nil
					}
					return OrganizationJoinResult{}, ErrOnboardingRevisionConflict
				} else if attempt < 7 {
					continue
				}
			}
			if idErr != nil && !errors.Is(idErr, sql.ErrNoRows) {
				return OrganizationJoinResult{}, fmt.Errorf("create joined individual profile: %w", idErr)
			}
			if attempt == 7 {
				return OrganizationJoinResult{}, errors.New("could not allocate an individual workspace")
			}
		}
	} else {
		var joinedTenant sql.NullString
		err := tx.QueryRowContext(ctx, `UPDATE demo.individual_profiles
			SET state = 'joined', joined_tenant_id = $1, joined_at = $2,
			    revision = revision + 1, updated_at = $2
			WHERE email_hash = $3 AND auth_source = $4 AND revision = $5
			RETURNING tenant_id, auth_source, state, revision, joined_tenant_id,
			          skipped_at, joined_at, created_at, updated_at`,
			candidate.TargetTenant, now, candidate.IdentityKey, candidate.AuthSource, candidate.ExpectedRevision).
			Scan(&profile.TenantID, &profile.AuthSource, &profile.State, &profile.Revision,
				&joinedTenant, &profile.SkippedAt, &profile.JoinedAt, &profile.CreatedAt, &profile.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return OrganizationJoinResult{}, ErrOnboardingRevisionConflict
		}
		if err != nil {
			return OrganizationJoinResult{}, fmt.Errorf("transition individual profile: %w", err)
		}
		profile.JoinedTenantID = joinedTenant.String
	}

	membership := OrganizationMembership{
		TenantID: candidate.TargetTenant, Role: candidate.Role,
		Source: candidate.JoinSource, JoinedAt: now,
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo.org_memberships
		(identity_hash, tenant_id, role, source, joined_at)
		VALUES ($1, $2, $3, $4, $5)`, candidate.IdentityKey, membership.TenantID,
		membership.Role, membership.Source, membership.JoinedAt); err != nil {
		return OrganizationJoinResult{}, fmt.Errorf("create organization membership: %w", err)
	}
	if invitationID != "" {
		result, err := tx.ExecContext(ctx, `UPDATE demo.org_invitations
			SET consumed_at = $1, consumed_by = $2
			WHERE id = $3 AND consumed_at IS NULL AND revoked_at IS NULL`, now, candidate.IdentityKey, invitationID)
		if err != nil {
			return OrganizationJoinResult{}, fmt.Errorf("consume organization invitation: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil || rows != 1 {
			return OrganizationJoinResult{}, ErrInvitationUsed
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.audit_admin
		(tenant_id, actor_hmac, action, target, reason, outcome)
		VALUES ($1, $2, 'onboarding.join', $3, $4, 'ok')`,
		candidate.TargetTenant, candidate.ActorHMAC, profile.TenantID, kind); err != nil {
		return OrganizationJoinResult{}, fmt.Errorf("audit organization join: %w", err)
	}
	result := OrganizationJoinResult{Profile: profile, Membership: membership, Kind: kind, Changed: true}
	if err := insertOnboardingReceiptPG(ctx, tx, candidate.IdentityKey, candidate.IdempotencyKey, requestHash, result); err != nil {
		return OrganizationJoinResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return OrganizationJoinResult{}, fmt.Errorf("commit organization join: %w", err)
	}
	return result, nil
}

func lockIndividualProfilePG(ctx context.Context, tx *sql.Tx, identityKey []byte, authSource string) (IndividualProfile, bool, error) {
	var profile IndividualProfile
	var joinedTenant sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT tenant_id, auth_source, state, revision,
		       joined_tenant_id, skipped_at, joined_at, created_at, updated_at
		FROM demo.individual_profiles
		WHERE email_hash = $1 AND auth_source = $2
		FOR UPDATE`, identityKey, authSource).
		Scan(&profile.TenantID, &profile.AuthSource, &profile.State, &profile.Revision,
			&joinedTenant, &profile.SkippedAt, &profile.JoinedAt, &profile.CreatedAt, &profile.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return IndividualProfile{}, false, nil
	}
	if err != nil {
		return IndividualProfile{}, false, fmt.Errorf("lock individual profile: %w", err)
	}
	profile.JoinedTenantID = joinedTenant.String
	if err := validateStoredIndividualProfile(profile); err != nil {
		return IndividualProfile{}, false, err
	}
	return profile, true, nil
}

func getOrganizationMembershipPG(ctx context.Context, tx *sql.Tx, identityKey []byte) (OrganizationMembership, error) {
	var membership OrganizationMembership
	err := tx.QueryRowContext(ctx, `SELECT tenant_id, role, source, joined_at
		FROM demo.org_memberships WHERE identity_hash = $1`, identityKey).
		Scan(&membership.TenantID, &membership.Role, &membership.Source, &membership.JoinedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OrganizationMembership{}, ErrIndividualProfileNotFound
	}
	if err != nil {
		return OrganizationMembership{}, fmt.Errorf("load organization membership: %w", err)
	}
	return membership, nil
}

func getOnboardingReceiptPG(ctx context.Context, tx *sql.Tx, identityKey []byte, requestKey string, requestHash []byte) (OrganizationJoinResult, bool, error) {
	var storedHash, raw []byte
	err := tx.QueryRowContext(ctx, `SELECT request_hash, response
		FROM demo.onboarding_idempotency
		WHERE identity_hash = $1 AND request_key = $2`, identityKey, requestKey).
		Scan(&storedHash, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return OrganizationJoinResult{}, false, nil
	}
	if err != nil {
		return OrganizationJoinResult{}, false, fmt.Errorf("load onboarding idempotency receipt: %w", err)
	}
	if subtle.ConstantTimeCompare(storedHash, requestHash) != 1 {
		return OrganizationJoinResult{}, false, ErrOnboardingRequestConflict
	}
	var result OrganizationJoinResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return OrganizationJoinResult{}, false, errors.New("invalid stored onboarding receipt")
	}
	return result, true, nil
}

func insertOnboardingReceiptPG(ctx context.Context, tx *sql.Tx, identityKey []byte, requestKey string, requestHash []byte, result OrganizationJoinResult) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("encode onboarding receipt: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo.onboarding_idempotency
		(identity_hash, request_key, request_hash, profile_revision, response)
		VALUES ($1, $2, $3, $4, $5)`, identityKey, requestKey, requestHash,
		result.Profile.Revision, string(raw)); err != nil {
		return fmt.Errorf("store onboarding idempotency receipt: %w", err)
	}
	return nil
}

func organizationJoinRequestHash(candidate organizationJoinCandidate) []byte {
	payload := strings.Join([]string{
		candidate.JoinSource,
		candidate.TargetTenant,
		candidate.Role,
		hex.EncodeToString(candidate.CredentialHash),
		fmt.Sprintf("%d", candidate.ExpectedRevision),
	}, "\x00")
	sum := sha256.Sum256([]byte("wcf-organization-join\x00" + payload))
	return sum[:]
}

func organizationInviteeHash(email string) ([]byte, error) {
	email = normalizeIdentityEmail(email)
	if email == "" {
		return nil, errors.New("invalid invitation email")
	}
	sum := sha256.Sum256([]byte("wcf-organization-invitee\x00" + email))
	return sum[:], nil
}

func generateOrganizationInvitationToken() (string, []byte, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", nil, fmt.Errorf("generate organization invitation: %w", err)
	}
	token := "wci_" + base64.RawURLEncoding.EncodeToString(secret[:])
	hash, err := organizationInvitationTokenHash(token)
	return token, hash, err
}

func organizationInvitationTokenHash(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "wci_") {
		return nil, ErrInvitationInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, "wci_"))
	if err != nil || len(decoded) != 32 {
		return nil, ErrInvitationInvalid
	}
	canonical := "wci_" + base64.RawURLEncoding.EncodeToString(decoded)
	if subtle.ConstantTimeCompare([]byte(raw), []byte(canonical)) != 1 {
		return nil, ErrInvitationInvalid
	}
	sum := sha256.Sum256([]byte("wcf-organization-invitation\x00" + canonical))
	return sum[:], nil
}

func normalizeOrganizationRole(role string) (string, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = organizationRoleMember
	}
	if role != organizationRoleMember && role != organizationRoleViewer {
		return "", errors.New("organization invitation role must be member or viewer")
	}
	return role, nil
}

func validateOnboardingIdempotencyKey(key string) error {
	if len(key) < 8 || len(key) > 128 || strings.TrimSpace(key) != key {
		return errors.New("a valid Idempotency-Key header is required")
	}
	for _, char := range key {
		if !(char == '-' || char == '_' || char == '.' ||
			(char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9')) {
			return errors.New("a valid Idempotency-Key header is required")
		}
	}
	return nil
}
