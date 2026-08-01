// accounts.go — native (non-Firebase) email/password account store.
// PostgreSQL-backed with an in-memory fallback, mirroring OrgRegistry. Stores
// only a normalized email and a bcrypt password hash; org membership lives in
// OrgRegistry and is bound at onboarding time.
package main

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"sync"
	"time"
)

// Account is a native self-serve login credential.
type Account struct {
	Email        string
	PasswordHash []byte
	CreatedAt    time.Time
}

var (
	ErrAccountExists   = errors.New("account already exists")
	ErrAccountNotFound = errors.New("account not found")
)

// AccountStore persists native accounts. When backed by PostgreSQL, records
// survive server restarts; otherwise it falls back to an in-memory map.
type AccountStore struct {
	db *sql.DB // nil = in-memory mode

	// in-memory fallback (used when db is nil)
	mu      sync.RWMutex
	byEmail map[string]*Account
}

// NewAccountStore creates an in-memory account store.
func NewAccountStore() *AccountStore {
	return &AccountStore{byEmail: make(map[string]*Account)}
}

// NewPGAccountStore creates a PostgreSQL-backed account store.
func NewPGAccountStore(db *sql.DB) *AccountStore {
	if db == nil {
		return NewAccountStore()
	}
	return &AccountStore{db: db}
}

// Create stores a new account. Create-only: an existing email is never
// overwritten (returns ErrAccountExists). The email is normalized first.
func (s *AccountStore) Create(ctx context.Context, email string, passwordHash []byte) error {
	if s == nil {
		return errors.New("account store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	email = normalizeIdentityEmail(email)
	if email == "" {
		return errors.New("invalid account email")
	}
	if len(passwordHash) == 0 {
		return errors.New("password hash is required")
	}
	if s.db != nil {
		return s.createPG(ctx, email, passwordHash)
	}
	return s.createMem(ctx, email, passwordHash)
}

func (s *AccountStore) createPG(ctx context.Context, email string, hash []byte) error {
	return s.createPGWithExec(ctx, s.db, email, hash)
}

func (s *AccountStore) createPGWithExec(ctx context.Context, exec sqlContextExecer, email string, hash []byte) error {
	result, err := exec.ExecContext(ctx, `
		INSERT INTO demo.native_accounts (email, password_hash)
		VALUES ($1, $2)
		ON CONFLICT DO NOTHING`, email, hash)
	if err != nil {
		return err
	}
	created, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if created != 1 {
		return ErrAccountExists
	}
	return nil
}

func (s *AccountStore) createMem(ctx context.Context, email string, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.byEmail == nil {
		s.byEmail = make(map[string]*Account)
	}
	if _, exists := s.byEmail[email]; exists {
		return ErrAccountExists
	}
	stored := make([]byte, len(hash))
	copy(stored, hash)
	s.byEmail[email] = &Account{Email: email, PasswordHash: stored, CreatedAt: time.Now()}
	return nil
}

// DeleteContext removes a stored account. It is used only for atomic signup
// rollback in the in-memory fallback; database-backed signup rolls back the
// enclosing transaction instead.
func (s *AccountStore) DeleteContext(ctx context.Context, email string) error {
	if s == nil {
		return errors.New("account store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	email = normalizeIdentityEmail(email)
	if email == "" {
		return ErrAccountNotFound
	}
	if s.db != nil {
		result, err := s.db.ExecContext(ctx, `DELETE FROM demo.native_accounts WHERE email = $1`, email)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return ErrAccountNotFound
		}
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, exists := s.byEmail[email]; !exists {
		return ErrAccountNotFound
	}
	delete(s.byEmail, email)
	return nil
}

// GetByEmail returns the account for a normalized email, distinguishing an
// unknown account (ErrAccountNotFound) from a store outage.
func (s *AccountStore) GetByEmail(ctx context.Context, email string) (*Account, error) {
	if s == nil {
		return nil, errors.New("account store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	email = normalizeIdentityEmail(email)
	if email == "" {
		return nil, ErrAccountNotFound
	}
	if s.db != nil {
		row := s.db.QueryRowContext(ctx,
			`SELECT email, password_hash, created_at FROM demo.native_accounts WHERE email = $1`, email)
		var acct Account
		err := row.Scan(&acct.Email, &acct.PasswordHash, &acct.CreatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAccountNotFound
		}
		if err != nil {
			return nil, err
		}
		return &acct, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	acct, ok := s.byEmail[email]
	if !ok {
		return nil, ErrAccountNotFound
	}
	clone := &Account{Email: acct.Email, CreatedAt: acct.CreatedAt}
	clone.PasswordHash = make([]byte, len(acct.PasswordHash))
	copy(clone.PasswordHash, acct.PasswordHash)
	return clone, nil
}

// ListEmails returns normalized native-account identities for tenant-scoped
// administration. Callers must still resolve organization membership before
// exposing an address in an organization user picker.
func (s *AccountStore) ListEmails(ctx context.Context) ([]string, error) {
	if s == nil {
		return nil, errors.New("account store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.db != nil {
		rows, err := s.db.QueryContext(ctx, `SELECT email FROM demo.native_accounts ORDER BY email`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var emails []string
		for rows.Next() {
			var email string
			if err := rows.Scan(&email); err != nil {
				return nil, err
			}
			emails = append(emails, email)
		}
		return emails, rows.Err()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	emails := make([]string, 0, len(s.byEmail))
	for email := range s.byEmail {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	return emails, nil
}
