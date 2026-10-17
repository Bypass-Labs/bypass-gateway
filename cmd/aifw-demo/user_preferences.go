package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
)

// UserPreferences is presentation state for a verified person, never tenant
// policy or authorization. The default does not create an account/workspace.
type UserPreferences struct {
	Language string `json:"language"`
}

// UserPreferencesStore uses the same provider-separated identity digest as
// onboarding, without requiring a personal workspace or storing an email.
type UserPreferencesStore struct {
	db         *sql.DB
	mu         sync.RWMutex
	byIdentity map[string]UserPreferences
}

func NewUserPreferencesStore() *UserPreferencesStore {
	return &UserPreferencesStore{byIdentity: make(map[string]UserPreferences)}
}

func NewPGUserPreferencesStore(db *sql.DB) *UserPreferencesStore {
	if db == nil {
		return NewUserPreferencesStore()
	}
	return &UserPreferencesStore{db: db}
}

func (s *UserPreferencesStore) Get(ctx context.Context, email, source string) (UserPreferences, error) {
	key, source, err := individualProfileIdentity(email, source)
	if err != nil {
		return UserPreferences{}, err
	}
	if s == nil {
		return UserPreferences{}, errors.New("user preferences store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return UserPreferences{}, err
	}
	if s.db != nil {
		var result UserPreferences
		err := s.db.QueryRowContext(ctx, `SELECT language FROM demo.user_preferences WHERE identity_hash=$1 AND auth_source=$2`, key, source).Scan(&result.Language)
		if errors.Is(err, sql.ErrNoRows) {
			return UserPreferences{Language: "en"}, nil
		}
		if err != nil {
			return UserPreferences{}, fmt.Errorf("read user preferences: %w", err)
		}
		if !supportedLanguage(result.Language) {
			return UserPreferences{}, errors.New("stored language is invalid")
		}
		return result, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return UserPreferences{}, err
	}
	if result, ok := s.byIdentity[hex.EncodeToString(key)]; ok {
		return result, nil
	}
	return UserPreferences{Language: "en"}, nil
}

func (s *UserPreferencesStore) SetLanguage(ctx context.Context, email, source, language string) error {
	key, source, err := individualProfileIdentity(email, source)
	if err != nil {
		return err
	}
	if !supportedLanguage(language) {
		return errors.New("unsupported language")
	}
	if s == nil {
		return errors.New("user preferences store is unavailable")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.db != nil {
		result, err := s.db.ExecContext(ctx, `INSERT INTO demo.user_preferences(identity_hash,auth_source,language)
   VALUES($1,$2,$3) ON CONFLICT(identity_hash) DO UPDATE
   SET language=EXCLUDED.language,updated_at=GREATEST(demo.user_preferences.updated_at, now())
   WHERE demo.user_preferences.auth_source=EXCLUDED.auth_source`, key, source, language)
		if err != nil {
			return fmt.Errorf("save user preferences: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if changed != 1 {
			return errors.New("user preferences identity mismatch")
		}
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.byIdentity == nil {
		s.byIdentity = make(map[string]UserPreferences)
	}
	s.byIdentity[hex.EncodeToString(key)] = UserPreferences{Language: language}
	return nil
}

func (s *demoServer) handleUserPreferences(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet && r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	identity, err := s.authOnboardingUser(r)
	if err != nil {
		if errors.Is(err, errControlPlaneUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication service unavailable"})
			return
		}
		writeDemoAuthError(w)
		return
	}
	if s.rt == nil || s.rt.userPreferences == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "language preferences are unavailable"})
		return
	}
	if r.Method == http.MethodGet {
		result, err := s.rt.userPreferences.Get(r.Context(), identity.Email, identity.AuthSource)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "language preferences could not be loaded"})
			return
		}
		writeJSON(w, http.StatusOK, result)
		return
	}
	if !requestHasJSONContentType(r) {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "application/json is required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input UserPreferences
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid language preference"})
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF || !supportedLanguage(input.Language) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "language must be en, ru, es or ar"})
		return
	}
	if err := s.rt.userPreferences.SetLanguage(r.Context(), identity.Email, identity.AuthSource, input.Language); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "language preference could not be saved"})
		return
	}
	writeJSON(w, http.StatusOK, input)
}
