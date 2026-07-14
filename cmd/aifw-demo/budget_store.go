package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/aifw/aifw/internal/sharedstore"
)

const (
	maxBudgetCounterKeyBytes = 512
	budgetPruneEvery         = uint64(1024)
	budgetPruneBatch         = 2048
	budgetPruneTimeout       = 250 * time.Millisecond
)

// postgresBudgetStore keeps role-budget admission atomic across process
// restarts and multiple gateway replicas. The table is installed by migration
// 36 before this store is constructed.
type postgresBudgetStore struct {
	db          *sql.DB
	logger      *slog.Logger
	mutations   atomic.Uint64
	pruneActive atomic.Bool
}

func newPostgresBudgetStore(db *sql.DB, logger *slog.Logger) (*postgresBudgetStore, error) {
	if db == nil {
		return nil, errors.New("budget store: database is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &postgresBudgetStore{db: db, logger: logger}, nil
}

func (s *postgresBudgetStore) IncrBy(ctx context.Context, key string, n int64) (int64, error) {
	if err := validateBudgetCounterKey(key); err != nil {
		return 0, err
	}
	var value int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO demo.gateway_budget_counters
			(counter_key, counter_value, expires_at, updated_at)
		VALUES ($1, $2, NULL, CURRENT_TIMESTAMP)
		ON CONFLICT (counter_key) DO UPDATE SET
			counter_value = CASE
				WHEN demo.gateway_budget_counters.expires_at IS NOT NULL
				 AND demo.gateway_budget_counters.expires_at <= CURRENT_TIMESTAMP
				THEN EXCLUDED.counter_value
				ELSE demo.gateway_budget_counters.counter_value + EXCLUDED.counter_value
			END,
			expires_at = CASE
				WHEN demo.gateway_budget_counters.expires_at IS NOT NULL
				 AND demo.gateway_budget_counters.expires_at <= CURRENT_TIMESTAMP
				THEN NULL
				ELSE demo.gateway_budget_counters.expires_at
			END,
			updated_at = CURRENT_TIMESTAMP
		RETURNING counter_value`, key, n).Scan(&value)
	if err != nil {
		return 0, fmt.Errorf("budget store: increment: %w", err)
	}
	s.maybePruneExpired()
	return value, nil
}

func (s *postgresBudgetStore) GetCounter(ctx context.Context, key string) (int64, error) {
	if err := validateBudgetCounterKey(key); err != nil {
		return 0, err
	}
	var value int64
	err := s.db.QueryRowContext(ctx, `
		SELECT CASE
			WHEN expires_at IS NOT NULL AND expires_at <= CURRENT_TIMESTAMP THEN 0
			ELSE counter_value
		END
		FROM demo.gateway_budget_counters
		WHERE counter_key = $1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("budget store: get counter: %w", err)
	}
	return value, nil
}

func (s *postgresBudgetStore) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if err := validateBudgetCounterKey(key); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `
		UPDATE demo.gateway_budget_counters
		SET expires_at = CURRENT_TIMESTAMP + ($2 * INTERVAL '1 microsecond'),
			updated_at = CURRENT_TIMESTAMP
		WHERE counter_key = $1
		  AND (expires_at IS NULL OR expires_at > CURRENT_TIMESTAMP)`, key, durationMicroseconds(ttl))
	if err != nil {
		return fmt.Errorf("budget store: expire: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("budget store: inspect expire result: %w", err)
	}
	if rows == 0 {
		return sharedstore.ErrNotFound
	}
	return nil
}

func (s *postgresBudgetStore) SlidingWindowIncr(ctx context.Context, key string, window time.Duration) (int64, error) {
	if err := validateBudgetCounterKey(key); err != nil {
		return 0, err
	}
	var value int64
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO demo.gateway_budget_counters
			(counter_key, counter_value, expires_at, updated_at)
		VALUES ($1, 1, CURRENT_TIMESTAMP + ($2 * INTERVAL '1 microsecond'), CURRENT_TIMESTAMP)
		ON CONFLICT (counter_key) DO UPDATE SET
			counter_value = CASE
				WHEN demo.gateway_budget_counters.expires_at IS NULL
				  OR demo.gateway_budget_counters.expires_at <= CURRENT_TIMESTAMP
				THEN 1
				ELSE demo.gateway_budget_counters.counter_value + 1
			END,
			expires_at = CASE
				WHEN demo.gateway_budget_counters.expires_at IS NULL
				  OR demo.gateway_budget_counters.expires_at <= CURRENT_TIMESTAMP
				THEN EXCLUDED.expires_at
				ELSE demo.gateway_budget_counters.expires_at
			END,
			updated_at = CURRENT_TIMESTAMP
		RETURNING counter_value`, key, durationMicroseconds(window)).Scan(&value)
	if err != nil {
		return 0, fmt.Errorf("budget store: sliding-window increment: %w", err)
	}
	s.maybePruneExpired()
	return value, nil
}

// maybePruneExpired amortizes cleanup across successful counter mutations.
// It is deliberately best-effort: a cleanup failure cannot turn an otherwise
// valid budget decision into an outage. Both work and latency are bounded.
func (s *postgresBudgetStore) maybePruneExpired() {
	if !s.pruneDue() || !s.pruneActive.CompareAndSwap(false, true) {
		return
	}
	defer s.pruneActive.Store(false)

	ctx, cancel := context.WithTimeout(context.Background(), budgetPruneTimeout)
	defer cancel()
	deleted, err := s.pruneExpired(ctx, budgetPruneBatch)
	if err != nil {
		s.logger.Warn("role_budget_prune_failed", "error", err)
		return
	}
	if deleted > 0 {
		s.logger.Debug("role_budget_pruned", "rows", deleted)
	}
}

func (s *postgresBudgetStore) pruneDue() bool {
	return s.mutations.Add(1)%budgetPruneEvery == 0
}

func (s *postgresBudgetStore) pruneExpired(ctx context.Context, limit int) (int64, error) {
	if limit <= 0 || limit > budgetPruneBatch {
		return 0, fmt.Errorf("budget store: prune limit must be between 1 and %d", budgetPruneBatch)
	}
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM demo.gateway_budget_counters AS counter
		USING (
			SELECT candidate.counter_key
			FROM demo.gateway_budget_counters AS candidate
			WHERE candidate.expires_at IS NOT NULL
			  AND candidate.expires_at <= CURRENT_TIMESTAMP
			ORDER BY candidate.expires_at, candidate.counter_key
			LIMIT $1
			FOR UPDATE SKIP LOCKED
		) AS expired
		WHERE counter.counter_key = expired.counter_key`, limit)
	if err != nil {
		return 0, fmt.Errorf("budget store: prune expired counters: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("budget store: inspect prune result: %w", err)
	}
	return deleted, nil
}

func validateBudgetCounterKey(key string) error {
	if key == "" {
		return errors.New("budget store: key is required")
	}
	if len(key) > maxBudgetCounterKeyBytes {
		return fmt.Errorf("budget store: key exceeds %d bytes", maxBudgetCounterKeyBytes)
	}
	return nil
}

func durationMicroseconds(value time.Duration) int64 {
	micros := value.Microseconds()
	if value > 0 && micros == 0 {
		return 1
	}
	if value < 0 && micros == 0 {
		return -1
	}
	return micros
}
