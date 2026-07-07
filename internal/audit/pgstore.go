package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGAuditStore is a PostgreSQL-backed implementation of AuditStore.
// It also exposes QueryRecords and AggregateStats for the dashboard and
// compliance reporter.
type PGAuditStore struct {
	pool         *pgxpool.Pool
	writeTimeout time.Duration
	readTimeout  time.Duration
}

// NewPGAuditStore returns a PGAuditStore backed by pool.
func NewPGAuditStore(pool *pgxpool.Pool) *PGAuditStore {
	return &PGAuditStore{
		pool:         pool,
		writeTimeout: 5 * time.Second,
		readTimeout:  5 * time.Second,
	}
}

// InsertBatch inserts records in a single transaction.
// Implements AuditStore.
func (s *PGAuditStore) InsertBatch(ctx context.Context, records []Record) error {
	if len(records) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.writeTimeout)
	defer cancel()

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return fmt.Errorf("audit pgstore: begin tx: %w", err)
	}
	defer tx.Rollback(context.Background())

	heads := make(map[string][]byte)
	for _, r := range records {
		r.Ts = r.Ts.UTC().Truncate(time.Microsecond)
		r.ToolsRequested = nilToEmpty(r.ToolsRequested)
		r.ToolsStripped = nilToEmpty(r.ToolsStripped)
		r.DetectionRulesMatched = nilToEmpty(r.DetectionRulesMatched)
		if r.ToolCallsEmitted == nil {
			r.ToolCallsEmitted = []ToolCallEntry{}
		}
		if head, ok := heads[r.Tenant]; ok {
			r.PrevHash = head
		}
		hash, err := r.ComputeHash()
		if err != nil {
			return fmt.Errorf("audit pgstore: compute hash %s: %w", r.ID, err)
		}
		r.ThisHash = hash
		heads[r.Tenant] = hash

		toolCalls, err := json.Marshal(r.ToolCallsEmitted)
		if err != nil {
			return fmt.Errorf("audit pgstore: marshal tool_calls_emitted: %w", err)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO audit_records (
				id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
				session_id, role, policy_version, catalog_version, model,
				tools_requested, tools_stripped, tool_calls_emitted,
				detection_verdict, detection_rules_matched,
				verdict, verdict_source, verdict_reason_code,
				latency_ms, prev_hash, this_hash
			) VALUES (
				$1,$2,$3,$4,$5,$6,
				$7,$8,$9,$10,$11,
				$12,$13,$14,
				$15,$16,
				$17,$18,$19,
				$20,$21,$22
			)`,
			r.ID, r.Ts, r.Tenant, r.IdentityHMAC, r.AuthMethod, r.SourceIPHMAC,
			r.SessionID, r.Role, r.PolicyVersion, r.CatalogVersion, r.Model,
			r.ToolsRequested, r.ToolsStripped, toolCalls,
			r.DetectionVerdict, r.DetectionRulesMatched,
			r.Verdict, r.VerdictSource, r.VerdictReasonCode,
			r.LatencyMs, r.PrevHash, r.ThisHash,
		)
		if err != nil {
			return fmt.Errorf("audit pgstore: insert record %s: %w", r.ID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("audit pgstore: commit: %w", err)
	}
	return nil
}

// LastHash returns the most recent this_hash for tenant, or nil if no records
// exist yet. Implements AuditStore.
func (s *PGAuditStore) LastHash(ctx context.Context, tenant string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()

	var hash []byte
	err := s.pool.QueryRow(ctx, `
		SELECT a.this_hash
		FROM audit_records a
		WHERE a.tenant=$1
		  AND NOT EXISTS (
		    SELECT 1 FROM audit_records b
		    WHERE b.tenant = a.tenant AND b.prev_hash = a.this_hash
		  )
		ORDER BY a.ts DESC, a.id DESC
		LIMIT 1`, tenant).Scan(&hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("audit pgstore: last hash: %w", err)
	}
	return hash, nil
}

// RecordQuery defines filters and pagination for QueryRecords.
type RecordQuery struct {
	Tenant  string
	From    time.Time
	To      time.Time
	Verdict string // optional
	Role    string // optional
	Limit   int
	Offset  int
}

// QueryRecords returns paginated audit records matching q plus the total count.
func (s *PGAuditStore) QueryRecords(ctx context.Context, q RecordQuery) ([]Record, int, error) {
	ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()

	// Build WHERE clause dynamically.
	var conds []string
	var args []any
	n := 1

	conds = append(conds, fmt.Sprintf("tenant=$%d", n))
	args = append(args, q.Tenant)
	n++

	if !q.From.IsZero() {
		conds = append(conds, fmt.Sprintf("ts>=$%d", n))
		args = append(args, q.From)
		n++
	}
	if !q.To.IsZero() {
		conds = append(conds, fmt.Sprintf("ts<$%d", n))
		args = append(args, q.To)
		n++
	}
	if q.Verdict != "" {
		conds = append(conds, fmt.Sprintf("verdict=$%d", n))
		args = append(args, q.Verdict)
		n++
	}
	if q.Role != "" {
		conds = append(conds, fmt.Sprintf("role=$%d", n))
		args = append(args, q.Role)
		n++
	}

	where := "WHERE " + strings.Join(conds, " AND ")

	// Count total.
	var total int
	if err := s.pool.QueryRow(ctx,
		"SELECT COUNT(*) FROM audit_records "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("audit pgstore: count: %w", err)
	}

	// Fetch page.
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	pageArgs := append(args, limit, q.Offset)
	rows, err := s.pool.Query(ctx, `
		SELECT id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
		       session_id, role, policy_version, catalog_version, model,
		       tools_requested, tools_stripped, tool_calls_emitted,
		       detection_verdict, detection_rules_matched,
		       verdict, verdict_source, verdict_reason_code,
		       latency_ms, prev_hash, this_hash
		FROM audit_records
		`+where+`
		ORDER BY ts DESC, id DESC
		LIMIT $`+fmt.Sprintf("%d", n)+` OFFSET $`+fmt.Sprintf("%d", n+1),
		pageArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("audit pgstore: query: %w", err)
	}
	defer rows.Close()

	var out []Record
	for rows.Next() {
		var r Record
		var toolCallsJSON []byte
		if err := rows.Scan(
			&r.ID, &r.Ts, &r.Tenant, &r.IdentityHMAC, &r.AuthMethod, &r.SourceIPHMAC,
			&r.SessionID, &r.Role, &r.PolicyVersion, &r.CatalogVersion, &r.Model,
			&r.ToolsRequested, &r.ToolsStripped, &toolCallsJSON,
			&r.DetectionVerdict, &r.DetectionRulesMatched,
			&r.Verdict, &r.VerdictSource, &r.VerdictReasonCode,
			&r.LatencyMs, &r.PrevHash, &r.ThisHash,
		); err != nil {
			return nil, 0, fmt.Errorf("audit pgstore: scan: %w", err)
		}
		// tool_calls_emitted is part of the canonical audit hash — a decode
		// failure means the row is corrupt/tampered and must surface loudly,
		// not silently render as an empty list.
		if len(toolCallsJSON) > 0 {
			if err := json.Unmarshal(toolCallsJSON, &r.ToolCallsEmitted); err != nil {
				return nil, 0, fmt.Errorf("audit pgstore: unmarshal tool_calls_emitted for %s: %w", r.ID, err)
			}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("audit pgstore: rows: %w", err)
	}
	return out, total, nil
}

// AuditStats holds aggregate counts for a tenant time window.
type AuditStats struct {
	TotalRequests    int           `json:"total_requests"`
	AllowCount       int           `json:"allow_count"`
	BlockCount       int           `json:"block_count"`
	RestrictedCount  int           `json:"restricted_count"`
	UniqueIdentities int           `json:"unique_identities"`
	AttackAttempts   int           `json:"attack_attempts"`
	AvgLatencyMs     int           `json:"avg_latency_ms"`
	P95LatencyMs     int           `json:"p95_latency_ms"`
	TopBlockReasons  []ReasonCount `json:"top_block_reasons"`
	TopRoles         []RoleCount   `json:"top_roles"`
}

// ReasonCount pairs a verdict reason code with its occurrence count.
type ReasonCount struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

// RoleCount pairs a role name with its occurrence count.
type RoleCount struct {
	Role  string `json:"role"`
	Count int    `json:"count"`
}

// AggregateStats computes aggregate metrics for tenant over [from, to).
func (s *PGAuditStore) AggregateStats(ctx context.Context, tenant string, from, to time.Time) (*AuditStats, error) {
	ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()

	var st AuditStats
	err := s.pool.QueryRow(ctx, `
		SELECT
			COUNT(*)                                                   AS total,
			COUNT(*) FILTER (WHERE verdict='allow')                    AS allow_count,
			COUNT(*) FILTER (WHERE verdict='block')                    AS block_count,
			COUNT(*) FILTER (WHERE verdict='restrict')                 AS restricted_count,
			COUNT(DISTINCT identity_hmac)                              AS unique_identities,
			COUNT(*) FILTER (WHERE detection_verdict='attack')         AS attack_attempts,
			COALESCE(AVG(latency_ms) FILTER (WHERE latency_ms > 0), 0)::int AS avg_latency,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE latency_ms > 0), 0)::int AS p95_latency
		FROM audit_records
		WHERE tenant=$1 AND ts>=$2 AND ts<$3`,
		tenant, from, to,
	).Scan(
		&st.TotalRequests, &st.AllowCount, &st.BlockCount,
		&st.RestrictedCount, &st.UniqueIdentities, &st.AttackAttempts,
		&st.AvgLatencyMs, &st.P95LatencyMs,
	)
	if err != nil {
		return nil, fmt.Errorf("audit pgstore: aggregate stats: %w", err)
	}

	// Top 10 block reasons.
	rows, err := s.pool.Query(ctx, `
		SELECT verdict_reason_code, COUNT(*) AS cnt
		FROM audit_records
		WHERE tenant=$1 AND ts>=$2 AND ts<$3
		  AND verdict_reason_code <> ''
		GROUP BY verdict_reason_code
		ORDER BY cnt DESC
		LIMIT 10`,
		tenant, from, to)
	if err != nil {
		return nil, fmt.Errorf("audit pgstore: top block reasons: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rc ReasonCount
		if err := rows.Scan(&rc.Code, &rc.Count); err != nil {
			return nil, fmt.Errorf("audit pgstore: scan reason: %w", err)
		}
		st.TopBlockReasons = append(st.TopBlockReasons, rc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit pgstore: reason rows: %w", err)
	}
	rows.Close()

	// Top 10 roles.
	roleRows, err := s.pool.Query(ctx, `
		SELECT role, COUNT(*) AS cnt
		FROM audit_records
		WHERE tenant=$1 AND ts>=$2 AND ts<$3
		GROUP BY role
		ORDER BY cnt DESC
		LIMIT 10`,
		tenant, from, to)
	if err != nil {
		return nil, fmt.Errorf("audit pgstore: top roles: %w", err)
	}
	defer roleRows.Close()
	for roleRows.Next() {
		var rc RoleCount
		if err := roleRows.Scan(&rc.Role, &rc.Count); err != nil {
			return nil, fmt.Errorf("audit pgstore: scan role: %w", err)
		}
		st.TopRoles = append(st.TopRoles, rc)
	}
	if err := roleRows.Err(); err != nil {
		return nil, fmt.Errorf("audit pgstore: role rows: %w", err)
	}

	return &st, nil
}

// AggregateByRole returns per-role interaction stats for tenant over [from, to).
func (s *PGAuditStore) AggregateByRole(ctx context.Context, tenant string, from, to time.Time) ([]RoleStats, error) {
	ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()

	rows, err := s.pool.Query(ctx, `
		SELECT role,
			COUNT(*)                                            AS interactions,
			COUNT(DISTINCT identity_hmac)                       AS unique_users,
			COUNT(*) FILTER (WHERE verdict='block')             AS blocked,
			COUNT(*) FILTER (WHERE detection_verdict='attack')  AS attacks,
			MIN(ts)                                             AS first_seen,
			MAX(ts)                                             AS last_seen
		FROM audit_records
		WHERE tenant=$1 AND ts>=$2 AND ts<$3
		GROUP BY role
		ORDER BY interactions DESC`,
		tenant, from, to)
	if err != nil {
		return nil, fmt.Errorf("audit pgstore: aggregate by role: %w", err)
	}
	defer rows.Close()

	var out []RoleStats
	for rows.Next() {
		var rs RoleStats
		if err := rows.Scan(&rs.Role, &rs.Interactions, &rs.UniqueUsers, &rs.Blocked, &rs.Attacks, &rs.FirstSeen, &rs.LastSeen); err != nil {
			return nil, fmt.Errorf("audit pgstore: scan role stats: %w", err)
		}
		out = append(out, rs)
	}
	return out, rows.Err()
}

// nilToEmpty ensures a nil string slice is sent as an empty array to Postgres
// (NOT NULL columns with DEFAULT '{}' still reject explicit NULLs from pgx).
func nilToEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// compile-time check: PGAuditStore implements AuditStore.
var _ AuditStore = (*PGAuditStore)(nil)
