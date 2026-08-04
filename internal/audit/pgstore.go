package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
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
	_, err := s.insertCanonicalBatch(ctx, records)
	return err
}

// insertCanonicalBatch returns the exact newly inserted records and final
// tenant heads computed while the database locks are held. Existing identical
// IDs are successful replays but are deliberately omitted from inserted.
func (s *PGAuditStore) insertCanonicalBatch(ctx context.Context, records []Record) (canonicalBatchResult, error) {
	var result canonicalBatchResult
	if len(records) == 0 {
		return result, nil
	}
	for i := range records {
		if err := ValidateRecord(&records[i]); err != nil {
			return result, fmt.Errorf("audit pgstore: %w", err)
		}
		if _, err := uuid.Parse(records[i].ID); err != nil {
			return result, fmt.Errorf("audit pgstore: %w: record id %q is not a UUID", ErrInvalidRecord, records[i].ID)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, s.writeTimeout)
	defer cancel()

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return result, fmt.Errorf("audit pgstore: begin tx: %w", err)
	}
	defer tx.Rollback(context.Background())

	// Serialize writers by tenant inside the same transaction that inserts the
	// records. This prevents two gateway processes from reading the same chain
	// head and creating sibling branches. Locks are acquired in sorted order to
	// avoid deadlocks for batches containing multiple tenants.
	tenantSet := make(map[string]struct{})
	for _, r := range records {
		tenantSet[r.Tenant] = struct{}{}
	}
	tenants := make([]string, 0, len(tenantSet))
	for tenant := range tenantSet {
		tenants = append(tenants, tenant)
	}
	sort.Strings(tenants)

	heads := make(map[string][]byte, len(tenants))
	for _, tenant := range tenants {
		lockKey := "aifw:audit:" + tenant
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
			return result, fmt.Errorf("audit pgstore: lock tenant %s: %w", tenant, err)
		}

		var head []byte
		err := tx.QueryRow(ctx, `
			SELECT a.this_hash
			FROM audit_records a
			WHERE a.tenant=$1
			  AND NOT EXISTS (
			    SELECT 1 FROM audit_records b
			    WHERE b.tenant = a.tenant AND b.prev_hash = a.this_hash
			  )
			ORDER BY a.ts DESC, a.id DESC
			LIMIT 1`, tenant).Scan(&head)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return result, fmt.Errorf("audit pgstore: load locked chain head for %s: %w", tenant, err)
		}
		if err == nil {
			heads[tenant] = head
		}
	}

	insertedByID := make(map[string]Record, len(records))
	inserted := make([]Record, 0, len(records))
	for _, r := range records {
		if prior, duplicate := insertedByID[r.ID]; duplicate {
			if prior.Tenant != r.Tenant {
				return result, fmt.Errorf("audit pgstore: %w: duplicate record id %s spans tenants", ErrInvalidRecord, r.ID)
			}
			if !recordMatchesCanonicalReplay(r, prior.Ts, prior.SourceIPHMAC, prior.PrevHash, prior.ThisHash, prior.HashVersion) {
				return result, fmt.Errorf("audit pgstore: %w: duplicate record id %s has conflicting content", ErrInvalidRecord, r.ID)
			}
			continue
		}

		// Stable record IDs make client retries idempotent. This also resolves an
		// ambiguous commit: if the prior commit succeeded but its acknowledgement
		// was lost, retrying the batch observes the durable row and succeeds.
		var existingTenant string
		var existingTs time.Time
		var existingHashVersion int
		var existingSourceIP, existingPrev, existingHash []byte
		err := tx.QueryRow(ctx, `SELECT tenant, ts, source_ip_hmac, prev_hash, this_hash, hash_version FROM audit_records WHERE id=$1`, r.ID).
			Scan(&existingTenant, &existingTs, &existingSourceIP, &existingPrev, &existingHash, &existingHashVersion)
		if err == nil {
			if existingTenant != r.Tenant {
				return result, fmt.Errorf("audit pgstore: record %s already belongs to tenant %s", r.ID, existingTenant)
			}
			if !recordMatchesCanonicalReplay(r, existingTs, existingSourceIP, existingPrev, existingHash, existingHashVersion) {
				return result, fmt.Errorf("audit pgstore: %w: replayed record id %s has conflicting content", ErrInvalidRecord, r.ID)
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return result, fmt.Errorf("audit pgstore: check existing record %s: %w", r.ID, err)
		}

		r.Ts = r.Ts.UTC().Truncate(time.Microsecond)
		r.ToolsRequested = nilToEmpty(r.ToolsRequested)
		r.ToolsStripped = nilToEmpty(r.ToolsStripped)
		r.DetectionRulesMatched = nilToEmpty(r.DetectionRulesMatched)
		if r.ToolCallsEmitted == nil {
			r.ToolCallsEmitted = []ToolCallEntry{}
		}
		r.HashVersion = CurrentHashVersion
		// The database head is authoritative. Incoming hashes may have been
		// computed by another process against a stale snapshot.
		r.PrevHash = heads[r.Tenant]
		hash, err := r.ComputeHash()
		if err != nil {
			return result, fmt.Errorf("audit pgstore: compute hash %s: %w", r.ID, err)
		}
		r.ThisHash = hash
		heads[r.Tenant] = hash
		insertedByID[r.ID] = r

		toolCalls, err := json.Marshal(r.ToolCallsEmitted)
		if err != nil {
			return result, fmt.Errorf("audit pgstore: marshal tool_calls_emitted: %w", err)
		}
		persistedOutcomes := r.RuleOutcomes
		if persistedOutcomes == nil {
			persistedOutcomes = []RuleOutcome{}
		}
		ruleOutcomesJSON, err := json.Marshal(persistedOutcomes)
		if err != nil {
			return result, fmt.Errorf("audit pgstore: marshal rule_outcomes: %w", err)
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO audit_records (
				id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
				session_id, role, policy_version, catalog_version, model,
				tools_requested, tools_stripped, tool_calls_emitted,
				detection_verdict, detection_rules_matched, rule_outcomes,
				verdict, verdict_source, verdict_reason_code,
				latency_ms, prev_hash, this_hash, hash_version
			) VALUES (
				$1,$2,$3,$4,$5,$6,
				$7,$8,$9,$10,$11,
				$12,$13,$14,
				$15,$16,$17,
				$18,$19,$20,
				$21,$22,$23,$24
			)`,
			r.ID, r.Ts, r.Tenant, r.IdentityHMAC, r.AuthMethod, r.SourceIPHMAC,
			r.SessionID, r.Role, r.PolicyVersion, r.CatalogVersion, r.Model,
			r.ToolsRequested, r.ToolsStripped, toolCalls,
			r.DetectionVerdict, r.DetectionRulesMatched, ruleOutcomesJSON,
			r.Verdict, r.VerdictSource, r.VerdictReasonCode,
			r.LatencyMs, r.PrevHash, r.ThisHash, r.HashVersion,
		)
		if err != nil {
			return result, fmt.Errorf("audit pgstore: insert record %s: %w", r.ID, err)
		}
		if tag.RowsAffected() != 1 {
			return result, fmt.Errorf("audit pgstore: insert record %s affected %d rows", r.ID, tag.RowsAffected())
		}
		inserted = append(inserted, r)
	}
	if err := tx.Commit(ctx); err != nil {
		return result, fmt.Errorf("audit pgstore: commit: %w", err)
	}
	result.inserted = inserted
	result.heads = cloneChainHeads(heads)
	return result, nil
}

func recordMatchesCanonicalReplay(record Record, ts time.Time, sourceIP, prevHash, thisHash []byte, hashVersion int) bool {
	// Timestamp and source IP describe the first accepted transport, not the
	// logical event. Keep those canonical values when an acknowledgement is lost
	// and the same stable event ID is retried over a later connection.
	record.Ts = ts.UTC().Truncate(time.Microsecond)
	record.SourceIPHMAC = append([]byte(nil), sourceIP...)
	record.ToolsRequested = nilToEmpty(record.ToolsRequested)
	record.ToolsStripped = nilToEmpty(record.ToolsStripped)
	record.DetectionRulesMatched = nilToEmpty(record.DetectionRulesMatched)
	if record.ToolCallsEmitted == nil {
		record.ToolCallsEmitted = []ToolCallEntry{}
	}
	record.HashVersion = hashVersion
	record.PrevHash = prevHash
	hash, err := record.ComputeHash()
	return err == nil && bytes.Equal(hash, thisHash)
}

func cloneChainHeads(heads map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(heads))
	for tenant, hash := range heads {
		out[tenant] = append([]byte(nil), hash...)
	}
	return out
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
	Search  string // optional metadata search
	Limit   int
	Offset  int
}

// QueryRecords returns paginated audit records matching q plus the total count.
func (s *PGAuditStore) QueryRecords(ctx context.Context, q RecordQuery) ([]Record, int, error) {
	ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()
	return queryRecords(ctx, s.pool, q)
}

// DiagnoseRecord returns a sanitized, record-level chain explanation. The
// exact row is selected by tenant and UUID, and no canonical record contents or
// complete hashes are included in the returned diagnostic.
func (s *PGAuditStore) DiagnoseRecord(ctx context.Context, tenant, recordID string) (ChainRecordDiagnostic, error) {
	ctx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()

	// Production diagnostics must be usable before migration 43 is applied.
	// Converting the row to JSON lets a missing hash_version key fall back to
	// legacy v1 without issuing a schema write or maintaining two query shapes.
	row := s.pool.QueryRow(ctx, `
		SELECT id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
		       session_id, role, policy_version, catalog_version, model,
		       tools_requested, tools_stripped, tool_calls_emitted,
		       detection_verdict, detection_rules_matched, rule_outcomes,
		       verdict, verdict_source, verdict_reason_code,
		       latency_ms, prev_hash, this_hash,
		       COALESCE((to_jsonb(audit_records)->>'hash_version')::smallint, 1)
		FROM audit_records
		WHERE tenant=$1 AND id=$2`, tenant, recordID)
	record, err := scanAuditRecord(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ChainRecordDiagnostic{}, fmt.Errorf("audit pgstore: record %s: %w", recordID, pgx.ErrNoRows)
		}
		return ChainRecordDiagnostic{}, fmt.Errorf("audit pgstore: diagnose record %s: %w", recordID, err)
	}

	predecessorFound := len(record.PrevHash) == 0
	if len(record.PrevHash) > 0 {
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM audit_records
			WHERE tenant=$1 AND this_hash=$2 AND id<>$3
		)`, tenant, record.PrevHash, record.ID).Scan(&predecessorFound); err != nil {
			return ChainRecordDiagnostic{}, fmt.Errorf("audit pgstore: diagnose predecessor %s: %w", recordID, err)
		}
	}

	var successorCount int
	if err := s.pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_records
		WHERE tenant=$1 AND prev_hash=$2 AND id<>$3`, tenant, record.ThisHash, record.ID).Scan(&successorCount); err != nil {
		return ChainRecordDiagnostic{}, fmt.Errorf("audit pgstore: diagnose successors %s: %w", recordID, err)
	}
	return DiagnoseRecord(record, predecessorFound, successorCount), nil
}

type recordQueryExecutor interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type recordScanner interface {
	Scan(...any) error
}

func scanAuditRecord(row recordScanner) (Record, error) {
	var record Record
	var toolCallsJSON, ruleOutcomesJSON []byte
	var sessionID, model pgtype.Text
	if err := row.Scan(
		&record.ID, &record.Ts, &record.Tenant, &record.IdentityHMAC, &record.AuthMethod, &record.SourceIPHMAC,
		&sessionID, &record.Role, &record.PolicyVersion, &record.CatalogVersion, &model,
		&record.ToolsRequested, &record.ToolsStripped, &toolCallsJSON,
		&record.DetectionVerdict, &record.DetectionRulesMatched, &ruleOutcomesJSON,
		&record.Verdict, &record.VerdictSource, &record.VerdictReasonCode,
		&record.LatencyMs, &record.PrevHash, &record.ThisHash, &record.HashVersion,
	); err != nil {
		return Record{}, err
	}
	if sessionID.Valid {
		record.SessionID = sessionID.String
	}
	if model.Valid {
		record.Model = model.String
	}
	// These JSON values are part of the canonical audit hash. Decode failures
	// are corruption and must never be rendered as empty values.
	if len(toolCallsJSON) > 0 {
		if err := json.Unmarshal(toolCallsJSON, &record.ToolCallsEmitted); err != nil {
			return Record{}, fmt.Errorf("unmarshal tool_calls_emitted for %s: %w", record.ID, err)
		}
	}
	if len(ruleOutcomesJSON) > 0 {
		if err := json.Unmarshal(ruleOutcomesJSON, &record.RuleOutcomes); err != nil {
			return Record{}, fmt.Errorf("unmarshal rule_outcomes for %s: %w", record.ID, err)
		}
	}
	return record, nil
}

// queryRecords runs one page against either the pool or a caller-owned
// transaction. The latter lets a full chain scan share one repeatable-read
// snapshot while audit writers continue appending records.
func queryRecords(ctx context.Context, db recordQueryExecutor, q RecordQuery) ([]Record, int, error) {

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
		if q.Verdict == "monitor" {
			conds = append(conds, "verdict IN ('would_block', 'observe', 'monitor')")
		} else {
			conds = append(conds, fmt.Sprintf("verdict=$%d", n))
			args = append(args, q.Verdict)
			n++
		}
	}
	if q.Role != "" {
		conds = append(conds, fmt.Sprintf("role=$%d", n))
		args = append(args, q.Role)
		n++
	}
	if q.Search != "" {
		conds = append(conds, fmt.Sprintf(`(
			POSITION(LOWER($%[1]d) IN LOWER(verdict_reason_code)) > 0
			OR POSITION(LOWER($%[1]d) IN LOWER(role)) > 0
			OR POSITION(LOWER($%[1]d) IN LOWER(COALESCE(model, ''))) > 0
			OR POSITION(LOWER($%[1]d) IN LOWER(verdict_source)) > 0
			OR POSITION(LOWER($%[1]d) IN LOWER(auth_method)) > 0
			OR POSITION(LOWER($%[1]d) IN LOWER(array_to_string(detection_rules_matched, ' '))) > 0
			OR EXISTS (
				SELECT 1 FROM jsonb_array_elements(rule_outcomes) AS outcome
				WHERE POSITION(LOWER($%[1]d) IN LOWER(outcome->>'rule_id')) > 0
			)
		)`, n))
		args = append(args, q.Search)
		n++
	}

	where := "WHERE " + strings.Join(conds, " AND ")

	// Count total.
	var total int
	if err := db.QueryRow(ctx,
		"SELECT COUNT(*) FROM audit_records "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("audit pgstore: count: %w", err)
	}

	// Fetch page.
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	pageArgs := append(args, limit, q.Offset)
	rows, err := db.Query(ctx, `
		SELECT id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
		       session_id, role, policy_version, catalog_version, model,
		       tools_requested, tools_stripped, tool_calls_emitted,
		       detection_verdict, detection_rules_matched, rule_outcomes,
		       verdict, verdict_source, verdict_reason_code,
		       latency_ms, prev_hash, this_hash, hash_version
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
		r, err := scanAuditRecord(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("audit pgstore: scan: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("audit pgstore: rows: %w", err)
	}
	return out, total, nil
}

type transactionRecordQuerier struct {
	tx pgx.Tx
}

func (q transactionRecordQuerier) QueryRecords(ctx context.Context, query RecordQuery) ([]Record, int, error) {
	return queryRecords(ctx, q.tx, query)
}

// ScanChain verifies a stable database snapshot. QueryRecords intentionally
// remains a lightweight page API for dashboard tables, while chain scans need
// all count and page reads to observe the same committed record set.
func (s *PGAuditStore) ScanChain(
	ctx context.Context,
	q RecordQuery,
	pageSize int,
	visit func(Record),
) (ChainScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return ChainScanResult{}, fmt.Errorf("audit pgstore: begin chain snapshot: %w", err)
	}
	defer tx.Rollback(context.Background())

	result, err := ScanChain(ctx, transactionRecordQuerier{tx: tx}, q, pageSize, visit)
	if err != nil {
		return ChainScanResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ChainScanResult{}, fmt.Errorf("audit pgstore: commit chain snapshot: %w", err)
	}
	return result, nil
}

// AuditStats holds aggregate counts for a tenant time window.
type AuditStats struct {
	TotalRequests    int           `json:"total_requests"`
	AllowCount       int           `json:"allow_count"`
	BlockCount       int           `json:"block_count"`
	MonitorCount     int           `json:"monitor_count"`
	RestrictedCount  int           `json:"restricted_count"`
	ErrorCount       int           `json:"error_count"`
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
			COUNT(*) FILTER (WHERE verdict IN ('would_block', 'observe', 'monitor')) AS monitor_count,
			COUNT(*) FILTER (WHERE verdict='restrict')                 AS restricted_count,
			COUNT(*) FILTER (WHERE verdict='error')                    AS error_count,
			COUNT(DISTINCT identity_hmac)                              AS unique_identities,
			COUNT(*) FILTER (WHERE detection_verdict='attack')         AS attack_attempts,
			COALESCE(AVG(latency_ms) FILTER (WHERE latency_ms > 0), 0)::int AS avg_latency,
			COALESCE(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY latency_ms) FILTER (WHERE latency_ms > 0), 0)::int AS p95_latency
		FROM audit_records
		WHERE tenant=$1 AND ts>=$2 AND ts<$3`,
		tenant, from, to,
	).Scan(
		&st.TotalRequests, &st.AllowCount, &st.BlockCount, &st.MonitorCount,
		&st.RestrictedCount, &st.ErrorCount, &st.UniqueIdentities, &st.AttackAttempts,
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
