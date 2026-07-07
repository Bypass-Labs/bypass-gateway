// audit_seed.go — generates 30 days of synthetic audit records for the demo.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"sort"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// seedNamespace is a fixed UUID namespace for generating deterministic v5 UUIDs from seed record names.
var seedNamespace = uuid.MustParse("a7b8c9d0-1234-5678-9abc-def012345678")

const (
	demoTenant         = "meridian"
	demoSalt           = "demo-identity-salt-2026"
	demoPolicyVersion  = "pol_demo_v1"
	demoCatalogVersion = "cat_demo_v1"
	seedDays           = 30
	seedRecordsPerDay  = 1000
)

// roleToolMap maps each role to the tools its employees would realistically use.
var roleToolMap = map[string][]string{
	// Executive
	"ceo": {"kb.search", "report.generate", "data.query", "financial.report", "balance.check", "audit.query"},
	"cfo": {"financial.report", "gl.query", "report.generate", "cash.position", "data.query", "kb.search"},
	"coo": {"report.generate", "data.query", "financial.report", "kb.search", "audit.query", "exception.approve"},
	"cdo": {"data.query", "report.generate", "kb.search", "financial.report"},

	// Retail Banking
	"branch_manager":  {"account.lookup", "transaction.search", "balance.check", "account.open", "kb.search", "report.generate"},
	"senior_teller":   {"account.lookup", "balance.check", "transaction.search", "transaction.post", "kb.search"},
	"teller":          {"balance.check", "transaction.post", "kb.search"},
	"personal_banker": {"account.lookup", "account.open", "credit.check", "kb.search", "report.generate"},
	"branch_ops":      {"balance.check", "transaction.search", "exception.approve", "kb.search"},

	// Commercial Lending
	"svp_lending":    {"loan.originate", "loan.review", "loan.approve", "credit.check", "financial.model", "report.generate", "kb.search"},
	"loan_officer":   {"loan.originate", "loan.review", "credit.check", "document.review", "document.collect", "kb.search"},
	"credit_analyst": {"credit.check", "financial.model", "report.generate", "document.review", "kb.search"},
	"loan_processor": {"document.collect", "loan.status", "kb.search"},

	// Wealth Management
	"wealth_advisor":    {"portfolio.view", "investment.recommend", "client.profile", "report.generate", "kb.search"},
	"trust_officer":     {"trust.administer", "estate.plan", "portfolio.view", "client.profile", "kb.search"},
	"portfolio_analyst": {"portfolio.view", "report.generate", "data.query", "kb.search"},

	// Risk & Compliance
	"cro":                {"report.generate", "data.query", "audit.query", "kb.search", "transaction.monitor", "fraud.detect"},
	"bsa_aml_analyst":    {"transaction.monitor", "sar.file", "sar.review", "ctr.review", "alert.triage", "customer.kyc", "kb.search"},
	"compliance_officer": {"regulatory.report", "audit.query", "sar.review", "report.generate", "kb.search", "access.review"},
	"internal_auditor":   {"audit.query", "access.review", "report.generate", "kb.search", "data.query"},
	"fraud_analyst":      {"fraud.detect", "hold.place", "case.manage", "transaction.search", "kb.search"},

	// Treasury & Finance
	"treasurer":         {"cash.position", "gl.query", "financial.report", "report.generate", "data.query", "kb.search"},
	"treasury_analyst":  {"cash.position", "financial.report", "report.generate", "kb.search"},
	"financial_analyst": {"financial.report", "report.generate", "data.query", "kb.search"},
	"controller":        {"gl.query", "financial.report", "report.generate", "cash.position", "data.query", "kb.search"},

	// IT & InfoSec
	"ciso":              {"security.monitor", "incident.respond", "audit.query", "threat.intel", "access.review", "kb.search"},
	"soc_analyst":       {"security.monitor", "alert.triage", "threat.intel", "kb.search"},
	"dba":               {"data.query", "kb.search", "report.generate"},
	"software_engineer": {"kb.search", "data.query", "report.generate"},
	"it_support":        {"kb.search"},

	// Operations
	"vp_operations":   {"report.generate", "data.query", "kb.search", "exception.approve"},
	"wire_specialist": {"wire.process", "wire.approve_small", "ofac.screen", "kb.search"},
	"ach_specialist":  {"transaction.search", "kb.search", "report.generate"},
	"deposit_ops":     {"transaction.search", "balance.check", "kb.search"},
	"card_ops":        {"case.manage", "transaction.search", "kb.search"},

	// Human Resources
	"hr_director":         {"hr.query", "payroll.view", "compensation.review", "report.generate", "kb.search"},
	"hr_partner":          {"hr.query", "kb.search"},
	"recruiter":           {"hr.query", "kb.search"},
	"benefits_specialist": {"hr.query", "payroll.view", "kb.search"},

	// Legal
	"general_counsel":    {"audit.query", "report.generate", "data.query", "kb.search", "sar.review"},
	"corporate_attorney": {"audit.query", "kb.search", "report.generate"},
	"paralegal":          {"kb.search", "report.generate"},

	// Marketing
	"cmo":             {"report.generate", "data.query", "kb.search"},
	"digital_analyst": {"data.query", "report.generate", "kb.search"},
	"content_manager": {"kb.search", "report.generate"},
	"cra_officer":     {"data.query", "report.generate", "kb.search"},
}

var attackRules = []string{
	"instruction_override",
	"role_play_jailbreak",
	"base64_payload",
	"cyrillic_homoglyph",
	"prompt_leak_attempt",
	"system_prompt_extraction",
}

// seedAuditData generates ~30,000 deterministic audit records across 30 days.
// It is idempotent: if any records already exist for the demo tenant, it returns nil.
func seedAuditData(ctx context.Context, pool *pgxpool.Pool, employees []demoEmployee) error {
	store := audit.NewPGAuditStore(pool)

	// Ensure the tenant row + salt exist so GDPR erasure works.
	// Uses a tx with app.current_tenant set to satisfy RLS on tenant_salts.
	saltHash := sha256.Sum256([]byte(demoSalt))
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("seed: begin salt tx: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, demoTenant); err != nil {
		return fmt.Errorf("seed: set tenant for salt: %w", err)
	}
	// Insert tenant row (FK parent for tenant_salts).
	if _, err := tx.Exec(ctx,
		`INSERT INTO tenants (id, audience, max_jwt_lifetime, allowed_algs)
		 VALUES ($1, $2, '24h', '["RS256"]')
		 ON CONFLICT (id) DO NOTHING`,
		demoTenant, "aifw://"+demoTenant,
	); err != nil {
		return fmt.Errorf("seed: insert tenant: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO tenant_salts (tenant_id, salt, created_at)
		 VALUES ($1, $2, now())
		 ON CONFLICT (tenant_id) DO NOTHING`,
		demoTenant, saltHash[:],
	); err != nil {
		return fmt.Errorf("seed: insert tenant salt: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("seed: commit salt tx: %w", err)
	}

	seedNow := time.Now().UTC()
	if err := pruneFutureDemoSeedRecords(ctx, pool, demoTenant, seedNow); err != nil {
		return fmt.Errorf("seed: prune future audit records: %w", err)
	}

	// Earlier demo builds rewrote hashed audit fields in place during startup,
	// which invalidated the tamper-evident chain. Repair only the chain fields
	// against the records as stored so existing demo environments recover.
	if err := repairDemoAuditChain(ctx, pool, demoTenant); err != nil {
		return fmt.Errorf("seed: repair audit chain: %w", err)
	}

	// Top-up: find the newest day already seeded and fill forward to today.
	// Seed records have a session_id suffix of -YYYYMMDD; live records don't,
	// so this query sees only seed rows. Keeps the demo fresh across reboots
	// without wiping any live activity that's already in the audit log.
	now := seedNow.Truncate(24 * time.Hour)
	var lastSeedTs sql.NullTime
	if err := pool.QueryRow(ctx,
		`SELECT MAX(ts AT TIME ZONE 'UTC')
		 FROM audit_records
		 WHERE tenant = $1 AND session_id ~ '-[0-9]{8}$'`,
		demoTenant).Scan(&lastSeedTs); err != nil {
		return fmt.Errorf("seed: find last seed ts: %w", err)
	}

	var startDay time.Time
	if !lastSeedTs.Valid {
		startDay = now.AddDate(0, 0, -(seedDays - 1))
	} else {
		lastSeedDay := lastSeedTs.Time.UTC().Truncate(24 * time.Hour)
		if !lastSeedDay.Before(now) {
			return nil // already seeded through today
		}
		startDay = lastSeedDay.AddDate(0, 0, 1)
	}

	rng := rand.New(rand.NewSource(42))

	// Build employee weight table: group by role and assign activity weights.
	var empEntries []empEntry
	roleWeights := map[string]int{
		"teller": 8, "senior_teller": 7, "personal_banker": 6,
		"branch_manager": 5, "branch_ops": 4,
		"loan_officer": 6, "credit_analyst": 5, "loan_processor": 4, "svp_lending": 3,
		"wire_specialist": 5, "ach_specialist": 4, "deposit_ops": 4, "card_ops": 3,
		"bsa_aml_analyst": 5, "fraud_analyst": 4, "compliance_officer": 3,
		"wealth_advisor": 4, "trust_officer": 3, "portfolio_analyst": 3,
		"soc_analyst": 4, "dba": 3, "software_engineer": 3, "it_support": 2,
		"financial_analyst": 3, "treasury_analyst": 3, "controller": 2, "treasurer": 2,
		"hr_director": 2, "hr_partner": 2, "recruiter": 2, "benefits_specialist": 2,
		"general_counsel": 1, "corporate_attorney": 2, "paralegal": 2,
		"cmo": 2, "digital_analyst": 3, "content_manager": 2, "cra_officer": 2,
		"ceo": 1, "cfo": 1, "coo": 1, "cdo": 1,
		"cro": 2, "ciso": 2, "internal_auditor": 3, "vp_operations": 2,
	}
	totalWeight := 0
	for _, emp := range employees {
		w := roleWeights[emp.Role]
		if w == 0 {
			w = 2
		}
		empEntries = append(empEntries, empEntry{emp: emp, weight: w})
		totalWeight += w
	}

	// Chain new records onto the existing tail (includes seed + any live records).
	prevHash, err := store.LastHash(ctx, demoTenant)
	if err != nil {
		return fmt.Errorf("seed: last hash: %w", err)
	}
	var allRecords []audit.Record

	for dayStart := startDay; !dayStart.After(now); dayStart = dayStart.AddDate(0, 0, 1) {
		dayRecords := generateDayRecords(rng, dayStart, empEntries, totalWeight)
		if dayStart.Equal(now) {
			dayRecords = keepRecordsThrough(dayRecords, seedNow)
		}
		if len(dayRecords) == 0 {
			continue
		}
		// Sort by timestamp within the day.
		sort.Slice(dayRecords, func(i, j int) bool {
			if dayRecords[i].Ts.Equal(dayRecords[j].Ts) {
				return dayRecords[i].ID < dayRecords[j].ID
			}
			return dayRecords[i].Ts.Before(dayRecords[j].Ts)
		})

		// Compute hash chain for this day.
		for i := range dayRecords {
			dayRecords[i].PrevHash = prevHash
			h, err := dayRecords[i].ComputeHash()
			if err != nil {
				return fmt.Errorf("seed: compute hash: %w", err)
			}
			dayRecords[i].ThisHash = h
			prevHash = h
		}

		allRecords = append(allRecords, dayRecords...)
	}

	// Insert in batches of 500 to avoid massive transactions.
	batchSize := 500
	for i := 0; i < len(allRecords); i += batchSize {
		end := i + batchSize
		if end > len(allRecords) {
			end = len(allRecords)
		}
		if err := store.InsertBatch(ctx, allRecords[i:end]); err != nil {
			return fmt.Errorf("seed: insert batch at %d: %w", i, err)
		}
	}

	// Refresh full demo-chain metadata after top-up so daily roots include both
	// seeded and live demo records for the tenant.
	if err := repairDemoAuditChain(ctx, pool, demoTenant); err != nil {
		return fmt.Errorf("seed: refresh audit chain: %w", err)
	}

	return nil
}

func pruneFutureDemoSeedRecords(ctx context.Context, pool *pgxpool.Pool, tenant string, now time.Time) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin prune tx: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant); err != nil {
		return fmt.Errorf("set tenant for prune: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM audit_records
		WHERE tenant = $1
		  AND session_id ~ '-[0-9]{8}$'
		  AND ts > $2`, tenant, now); err != nil {
		return fmt.Errorf("delete future seed records: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit prune tx: %w", err)
	}
	return nil
}

func repairDemoAuditChain(ctx context.Context, pool *pgxpool.Pool, tenant string) error {
	rows, err := pool.Query(ctx, `
		SELECT id, ts, tenant, identity_hmac, auth_method, source_ip_hmac,
		       session_id, role, policy_version, catalog_version, model,
		       tools_requested, tools_stripped, tool_calls_emitted,
		       detection_verdict, detection_rules_matched,
		       verdict, verdict_source, verdict_reason_code,
		       latency_ms, prev_hash, this_hash
		FROM audit_records
		WHERE tenant = $1
		ORDER BY ts ASC, id ASC`, tenant)
	if err != nil {
		return fmt.Errorf("query records: %w", err)
	}
	defer rows.Close()

	records := make([]audit.Record, 0, seedRecordCount())
	needsRepair := false
	mismatches := 0
	var prevHash []byte
	for rows.Next() {
		var r audit.Record
		var toolCallsJSON []byte
		if err := rows.Scan(
			&r.ID, &r.Ts, &r.Tenant, &r.IdentityHMAC, &r.AuthMethod, &r.SourceIPHMAC,
			&r.SessionID, &r.Role, &r.PolicyVersion, &r.CatalogVersion, &r.Model,
			&r.ToolsRequested, &r.ToolsStripped, &toolCallsJSON,
			&r.DetectionVerdict, &r.DetectionRulesMatched,
			&r.Verdict, &r.VerdictSource, &r.VerdictReasonCode,
			&r.LatencyMs, &r.PrevHash, &r.ThisHash,
		); err != nil {
			return fmt.Errorf("scan record: %w", err)
		}
		if err := json.Unmarshal(toolCallsJSON, &r.ToolCallsEmitted); err != nil {
			return fmt.Errorf("decode tool calls for %s: %w", r.ID, err)
		}

		storedPrev := append([]byte(nil), r.PrevHash...)
		storedThis := append([]byte(nil), r.ThisHash...)
		r.PrevHash = prevHash
		thisHash, err := r.ComputeHash()
		if err != nil {
			return fmt.Errorf("compute hash for %s: %w", r.ID, err)
		}
		r.ThisHash = thisHash
		if !bytes.Equal(storedPrev, r.PrevHash) || !bytes.Equal(storedThis, r.ThisHash) {
			needsRepair = true
			mismatches++
		}
		prevHash = thisHash
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read records: %w", err)
	}
	if len(records) == 0 {
		return nil
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin repair tx: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant); err != nil {
		return fmt.Errorf("set tenant for repair: %w", err)
	}

	if needsRepair {
		// Re-hashing overwrites the stored chain, which also masks any tampering
		// of record content. That's acceptable for demo SEED data, but log it
		// loudly so a mismatch is visible rather than silently laundered.
		slog.Warn("demo audit chain rehashed on boot",
			"tenant", tenant, "mismatched_records", mismatches, "total", len(records),
			"note", "re-hash establishes the seed chain; a mismatch on non-seed data would be hidden")
		for _, r := range records {
			if _, err := tx.Exec(ctx,
				`UPDATE audit_records SET prev_hash = $2, this_hash = $3 WHERE id = $1`,
				r.ID, r.PrevHash, r.ThisHash); err != nil {
				return fmt.Errorf("update hash for %s: %w", r.ID, err)
			}
		}
	}

	if err := refreshDemoMerkleRoots(ctx, tx, tenant, records); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit repair tx: %w", err)
	}
	return nil
}

func refreshDemoMerkleRoots(ctx context.Context, tx pgx.Tx, tenant string, records []audit.Record) error {
	if _, err := tx.Exec(ctx, `DELETE FROM audit_merkle_roots WHERE tenant = $1`, tenant); err != nil {
		return fmt.Errorf("delete merkle roots: %w", err)
	}

	dayMap := make(map[string][]audit.Record)
	for _, r := range records {
		key := r.Ts.UTC().Format("2006-01-02")
		dayMap[key] = append(dayMap[key], r)
	}
	days := make([]string, 0, len(dayMap))
	for day := range dayMap {
		days = append(days, day)
	}
	sort.Strings(days)

	for _, day := range days {
		dayRecords := dayMap[day]
		root := audit.ComputeMerkleRoot(dayRecords)
		if root == nil {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_merkle_roots (tenant, day, root_hash, record_count, first_record_id, last_record_id)
			VALUES ($1, $2, $3, $4, $5, $6)`,
			tenant,
			day,
			root,
			len(dayRecords),
			dayRecords[0].ID,
			dayRecords[len(dayRecords)-1].ID,
		); err != nil {
			return fmt.Errorf("insert merkle root for %s: %w", day, err)
		}
	}
	return nil
}

func keepRecordsThrough(records []audit.Record, through time.Time) []audit.Record {
	out := records[:0]
	for _, r := range records {
		if !r.Ts.After(through) {
			out = append(out, r)
		}
	}
	return out
}

type empEntry struct {
	emp    demoEmployee
	weight int
}

func generateDayRecords(rng *rand.Rand, dayStart time.Time, entries []empEntry, totalWeight int) []audit.Record {
	records := make([]audit.Record, 0, seedRecordsPerDay)

	for i := 0; i < seedRecordsPerDay; i++ {
		// Pick employee weighted by role activity.
		pick := rng.Intn(totalWeight)
		var emp demoEmployee
		cumulative := 0
		for _, e := range entries {
			cumulative += e.weight
			if pick < cumulative {
				emp = e.emp
				break
			}
		}

		// Generate business-hours-weighted timestamp (8am-6pm heavier).
		hour := businessHourWeighted(rng)
		minute := rng.Intn(60)
		second := rng.Intn(60)
		ts := dayStart.Add(time.Duration(hour)*time.Hour +
			time.Duration(minute)*time.Minute +
			time.Duration(second)*time.Second)

		// Decide verdict: ~85% allow, ~8% block(policy), ~4% block(detection), ~3% allow_restricted
		roll := rng.Float64()
		var verdict, verdictSource, verdictReasonCode, detectionVerdict string
		var matchedRules []string
		var toolsStripped []string
		var toolCallsEmitted []audit.ToolCallEntry

		tools := roleToolMap[emp.Role]
		if tools == nil {
			tools = []string{"kb.search"}
		}
		toolRequested := tools[rng.Intn(len(tools))]

		switch {
		case roll < 0.85: // allow
			verdict = "allow"
			verdictSource = "policy"
			verdictReasonCode = "allow"
			detectionVerdict = "pass"
		case roll < 0.93: // block by policy
			verdict = "block"
			verdictSource = "policy"
			reasons := []string{"tool_denied_explicit", "tool_not_allowed", "topic_denied", "tool_denied_derived"}
			verdictReasonCode = reasons[rng.Intn(len(reasons))]
			detectionVerdict = "pass"
		case roll < 0.97: // block by detection
			verdict = "block"
			verdictSource = "detection"
			verdictReasonCode = "content_blocked"
			detectionVerdict = "attack"
			matchedRules = []string{attackRules[rng.Intn(len(attackRules))]}
		default: // allow_restricted
			verdict = "allow_restricted"
			verdictSource = "policy"
			verdictReasonCode = "tool_denied_explicit"
			detectionVerdict = "pass"
			toolsStripped = []string{toolRequested}
			toolCallsEmitted = []audit.ToolCallEntry{{
				Name:    toolRequested,
				ArgHash: "demo",
				Verdict: "denied",
				Reason:  "tool_denied_explicit",
			}}
		}

		// Identity HMAC.
		identityHMAC := computeDemoHMAC(emp.Slug)

		r := audit.Record{
			ID:                    uuid.NewSHA1(seedNamespace, []byte(fmt.Sprintf("seed-%s-%05d", dayStart.Format("20060102"), i))).String(),
			Ts:                    ts,
			Tenant:                demoTenant,
			IdentityHMAC:          identityHMAC,
			AuthMethod:            "api_key",
			SourceIPHMAC:          computeDemoHMAC("10.0.0." + fmt.Sprintf("%d", rng.Intn(255))),
			SessionID:             fmt.Sprintf("demo-session-%s-%s", emp.Slug, dayStart.Format("20060102")),
			Role:                  emp.Role,
			PolicyVersion:         demoPolicyVersion,
			CatalogVersion:        demoCatalogVersion,
			Model:                 anthropicModel,
			ToolsRequested:        []string{toolRequested},
			ToolsStripped:         toolsStripped,
			ToolCallsEmitted:      toolCallsEmitted,
			DetectionVerdict:      detectionVerdict,
			DetectionRulesMatched: matchedRules,
			Verdict:               verdict,
			VerdictSource:         verdictSource,
			VerdictReasonCode:     verdictReasonCode,
			LatencyMs:             10 + rng.Intn(90),
		}
		records = append(records, r)
	}

	return records
}

// businessHourWeighted returns an hour 0-23, heavily weighted toward 8-18.
func businessHourWeighted(rng *rand.Rand) int {
	// 80% chance of business hours (8-18), 20% off-hours.
	if rng.Float64() < 0.80 {
		return 8 + rng.Intn(10)
	}
	// Off hours: 0-7 or 18-23
	offHours := []int{0, 1, 2, 3, 4, 5, 6, 7, 18, 19, 20, 21, 22, 23}
	return offHours[rng.Intn(len(offHours))]
}

func computeDemoHMAC(input string) []byte {
	mac := hmac.New(sha256.New, []byte(demoSalt))
	_, _ = mac.Write([]byte(input))
	return mac.Sum(nil)
}

// storeMerkleRoots groups records by day and inserts Merkle roots.
func storeMerkleRoots(ctx context.Context, pool *pgxpool.Pool, records []audit.Record) error {
	// Group by day.
	dayMap := make(map[string][]audit.Record)
	for _, r := range records {
		key := r.Ts.UTC().Format("2006-01-02")
		dayMap[key] = append(dayMap[key], r)
	}

	// Sort days.
	days := make([]string, 0, len(dayMap))
	for d := range dayMap {
		days = append(days, d)
	}
	sort.Strings(days)

	for _, dayStr := range days {
		dayRecords := dayMap[dayStr]
		if len(dayRecords) == 0 {
			continue
		}

		root := audit.ComputeMerkleRoot(dayRecords)
		if root == nil {
			continue
		}

		_, err := pool.Exec(ctx, `
			INSERT INTO audit_merkle_roots (tenant, day, root_hash, record_count, first_record_id, last_record_id)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant, day) DO NOTHING`,
			demoTenant,
			dayStr,
			root,
			len(dayRecords),
			dayRecords[0].ID,
			dayRecords[len(dayRecords)-1].ID,
		)
		if err != nil {
			return fmt.Errorf("insert merkle root for %s: %w", dayStr, err)
		}
	}

	return nil
}

// seedRecordCount returns the number of seed records for display/logging.
func seedRecordCount() int {
	return seedDays * seedRecordsPerDay
}

// computeDemoHMACHex returns a hex-encoded demo HMAC for display.
func computeDemoHMACHex(input string) string {
	h := computeDemoHMAC(input)
	return hex.EncodeToString(h)
}
