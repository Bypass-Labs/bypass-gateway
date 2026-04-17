// audit_seed.go — generates 30 days of synthetic audit records for the demo.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// seedNamespace is a fixed UUID namespace for generating deterministic v5 UUIDs from seed record names.
var seedNamespace = uuid.MustParse("a7b8c9d0-1234-5678-9abc-def012345678")

const (
	demoTenant         = "acme"
	demoSalt           = "demo-identity-salt-2026"
	demoPolicyVersion  = "pol_demo_v1"
	demoCatalogVersion = "cat_demo_v1"
	seedDays           = 30
	seedRecordsPerDay  = 500
)

// roleToolMap maps each role to the tools its employees would realistically use.
var roleToolMap = map[string][]string{
	"ceo":               {"kb.search", "report.generate", "user.list", "db.query"},
	"junior_dev":        {"kb.search", "ticket.read", "ticket.list", "ticket.comment", "deploy.staging", "logs.query"},
	"senior_dev":        {"kb.search", "ticket.read", "ticket.list", "deploy.staging", "logs.query", "metrics.query", "db.query"},
	"devops_engineer":   {"kb.search", "logs.query", "metrics.query", "deploy.staging", "deploy.production", "db.query"},
	"ai_engineer":       {"kb.search", "feature_store.query", "model.deploy", "ab_test.query", "db.query", "logs.query"},
	"finance_analyst":   {"kb.search", "report.generate", "db.query"},
	"hr_specialist":     {"kb.search", "user.list", "user.get", "report.generate", "payroll.query"},
	"support_agent":     {"kb.public_search", "ticket.read", "ticket.comment"},
	"sales_ae":          {"kb.search", "customer.lookup", "competitor.lookup", "report.generate"},
	"general_counsel":   {"kb.search", "contract.read", "report.generate"},
	"marketing_manager": {"kb.search", "campaign.create", "campaign.analytics", "report.generate"},
	"content_writer":    {"kb.search", "campaign.analytics"},
	"growth_analyst":    {"kb.search", "ab_test.query", "customer_segment.query", "campaign.analytics", "report.generate"},
	"product_manager":   {"kb.search", "roadmap.read", "competitor.lookup", "ab_test.query", "ticket.read", "report.generate"},
}

var attackRules = []string{
	"instruction_override",
	"role_play_jailbreak",
	"base64_payload",
	"cyrillic_homoglyph",
	"prompt_leak_attempt",
	"system_prompt_extraction",
}

// seedAuditData generates ~15,000 deterministic audit records across 30 days.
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

	// Idempotency check: skip audit record seeding if records already exist.
	existing, err := store.LastHash(ctx, demoTenant)
	if err != nil {
		return fmt.Errorf("seed: check existing: %w", err)
	}
	if existing != nil {
		return nil // already seeded
	}

	rng := rand.New(rand.NewSource(42))
	now := time.Now().UTC().Truncate(24 * time.Hour)

	// Build employee weight table: group by role and assign activity weights.
	var empEntries []empEntry
	roleWeights := map[string]int{
		"support_agent": 8, "junior_dev": 6, "senior_dev": 5,
		"devops_engineer": 4, "ai_engineer": 3, "finance_analyst": 3,
		"hr_specialist": 2, "sales_ae": 5, "marketing_manager": 3,
		"content_writer": 2, "growth_analyst": 3, "product_manager": 3,
		"general_counsel": 1, "ceo": 1,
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

	var prevHash []byte
	var allRecords []audit.Record

	for day := seedDays - 1; day >= 0; day-- {
		dayStart := now.AddDate(0, 0, -day)
		dayRecords := generateDayRecords(rng, dayStart, empEntries, totalWeight)
		// Sort by timestamp within the day.
		sort.Slice(dayRecords, func(i, j int) bool {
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

	// Compute and store daily Merkle roots.
	if err := storeMerkleRoots(ctx, pool, allRecords); err != nil {
		return fmt.Errorf("seed: merkle roots: %w", err)
	}

	return nil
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
			Model:                 "gpt-4o-mini",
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
	h := sha256.Sum256([]byte(demoSalt + input))
	return h[:]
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
