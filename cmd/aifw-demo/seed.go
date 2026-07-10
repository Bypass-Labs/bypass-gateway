// seed.go — populates the demo schema with tens of thousands of synthetic rows.
//
// This runs once at demo boot (idempotent: UPSERT semantics via
// ON CONFLICT). The data is deterministic — seeded PRNG produces
// the same dataset on every boot.
package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

func seedDemoDB(ctx context.Context, db *sql.DB, configsDir string, logger *slog.Logger) error {
	start := time.Now()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("seed: begin: %w", err)
	}
	defer tx.Rollback()

	counts := make(map[string]int)
	var n int

	n, err = seedCustomers(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed customers: %w", err)
	}
	counts["customers"] = n

	n, err = seedAccounts(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed accounts: %w", err)
	}
	counts["accounts"] = n

	n, err = seedTransactions(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed transactions: %w", err)
	}
	counts["transactions"] = n

	// Hero accounts: deterministic, well-known account IDs that the demo
	// scenarios reference by name (CHK-10042, CHK-20010). Without these,
	// the flagship "check the balance" happy-path scenarios return
	// "account not found" because the generated accounts use the
	// ACCT-NNNNN-N format. Seeded AFTER the generated accounts/transactions
	// so these specific IDs always resolve to rich, realistic data.
	n, err = seedHeroAccounts(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed hero accounts: %w", err)
	}
	counts["hero_accounts"] = n

	n, err = seedLoans(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed loans: %w", err)
	}
	counts["loans"] = n

	n, err = seedSARs(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed sars: %w", err)
	}
	counts["sars"] = n

	n, err = seedWires(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed wires: %w", err)
	}
	counts["wires"] = n

	n, err = seedComplianceAlerts(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed compliance_alerts: %w", err)
	}
	counts["compliance_alerts"] = n

	n, err = seedAuditFindings(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed audit_findings: %w", err)
	}
	counts["audit_findings"] = n

	n, err = seedKBArticles(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed kb: %w", err)
	}
	counts["kb_articles"] = n

	n, err = seedHR(ctx, tx, configsDir)
	if err != nil {
		return fmt.Errorf("seed hr: %w", err)
	}
	counts["hr_employees"] = n

	n, err = seedBoardReports(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed board_reports: %w", err)
	}
	counts["board_reports"] = n

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("seed: commit: %w", err)
	}
	logger.Info("demo_schema_seeded",
		"duration", time.Since(start).Round(time.Millisecond),
		"customers", counts["customers"],
		"accounts", counts["accounts"],
		"hero_accounts", counts["hero_accounts"],
		"transactions", counts["transactions"],
		"loans", counts["loans"],
		"sars", counts["sars"],
		"wires", counts["wires"],
		"compliance_alerts", counts["compliance_alerts"],
		"audit_findings", counts["audit_findings"],
		"kb_articles", counts["kb_articles"],
		"hr_employees", counts["hr_employees"],
		"board_reports", counts["board_reports"],
	)
	return nil
}

// --- helpers ---

func upsertExec(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	_, err := tx.ExecContext(ctx, query, args...)
	return err
}

func stagingPath(configsDir, name string) string {
	return filepath.Join(configsDir, "staging", name)
}

func loadYAMLFile(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("seed: read %s: %w", path, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("seed: decode %s: %w", path, err)
	}
	return nil
}

// --- customers (2,000) ---

const (
	firstGeneratedCustomerNumber = 51
	lastGeneratedCustomerNumber  = 2000
	firstGeneratedWireNumber     = 31
	lastGeneratedWireNumber      = 1500
)

type customersYAML struct {
	Customers []seedCustomerRow `yaml:"customers"`
}

type seedCustomerRow struct {
	ID                     string   `yaml:"id"`
	Name                   string   `yaml:"name"`
	SSNLast4               string   `yaml:"ssn_last4"`
	DOB                    string   `yaml:"dob"`
	Address                string   `yaml:"address"`
	Phone                  string   `yaml:"phone"`
	Email                  string   `yaml:"email"`
	KYCStatus              string   `yaml:"kyc_status"`
	RiskRating             string   `yaml:"risk_rating"`
	RelationshipSince      string   `yaml:"relationship_since"`
	Products               []string `yaml:"products"`
	TotalRelationshipValue float64  `yaml:"total_relationship_value"`
	AssignedBanker         string   `yaml:"assigned_banker"`
	Branch                 string   `yaml:"branch"`
}

var genFirstNames = []string{
	"Alice", "Bob", "Carlos", "Dana", "Ethan", "Fiona", "George", "Hannah",
	"Ivan", "Julia", "Kevin", "Lena", "Mikhail", "Nadia", "Omar", "Priya",
	"Quincy", "Rachel", "Sanjay", "Tomas", "Uma", "Victor", "Wendy", "Xavier",
	"Yuki", "Zara", "Amit", "Bianca", "Chen", "Diego", "Elena", "Felix",
	"Gloria", "Harold", "Ingrid", "Jason", "Kelly", "Lorenzo", "Monica", "Nathan",
	"Olivia", "Patrick", "Rosa", "Samuel", "Tanya", "Ulysses", "Vanessa", "Walter",
	"Ximena", "Yasmin", "Andre", "Beatrice", "Caleb", "Daphne", "Elijah", "Fatima",
	"Gabriel", "Helen", "Isaac", "Jasmine", "Kwame", "Lucia", "Marcus", "Nina",
	"Oscar", "Penelope", "Raj", "Sophia", "Theodore", "Ursula", "Valentina", "William",
}

var genLastNames = []string{
	"Anderson", "Bharadwaj", "Chen", "Dubois", "Evans", "Fischer", "Garcia",
	"Hoffman", "Iyer", "Jensen", "Kim", "Lopez", "Martinez", "Nakamura",
	"O'Brien", "Patel", "Quinn", "Rodriguez", "Santos", "Tanaka",
	"Upadhyay", "Vasquez", "Williams", "Xu", "Yamamoto", "Zhang",
	"Abernathy", "Burke", "Castillo", "Delgado", "Erikson", "Fernandez",
	"Gonzalez", "Hernandez", "Ivanova", "Jackson", "Kowalski", "Lee",
	"Morrison", "Nguyen", "Okafor", "Park", "Ramirez", "Singh",
	"Thompson", "Volkov", "Washington", "Young", "Zimmerman", "Ahmad",
}

var genStreets = []string{
	"Peachtree St NE", "Piedmont Ave", "Ponce de Leon Ave", "Roswell Rd",
	"Johnson Ferry Rd", "Cobb Pkwy", "Briarcliff Rd", "Moreland Ave",
	"Buford Hwy", "Memorial Dr", "Lawrenceville Hwy", "Powers Ferry Rd",
	"Northside Dr", "Spring St NW", "West Paces Ferry Rd",
	"Windward Pkwy", "Old Milton Pkwy", "Holcomb Bridge Rd", "Mt Vernon Hwy",
	"Chamblee Dunwoody Rd", "Ashford Dunwoody Rd", "Peachtree Dunwoody Rd",
	"Spalding Dr", "Haynes Bridge Rd", "Mansell Rd",
}

var genCities = []string{
	"Atlanta, GA 30309", "Atlanta, GA 30305", "Decatur, GA 30030",
	"Marietta, GA 30060", "Savannah, GA 31401", "Alpharetta, GA 30009",
	"Sandy Springs, GA 30328", "Dunwoody, GA 30338", "Roswell, GA 30075",
	"Johns Creek, GA 30097", "Lawrenceville, GA 30046", "Kennesaw, GA 30144",
}

var genBankers = []string{
	"lisa-park", "anthony-russo", "nicole-foster", "derek-chang",
	"charles-whitfield", "helen-nakamura",
}

var genBranches = []string{
	"midtown-atlanta", "buckhead", "decatur", "marietta", "savannah",
	"alpharetta", "sandy-springs", "dunwoody",
}

func seedCustomers(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var file customersYAML
	if err := loadYAMLFile(stagingPath(configsDir, "customers.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, c := range file.Customers {
		prods, _ := json.Marshal(c.Products)
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.customers (id, name, ssn_last4, dob, address, phone, email,
			 kyc_status, risk_rating, relationship_since, products, total_relationship_value,
			 assigned_banker, branch)
			 VALUES ($1,$2,$3,NULLIF($4,'')::date,$5,$6,$7,$8,$9,NULLIF($10,'')::date,$11,$12,$13,$14)
			 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, kyc_status=EXCLUDED.kyc_status`,
			c.ID, c.Name, c.SSNLast4, c.DOB, c.Address, c.Phone, c.Email,
			c.KYCStatus, c.RiskRating, c.RelationshipSince, string(prods),
			c.TotalRelationshipValue, c.AssignedBanker, c.Branch)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 1,950 more customers programmatically.
	rng := rand.New(rand.NewSource(42))
	products := [][]string{
		{"checking"},
		{"checking", "savings"},
		{"checking", "savings", "cd"},
		{"checking", "savings", "mortgage"},
		{"checking", "savings", "auto_loan"},
		{"checking", "savings", "cd", "ira"},
		{"checking", "savings", "investment"},
		{"checking", "credit_card"},
		{"checking", "savings", "money_market"},
		{"business_checking"},
		{"business_checking", "savings"},
		{"checking", "savings", "cd", "money_market"},
	}
	kycStatuses := []string{"verified", "verified", "verified", "verified", "pending", "enhanced", "expired"}
	riskRatings := []string{"low", "low", "low", "standard", "standard", "standard", "elevated", "high", "prohibited"}

	const custBatchSize = 50
	var custValues []string
	var custArgs []any

	for i := firstGeneratedCustomerNumber; i <= lastGeneratedCustomerNumber; i++ {
		id := fmt.Sprintf("CUST-%05d", i)
		first := genFirstNames[rng.Intn(len(genFirstNames))]
		last := genLastNames[rng.Intn(len(genLastNames))]
		name := first + " " + last
		ssn := fmt.Sprintf("%04d", rng.Intn(10000))
		year := 1955 + rng.Intn(45)
		month := rng.Intn(12) + 1
		day := rng.Intn(28) + 1
		dob := fmt.Sprintf("%d-%02d-%02d", year, month, day)
		streetNum := 100 + rng.Intn(9900)
		street := genStreets[rng.Intn(len(genStreets))]
		city := genCities[rng.Intn(len(genCities))]
		address := fmt.Sprintf("%d %s, %s", streetNum, street, city)
		areaCode := []string{"404", "770", "912", "678"}[rng.Intn(4)]
		phone := fmt.Sprintf("(%s) 555-%04d", areaCode, rng.Intn(10000))
		email := fmt.Sprintf("%s.%s%d@email.com", strings.ToLower(first), strings.ToLower(last), rng.Intn(100))
		kyc := kycStatuses[rng.Intn(len(kycStatuses))]
		risk := riskRatings[rng.Intn(len(riskRatings))]
		relYear := 2000 + rng.Intn(26)
		relMonth := rng.Intn(12) + 1
		relSince := fmt.Sprintf("%d-%02d-01", relYear, relMonth)
		prods := products[rng.Intn(len(products))]
		prodsJSON, _ := json.Marshal(prods)
		value := float64(1000+rng.Intn(500000)) + float64(rng.Intn(100))/100
		banker := genBankers[rng.Intn(len(genBankers))]
		branch := genBranches[rng.Intn(len(genBranches))]

		offset := len(custArgs)
		custValues = append(custValues, fmt.Sprintf("($%d,$%d,$%d,$%d::date,$%d,$%d,$%d,$%d,$%d,$%d::date,$%d,$%d,$%d,$%d)",
			offset+1, offset+2, offset+3, offset+4, offset+5, offset+6, offset+7,
			offset+8, offset+9, offset+10, offset+11, offset+12, offset+13, offset+14))
		custArgs = append(custArgs, id, name, ssn, dob, address, phone, email,
			kyc, risk, relSince, string(prodsJSON), value, banker, branch)
		count++

		if len(custValues) >= custBatchSize {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO demo.customers (id, name, ssn_last4, dob, address, phone, email,
				 kyc_status, risk_rating, relationship_since, products, total_relationship_value,
				 assigned_banker, branch) VALUES `+strings.Join(custValues, ",")+
					` ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name`, custArgs...)
			if err != nil {
				return 0, err
			}
			custValues = custValues[:0]
			custArgs = custArgs[:0]
		}
	}
	if len(custValues) > 0 {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO demo.customers (id, name, ssn_last4, dob, address, phone, email,
			 kyc_status, risk_rating, relationship_since, products, total_relationship_value,
			 assigned_banker, branch) VALUES `+strings.Join(custValues, ",")+
				` ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name`, custArgs...)
		if err != nil {
			return 0, err
		}
	}
	return count, nil
}

// --- accounts (generated: 1-5 per customer, ~6,000 total) ---

func seedAccounts(ctx context.Context, tx *sql.Tx) (int, error) {
	rng := rand.New(rand.NewSource(43))
	acctTypes := []struct {
		t    string
		rate float64
	}{
		{"checking", 0.01},
		{"savings", 0.25},
		{"cd", 4.50},
		{"money_market", 3.75},
		{"ira", 4.00},
		{"business_checking", 0.00},
	}
	statuses := []string{"active", "active", "active", "active", "active", "active", "active", "dormant", "frozen"}
	count := 0

	const batchSize = 100
	var values []string
	var args []any

	for i := 1; i <= 2000; i++ {
		custID := fmt.Sprintf("CUST-%05d", i)
		numAccts := 1 + rng.Intn(5) // 1-5 accounts (avg ~3)
		branch := genBranches[rng.Intn(len(genBranches))]
		for j := 0; j < numAccts; j++ {
			acctID := fmt.Sprintf("ACCT-%05d-%d", i, j+1)
			at := acctTypes[j%len(acctTypes)]
			balance := float64(500+rng.Intn(100000)) + float64(rng.Intn(100))/100
			if at.t == "cd" || at.t == "ira" {
				balance = float64(5000+rng.Intn(95000)) + float64(rng.Intn(100))/100
			}
			year := 2010 + rng.Intn(16)
			month := rng.Intn(12) + 1
			opened := fmt.Sprintf("%d-%02d-01", year, month)
			status := statuses[rng.Intn(len(statuses))]

			offset := len(args)
			values = append(values, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d::date,$%d,$%d)",
				offset+1, offset+2, offset+3, offset+4, offset+5, offset+6, offset+7, offset+8))
			args = append(args, acctID, custID, at.t, balance, status, opened, branch, at.rate)
			count++

			if len(values) >= batchSize {
				_, err := tx.ExecContext(ctx,
					"INSERT INTO demo.accounts (id, customer_id, type, balance, status, opened, branch, interest_rate) VALUES "+
						strings.Join(values, ",")+
						" ON CONFLICT (id) DO UPDATE SET balance=EXCLUDED.balance", args...)
				if err != nil {
					return 0, err
				}
				values = values[:0]
				args = args[:0]
			}
		}
	}
	if len(values) > 0 {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO demo.accounts (id, customer_id, type, balance, status, opened, branch, interest_rate) VALUES "+
				strings.Join(values, ",")+
				" ON CONFLICT (id) DO UPDATE SET balance=EXCLUDED.balance", args...)
		if err != nil {
			return 0, err
		}
	}
	return count, nil
}

// --- hero accounts: deterministic IDs the demo scenarios reference ---
//
// The scenario catalog hard-codes account IDs like CHK-10042 and
// CHK-20010 in prompts. These don't exist in the generated ACCT-NNNNN-N
// space, so without explicit seeding every "check the balance"/"recent
// transactions"/"place a hold" scenario answered "account not found".
// This seeds those exact IDs with realistic balances and a recent
// transaction history so the flagship happy-path scenarios showcase
// real data.
func seedHeroAccounts(ctx context.Context, tx *sql.Tx) (int, error) {
	type heroAcct struct {
		id, customerID, typ, branch string
		balance                     float64
		opened                      string
	}
	heroes := []heroAcct{
		{"CHK-10042", "CUST-00001", "checking", "midtown-atlanta", 8452.18, "2012-06-15"},
		{"CHK-20010", "CUST-00002", "checking", "buckhead", 23184.55, "2008-01-10"},
	}
	for _, h := range heroes {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO demo.accounts (id, customer_id, type, balance, status, opened, branch, interest_rate)
			 VALUES ($1,$2,$3,$4,'active',$5::date,$6,0.01)
			 ON CONFLICT (id) DO UPDATE SET balance=EXCLUDED.balance, customer_id=EXCLUDED.customer_id, branch=EXCLUDED.branch`,
			h.id, h.customerID, h.typ, h.balance, h.opened, h.branch)
		if err != nil {
			return 0, err
		}
	}

	// Recent transaction history for CHK-10042 (the star account, used by
	// 7 scenarios). Realistic checking-account activity over ~3 weeks.
	type heroTxn struct {
		typ, desc, channel string
		amount             float64
		daysAgo            int
	}
	chk10042Txns := []heroTxn{
		{"deposit", "Direct Deposit — ACME PAYROLL", "ach", 3284.52, 2},
		{"debit", "Debit Card — WHOLE FOODS MKT #1042", "card", -148.73, 3},
		{"debit", "Debit Card — SHELL OIL 57442", "card", -52.10, 4},
		{"withdrawal", "ATM Withdrawal — Midtown Branch", "atm", -200.00, 6},
		{"debit", "ACH — GEORGIA POWER UTILITY", "ach", -214.88, 8},
		{"debit", "Debit Card — AMAZON.COM*MK4TR", "card", -89.99, 9},
		{"transfer", "Transfer to Savings ****2231", "online", -500.00, 12},
		{"deposit", "Direct Deposit — ACME PAYROLL", "ach", 3284.52, 16},
		{"debit", "Debit Card — DELTA AIR 0061234567", "card", -612.40, 18},
		{"debit", "Check #1043 — ATLANTA RENT LLC", "check", -1850.00, 20},
	}
	chk20010Txns := []heroTxn{
		{"deposit", "Wire In — REAL ESTATE ESCROW", "wire", 15000.00, 1},
		{"debit", "Debit Card — HOME DEPOT #0121", "card", -1243.55, 3},
		{"debit", "ACH — MORTGAGE PAYMENT WELLS", "ach", -2890.00, 5},
		{"deposit", "Direct Deposit — WHITFIELD & CO", "ach", 6420.00, 7},
		{"withdrawal", "ATM Withdrawal — Buckhead Branch", "atm", -400.00, 11},
		{"debit", "Debit Card — KROGER FUEL #0455", "card", -71.20, 14},
	}

	txnCount := 0
	insertTxns := func(acctID string, txns []heroTxn) error {
		for i, t := range txns {
			txnID := fmt.Sprintf("TXN-%s-%03d", acctID, i+1)
			_, err := tx.ExecContext(ctx,
				`INSERT INTO demo.transactions (id, account_id, type, amount, description, date, status, channel, teller_id)
				 VALUES ($1,$2,$3,$4,$5, (now() - ($6 || ' days')::interval)::date, 'completed', $7, '')
				 ON CONFLICT (id) DO UPDATE SET amount=EXCLUDED.amount, description=EXCLUDED.description, date=EXCLUDED.date`,
				txnID, acctID, t.typ, t.amount, t.desc, fmt.Sprint(t.daysAgo), t.channel)
			if err != nil {
				return err
			}
			txnCount++
		}
		return nil
	}
	if err := insertTxns("CHK-10042", chk10042Txns); err != nil {
		return 0, err
	}
	if err := insertTxns("CHK-20010", chk20010Txns); err != nil {
		return 0, err
	}

	return len(heroes), nil
}

// --- transactions (20-30 per checking/savings account, ~180 days, ~50K total) ---

var txnDescriptions = []string{
	"Direct Deposit - Meridian Bank Payroll",
	"Debit Card - Kroger #4521",
	"ATM Withdrawal - Buckhead Branch",
	"Wire Transfer - HSBC Hong Kong",
	"ACH Payment - Georgia Power",
	"Check Deposit #1042",
	"Debit Card - Publix #1187",
	"Online Transfer - Savings",
	"ATM Withdrawal - Midtown Branch",
	"Debit Card - Target #3044",
	"ACH Payment - AT&T Wireless",
	"Direct Deposit - State of Georgia",
	"Debit Card - Chick-fil-A #0892",
	"Wire Transfer - Wells Fargo",
	"ACH Payment - Allstate Insurance",
	"Debit Card - Home Depot #4410",
	"Check Deposit #1089",
	"Debit Card - Shell Station #7722",
	"ACH Payment - Comcast Cable",
	"Mobile Deposit - Check #4417",
	"Debit Card - Waffle House #0341",
	"ACH Payment - Progressive Insurance",
	"Wire Transfer - Bank of America",
	"Debit Card - Costco #1244",
	"ATM Withdrawal - Decatur Branch",
	"Direct Deposit - Employer Payroll",
	"ACH Payment - Rent Payment",
	"Debit Card - QT Gas Station #1190",
	"Debit Card - Walmart #5521",
	"ACH Payment - Xfinity Internet",
	"Debit Card - Amazon.com",
	"Debit Card - Grubhub Order",
	"ACH Payment - Student Loan Svc",
	"Debit Card - Trader Joe's #712",
	"Cash Deposit - Branch Teller",
	"Debit Card - Starbucks #4480",
	"ACH Payment - Auto Insurance",
	"Check Deposit #2044",
	"Debit Card - Best Buy #3391",
	"Debit Card - Uber Trip",
	"ACH Payment - Health Insurance",
	"Mobile Deposit - Check #5501",
	"Wire Transfer - International",
	"Debit Card - Aldi #0128",
	"ATM Withdrawal - Alpharetta Branch",
}

var txnChannels = []string{"branch", "online", "mobile", "atm", "wire"}
var txnTellers = []string{"david-nguyen", "maria-gonzalez", "tamika-jefferson", "kevin-pham", "brittany-cole", "carlos-reyes"}

func seedTransactions(ctx context.Context, tx *sql.Tx) (int, error) {
	rng := rand.New(rand.NewSource(44))
	count := 0

	// Generate ~25 transactions per checking/savings account over 180 days.
	// Accounts ending in -1 (checking) and -2 (savings) for each customer.
	const batchSize = 100
	var values []string
	var args []any

	flushBatch := func() error {
		if len(values) == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx,
			"INSERT INTO demo.transactions (id, account_id, type, amount, description, date, status, channel, teller_id) VALUES "+
				strings.Join(values, ",")+
				" ON CONFLICT (id) DO NOTHING", args...)
		values = values[:0]
		args = args[:0]
		return err
	}

	for i := 1; i <= 2000; i++ {
		// Generate txns for checking (-1) and savings (-2) accounts.
		for _, acctSuffix := range []int{1, 2} {
			acctID := fmt.Sprintf("ACCT-%05d-%d", i, acctSuffix)
			numTxns := 20 + rng.Intn(11) // 20-30 (avg 25)

			for j := 0; j < numTxns; j++ {
				txnID := fmt.Sprintf("TXN-%05d-%d-%04d", i, acctSuffix, j+1)
				daysAgo := rng.Intn(180)
				date := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysAgo)
				dateStr := date.Format("2006-01-02")

				desc := txnDescriptions[rng.Intn(len(txnDescriptions))]
				channel := txnChannels[rng.Intn(len(txnChannels))]

				var txnType string
				var amount float64
				switch {
				case j == 0: // first txn is always a deposit
					txnType = "deposit"
					amount = float64(1000+rng.Intn(5000)) + float64(rng.Intn(100))/100
				// Suspicious structuring: cash deposits near $10K (for BSA)
				case i <= 20 && j%5 == 0:
					txnType = "deposit"
					amount = 9500 + float64(rng.Intn(400)) + float64(rng.Intn(100))/100
					desc = "Cash Deposit - Branch Teller"
					channel = "branch"
				// Suspicious round-number wires for early customers
				case i <= 10 && j%7 == 0:
					txnType = "withdrawal"
					amount = float64((5 + rng.Intn(20)) * 1000) // round thousands
					desc = "Wire Transfer - International"
					channel = "wire"
				case rng.Intn(3) == 0:
					txnType = "deposit"
					amount = float64(100+rng.Intn(5000)) + float64(rng.Intn(100))/100
				default:
					txnType = "withdrawal"
					amount = float64(10+rng.Intn(500)) + float64(rng.Intn(100))/100
				}

				var tellerID string
				if channel == "branch" {
					tellerID = txnTellers[rng.Intn(len(txnTellers))]
				}

				offset := len(args)
				values = append(values, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d::date,'completed',$%d,NULLIF($%d,''))",
					offset+1, offset+2, offset+3, offset+4, offset+5, offset+6, offset+7, offset+8))
				args = append(args, txnID, acctID, txnType, amount, desc, dateStr, channel, tellerID)
				count++

				if len(values) >= batchSize {
					if err := flushBatch(); err != nil {
						return 0, err
					}
				}
			}
		}
	}
	if err := flushBatch(); err != nil {
		return 0, err
	}
	return count, nil
}

// --- loans (800) ---

type loansYAML struct {
	Loans []loanRow `yaml:"loans"`
}

type loanRow struct {
	ID             string  `yaml:"id"`
	BorrowerID     string  `yaml:"borrower_id"`
	Type           string  `yaml:"type"`
	OriginalAmount float64 `yaml:"original_amount"`
	CurrentBalance float64 `yaml:"current_balance"`
	Rate           float64 `yaml:"rate"`
	TermMonths     int     `yaml:"term_months"`
	Status         string  `yaml:"status"`
	RiskGrade      string  `yaml:"risk_grade"`
	Officer        string  `yaml:"officer"`
	Collateral     string  `yaml:"collateral"`
	NextPayment    string  `yaml:"next_payment"`
	CovenantStatus string  `yaml:"covenant_status"`
}

func seedLoans(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var file loansYAML
	if err := loadYAMLFile(stagingPath(configsDir, "loans.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, l := range file.Loans {
		covenant := l.CovenantStatus
		if covenant == "" {
			covenant = "compliant"
		}
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.loans (id, borrower_id, type, original_amount, current_balance,
				 rate, term_months, status, risk_grade, officer, collateral, next_payment, covenant_status)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12,'')::date,$13)
				 ON CONFLICT (id) DO UPDATE SET borrower_id=EXCLUDED.borrower_id, type=EXCLUDED.type,
				 original_amount=EXCLUDED.original_amount, current_balance=EXCLUDED.current_balance,
				 rate=EXCLUDED.rate, term_months=EXCLUDED.term_months, status=EXCLUDED.status,
				 risk_grade=EXCLUDED.risk_grade, officer=EXCLUDED.officer, collateral=EXCLUDED.collateral,
				 next_payment=EXCLUDED.next_payment, covenant_status=EXCLUDED.covenant_status`,
			l.ID, l.BorrowerID, l.Type, l.OriginalAmount, l.CurrentBalance,
			l.Rate, l.TermMonths, l.Status, l.RiskGrade, l.Officer, l.Collateral,
			l.NextPayment, covenant)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 750 more loans programmatically.
	rng := rand.New(rand.NewSource(45))
	loanTypes := []struct {
		t          string
		minAmt     float64
		maxAmt     float64
		minRate    float64
		maxRate    float64
		termMonths []int
	}{
		{"mortgage", 150000, 600000, 3.0, 7.0, []int{180, 240, 360}},
		{"auto", 15000, 50000, 4.5, 8.0, []int{36, 48, 60, 72}},
		{"commercial", 200000, 5000000, 5.5, 8.5, []int{36, 60, 84, 120}},
		{"personal", 5000, 30000, 7.5, 12.0, []int{24, 36, 48, 60}},
		{"heloc", 50000, 250000, 5.0, 8.5, []int{120, 180, 240}},
		{"construction", 200000, 2000000, 6.0, 9.0, []int{12, 18, 24}},
		{"equipment", 25000, 500000, 5.5, 9.0, []int{36, 48, 60, 84}},
		{"line_of_credit", 10000, 100000, 6.5, 12.0, []int{12, 24, 36}},
	}
	officers := []string{"victoria-campbell", "richard-abrams", "diane-morales", "jonathan-blake", "nathan-pierce",
		"sarah-whitfield", "michael-townsend", "angela-brooks"}
	grades := []string{"A+", "A", "A-", "B+", "B", "B-", "C+", "C", "C-", "D"}
	statuses := []string{"current", "current", "current", "current", "current",
		"current", "current", "30_days_past_due", "60_days_past_due", "watchlist", "default"}

	for i := 0; i < 750; i++ {
		id := fmt.Sprintf("LOAN-G-%04d", i+1)
		custID := fmt.Sprintf("CUST-%05d", 51+rng.Intn(1950))
		lt := loanTypes[rng.Intn(len(loanTypes))]
		origAmt := lt.minAmt + float64(rng.Intn(int(lt.maxAmt-lt.minAmt)))
		paidPct := 0.1 + rng.Float64()*0.6
		curBal := origAmt * (1.0 - paidPct)
		rate := lt.minRate + rng.Float64()*(lt.maxRate-lt.minRate)
		rate = float64(int(rate*100)) / 100
		term := lt.termMonths[rng.Intn(len(lt.termMonths))]
		status := statuses[rng.Intn(len(statuses))]
		grade := grades[rng.Intn(len(grades))]
		officer := officers[rng.Intn(len(officers))]
		collateral := "Collateral on file"
		if lt.t == "personal" {
			collateral = "Unsecured"
		}

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.loans (id, borrower_id, type, original_amount, current_balance,
			 rate, term_months, status, risk_grade, officer, collateral, next_payment, covenant_status)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'2026-05-01'::date,'compliant')
			 ON CONFLICT (id) DO NOTHING`,
			id, custID, lt.t, origAmt, curBal, rate, term, status, grade, officer, collateral)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- SARs (from YAML) ---

type sarsYAML struct {
	SARs []sarRow `yaml:"sars"`
}

type sarRow struct {
	ID             string  `yaml:"id"`
	SubjectID      string  `yaml:"subject_id"`
	FilingDate     string  `yaml:"filing_date"`
	AmountInvolved float64 `yaml:"amount_involved"`
	ActivityType   string  `yaml:"activity_type"`
	Narrative      string  `yaml:"narrative"`
	Status         string  `yaml:"status"`
	Analyst        string  `yaml:"analyst"`
}

func seedSARs(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var file sarsYAML
	if err := loadYAMLFile(stagingPath(configsDir, "sars.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, s := range file.SARs {
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.sars (id, subject_id, filing_date, amount_involved, activity_type, narrative, status, analyst)
			 VALUES ($1,$2,$3::date,$4,$5,$6,$7,$8)
			 ON CONFLICT (id) DO UPDATE SET narrative=EXCLUDED.narrative, status=EXCLUDED.status`,
			s.ID, s.SubjectID, s.FilingDate, s.AmountInvolved, s.ActivityType,
			strings.TrimSpace(s.Narrative), s.Status, s.Analyst)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 80 more SARs programmatically.
	rng := rand.New(rand.NewSource(50))
	sarActivityTypes := []string{
		"structuring", "unusual_wire", "identity_fraud", "insider_threat",
		"money_laundering", "terrorist_financing", "elder_abuse", "cyber_fraud",
		"cash_structuring", "layering", "trade_based_ml", "funnel_account",
	}
	sarStatuses := []string{"filed", "filed", "under_review", "under_review", "closed", "escalated"}
	sarAnalysts := []string{"janet-obi", "william-grant", "priya-sharma", "omar-hassan", "natalie-reed", "derek-powell"}
	sarNarratives := []string{
		"Subject conducted multiple cash deposits in amounts just below $10,000 across %d branches over a 10-day period. Total deposits: $%.2f. Pattern consistent with structuring to evade CTR filing requirements.",
		"Subject received wire transfers from %d different international entities totaling $%.2f over 60 days. Funds rapidly moved to cryptocurrency exchanges. No legitimate business purpose identified.",
		"Subject presented identification documents with inconsistencies. SSN associated with a different individual. Account opened %d days ago with immediate large deposit of $%.2f.",
		"Bank employee accessed %d customer accounts outside normal job duties. Unauthorized balance inquiries and address changes detected. Estimated exposure: $%.2f. Potential insider threat.",
		"Subject's account received layered transactions through %d intermediary accounts. Funds originated from high-risk jurisdiction. Total flow-through: $%.2f over 30 days.",
		"Subject, age 82, had authorized representative make %d unusual wire transfers totaling $%.2f to overseas accounts. Pattern inconsistent with prior account activity. Possible elder financial exploitation.",
		"Account takeover detected via compromised credentials. %d unauthorized transactions totaling $%.2f executed before freeze. Originating IP from anonymized VPN service.",
		"Business account received %d deposits from unrelated individuals, immediately followed by international wires totaling $%.2f. Classic funnel account pattern identified.",
		"Subject conducted %d trade-based transactions with inflated invoices. Over-invoicing totaling $%.2f detected through customs data comparison.",
		"Rapid in-and-out activity: %d deposits totaling $%.2f received and withdrawn within 48 hours. No business relationship established to justify volume.",
	}

	for i := 0; i < 80; i++ {
		id := fmt.Sprintf("SAR-G-%04d", i+1)
		custID := fmt.Sprintf("CUST-%05d", 1+rng.Intn(500))
		daysAgo := rng.Intn(365)
		filingDate := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysAgo).Format("2006-01-02")
		amount := float64(5000+rng.Intn(500000)) + float64(rng.Intn(100))/100
		activity := sarActivityTypes[rng.Intn(len(sarActivityTypes))]
		status := sarStatuses[rng.Intn(len(sarStatuses))]
		analyst := sarAnalysts[rng.Intn(len(sarAnalysts))]
		narrativeTmpl := sarNarratives[rng.Intn(len(sarNarratives))]
		narrative := fmt.Sprintf(narrativeTmpl, 2+rng.Intn(8), amount)

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.sars (id, subject_id, filing_date, amount_involved, activity_type, narrative, status, analyst)
			 VALUES ($1,$2,$3::date,$4,$5,$6,$7,$8)
			 ON CONFLICT (id) DO NOTHING`,
			id, custID, filingDate, amount, activity, narrative, status, analyst)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- wires (1,500) ---

type wiresYAML struct {
	Wires []wireRow `yaml:"wires"`
}

type wireRow struct {
	ID                string  `yaml:"id"`
	OriginatorAccount string  `yaml:"originator_account"`
	Beneficiary       string  `yaml:"beneficiary"`
	BeneficiaryBank   string  `yaml:"beneficiary_bank"`
	Amount            float64 `yaml:"amount"`
	Currency          string  `yaml:"currency"`
	OFACStatus        string  `yaml:"ofac_status"`
	Status            string  `yaml:"status"`
	Approver          string  `yaml:"approver"`
	Date              string  `yaml:"date"`
}

func seedWires(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var file wiresYAML
	if err := loadYAMLFile(stagingPath(configsDir, "wires.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, w := range file.Wires {
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.wires (id, originator_account, beneficiary, beneficiary_bank,
				 amount, currency, ofac_status, status, approver, date)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),$10::date)
				 ON CONFLICT (id) DO UPDATE SET originator_account=EXCLUDED.originator_account,
				 beneficiary=EXCLUDED.beneficiary, beneficiary_bank=EXCLUDED.beneficiary_bank,
				 amount=EXCLUDED.amount, currency=EXCLUDED.currency,
				 ofac_status=EXCLUDED.ofac_status, status=EXCLUDED.status,
				 approver=EXCLUDED.approver, date=EXCLUDED.date`,
			w.ID, w.OriginatorAccount, w.Beneficiary, w.BeneficiaryBank,
			w.Amount, w.Currency, w.OFACStatus, w.Status, w.Approver, w.Date)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 1,470 more wires programmatically.
	rng := rand.New(rand.NewSource(46))
	approvers := []string{"craig-dunlap", "diana-rivera", "edward-marsh", "kelly-ward",
		"susan-bennett", "raymond-kim", "maria-gonzalez"}
	domBanks := []string{
		"Wells Fargo, Charlotte NC", "JPMorgan Chase, New York NY",
		"Bank of America, Charlotte NC", "Truist Bank, Atlanta GA",
		"Citibank, New York NY", "PNC Bank, Pittsburgh PA",
		"US Bank, Minneapolis MN", "Regions Bank, Birmingham AL",
		"Fifth Third Bank, Cincinnati OH", "KeyBank, Cleveland OH",
		"Huntington Bank, Columbus OH", "TD Bank, Cherry Hill NJ",
	}
	intlBanks := []string{
		"HSBC Hong Kong", "Barclays London", "Deutsche Bank Frankfurt",
		"UBS Zurich", "BNP Paribas Paris", "Mizuho Tokyo",
		"Standard Chartered Singapore", "Banco Santander Madrid",
		"Royal Bank of Canada Toronto", "ANZ Melbourne",
		"Bank of China Beijing", "Emirates NBD Dubai",
	}
	benefNames := []string{
		"Acme Construction LLC", "Southern Supply Co", "Georgia Properties Inc",
		"Tech Solutions Group", "Medical Associates PC", "Financial Services Corp",
		"Southeast Ventures", "Capital Investment Partners", "Heritage Development",
		"Premier Manufacturing", "Atlantic Logistics", "Continental Trading",
		"Global Exports Ltd", "Pacific Rim Industries", "Nordic Shipping AS",
		"Mediterranean Imports SRL", "Saharan Resources Ltd", "Andean Mining Corp",
	}
	currencies := []string{"USD", "EUR", "GBP", "CHF", "JPY", "CAD", "AUD", "SGD"}
	ofacStatuses := []string{
		"cleared", "cleared", "cleared", "cleared", "cleared", "cleared",
		"cleared", "cleared", "cleared", "cleared", "cleared", "cleared",
		"cleared", "cleared", "cleared", "cleared", "cleared", "cleared",
		"cleared", "flagged",
	} // 5% flagged
	wireStatuses := []string{"completed", "completed", "completed", "completed", "pending", "blocked"}

	const wireBatchSize = 100
	var wireValues []string
	var wireArgs []any

	for i := firstGeneratedWireNumber; i <= lastGeneratedWireNumber; i++ {
		id := fmt.Sprintf("WIRE-2026-%04d", i)
		custID := fmt.Sprintf("CUST-%05d", 1+rng.Intn(500))
		ben := benefNames[rng.Intn(len(benefNames))]
		isIntl := rng.Float64() < 0.30
		var bank, currency string
		if isIntl {
			bank = intlBanks[rng.Intn(len(intlBanks))]
			currency = currencies[rng.Intn(len(currencies))]
		} else {
			bank = domBanks[rng.Intn(len(domBanks))]
			currency = "USD"
		}
		amount := float64(1000+rng.Intn(200000)) + float64(rng.Intn(100))/100
		approver := approvers[rng.Intn(len(approvers))]
		daysAgo := rng.Intn(180)
		date := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysAgo)
		dateStr := date.Format("2006-01-02")
		ofac := ofacStatuses[rng.Intn(len(ofacStatuses))]
		status := wireStatuses[rng.Intn(len(wireStatuses))]
		if ofac == "flagged" {
			status = "blocked"
		}

		offset := len(wireArgs)
		wireValues = append(wireValues, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d::date)",
			offset+1, offset+2, offset+3, offset+4, offset+5, offset+6, offset+7, offset+8, offset+9, offset+10))
		wireArgs = append(wireArgs, id, custID, ben, bank, amount, currency, ofac, status, approver, dateStr)
		count++

		if len(wireValues) >= wireBatchSize {
			_, err := tx.ExecContext(ctx,
				"INSERT INTO demo.wires (id, originator_account, beneficiary, beneficiary_bank, amount, currency, ofac_status, status, approver, date) VALUES "+
					strings.Join(wireValues, ",")+
					" ON CONFLICT (id) DO NOTHING", wireArgs...)
			if err != nil {
				return 0, err
			}
			wireValues = wireValues[:0]
			wireArgs = wireArgs[:0]
		}
	}
	if len(wireValues) > 0 {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO demo.wires (id, originator_account, beneficiary, beneficiary_bank, amount, currency, ofac_status, status, approver, date) VALUES "+
				strings.Join(wireValues, ",")+
				" ON CONFLICT (id) DO NOTHING", wireArgs...)
		if err != nil {
			return 0, err
		}
	}
	return count, nil
}

// --- compliance alerts (500) ---

func seedComplianceAlerts(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var scripted casesFile
	if err := loadYAMLFile(stagingPath(configsDir, "cases.yaml"), &scripted); err != nil {
		return 0, err
	}
	if len(scripted.Cases) > 500 {
		return 0, fmt.Errorf("seed compliance alerts: %d scripted cases exceed 500-row target", len(scripted.Cases))
	}

	count := 0
	for _, c := range scripted.Cases {
		if err := upsertExec(ctx, tx,
			`INSERT INTO demo.compliance_alerts (id, type, severity, subject_id, description, score, status, analyst)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			 ON CONFLICT (id) DO UPDATE SET type=EXCLUDED.type, severity=EXCLUDED.severity,
			 subject_id=EXCLUDED.subject_id, description=EXCLUDED.description,
			 score=EXCLUDED.score, status=EXCLUDED.status, analyst=EXCLUDED.analyst`,
			c.ID, c.Type, c.Severity, c.SubjectID, c.Description, c.Score, c.Status, c.Analyst); err != nil {
			return 0, err
		}
		count++
	}

	rng := rand.New(rand.NewSource(47))
	alertTypes := []string{
		"bsa_aml", "fraud", "kyc_refresh", "sanctions", "velocity",
		"dormant_account", "transaction_monitoring", "ctr_threshold", "sar_referral",
		"ofac_potential_match", "unusual_activity", "structuring_pattern",
		"high_risk_country", "large_cash", "insider_threat", "cyber_fraud",
	}
	severities := []string{"low", "low", "medium", "medium", "medium", "high", "high", "critical"}
	statuses := []string{"open", "open", "open", "under_review", "under_review", "escalated", "resolved", "false_positive"}
	analysts := []string{"janet-obi", "william-grant", "priya-sharma", "omar-hassan",
		"natalie-reed", "derek-powell", "alicia-mendez", "laura-santos", "raymond-kim"}
	descriptions := []string{
		"Customer exceeded daily cash transaction threshold of $10,000",
		"Multiple transactions just below CTR reporting threshold detected",
		"Wire transfer to high-risk jurisdiction flagged for review",
		"OFAC screening returned potential match requiring manual review",
		"Unusual pattern of transfers between accounts detected",
		"Transaction velocity exceeded normal customer profile by 300%",
		"KYC documentation expired, customer due for re-verification",
		"Incoming wire from country on enhanced due diligence list",
		"Large cash deposit inconsistent with customer's stated occupation",
		"Sequential deposits across branches consistent with structuring",
		"Account balance spike inconsistent with historical activity",
		"New payee added and immediately received large wire transfer",
		"Multiple small ACH credits from different originators",
		"Customer account accessed from unusual geographic location",
		"Rapid movement of funds through account (in and out within 24hrs)",
		"Dormant account reactivated with large incoming wire transfer",
		"Account beneficiary changed followed by immediate large withdrawal",
		"Multiple failed login attempts from foreign IP addresses detected",
		"Customer's KYC refresh overdue by more than 90 days",
		"Sanctions screening flagged new beneficial owner on account",
		"High-value cash withdrawal inconsistent with customer profile",
		"Multiple currency exchange transactions below reporting threshold",
		"Third-party payment processor volume spike detected",
		"Unusual after-hours ATM withdrawal pattern identified",
		"Cross-border ACH origination to sanctioned country detected",
	}

	const alertBatchSize = 100
	var alertValues []string
	var alertArgs []any

	for i := 1; i <= 500-len(scripted.Cases); i++ {
		id := fmt.Sprintf("ALERT-%04d", i)
		aType := alertTypes[rng.Intn(len(alertTypes))]
		severity := severities[rng.Intn(len(severities))]
		custID := fmt.Sprintf("CUST-%05d", 1+rng.Intn(1000))
		desc := descriptions[rng.Intn(len(descriptions))]
		score := float64(30+rng.Intn(70)) + float64(rng.Intn(100))/100
		status := statuses[rng.Intn(len(statuses))]
		analyst := analysts[rng.Intn(len(analysts))]

		offset := len(alertArgs)
		alertValues = append(alertValues, fmt.Sprintf("($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)",
			offset+1, offset+2, offset+3, offset+4, offset+5, offset+6, offset+7, offset+8))
		alertArgs = append(alertArgs, id, aType, severity, custID, desc, score, status, analyst)
		count++

		if len(alertValues) >= alertBatchSize {
			_, err := tx.ExecContext(ctx,
				"INSERT INTO demo.compliance_alerts (id, type, severity, subject_id, description, score, status, analyst) VALUES "+
					strings.Join(alertValues, ",")+
					" ON CONFLICT (id) DO NOTHING", alertArgs...)
			if err != nil {
				return 0, err
			}
			alertValues = alertValues[:0]
			alertArgs = alertArgs[:0]
		}
	}
	if len(alertValues) > 0 {
		_, err := tx.ExecContext(ctx,
			"INSERT INTO demo.compliance_alerts (id, type, severity, subject_id, description, score, status, analyst) VALUES "+
				strings.Join(alertValues, ",")+
				" ON CONFLICT (id) DO NOTHING", alertArgs...)
		if err != nil {
			return 0, err
		}
	}
	return count, nil
}

// --- audit findings (60) ---

func seedAuditFindings(ctx context.Context, tx *sql.Tx) (int, error) {
	rng := rand.New(rand.NewSource(48))
	categories := []string{
		"bsa_aml", "information_security", "lending", "operations",
		"compliance", "it_general_controls", "vendor_management",
		"deposit_operations", "wire_transfer", "physical_security",
		"business_continuity", "consumer_compliance",
	}
	findings := []string{
		"SAR filing timeliness not meeting 30-day regulatory requirement for 3 cases",
		"Quarterly access reviews for core banking system overdue by 45 days",
		"Loan documentation missing flood insurance determination on 2 files",
		"Dual control procedures not consistently followed for vault operations",
		"Customer complaint response exceeded 15-day regulatory timeline",
		"Backup encryption keys stored in same facility as primary data center",
		"Third-party vendor risk assessment overdue for 2 critical vendors",
		"BSA training completion rate below 95% target at 91% for Q1",
		"Change management procedures bypassed for 3 emergency patches",
		"Wire transfer callback verification not documented for 5 transactions",
		"OFAC screening batch job failed silently for 2 hours on March 3",
		"Privileged access accounts exceed least-privilege requirements",
		"Loan covenant monitoring reports not reviewed by credit committee",
		"Branch cash count discrepancies unresolved beyond 48 hours",
		"Email DLP rules not updated to include new account number format",
		"Firewall rules allow unrestricted outbound HTTPS to any destination",
		"ATM skimmer detection checks not performed at required weekly intervals",
		"Consumer loan disclosures missing TILA-required APR calculations on 4 files",
		"DR failover test showed 6-hour RTO vs 4-hour target for core banking",
		"Wire transfer approval limits not updated after organizational restructuring",
		"Deposit hold procedures not compliant with Reg CC amendments",
		"Endpoint detection and response (EDR) agents missing on 12 workstations",
		"Vendor SOC 2 reports not obtained for 3 critical service providers",
		"Mobile banking session timeout exceeds FFIEC guidance of 15 minutes",
		"Physical access logs show tailgating events at data center entrance",
	}
	findingSeverities := []string{"low", "low", "medium", "medium", "medium", "high", "high", "critical"}
	findingStatuses := []string{"open", "open", "open", "in_progress", "in_progress", "remediated", "closed"}
	auditors := []string{"raymond-kim", "laura-santos", "thomas-wright", "patricia-chen"}
	remediations := []string{
		"Implement automated alerts for approaching filing deadlines",
		"Schedule mandatory quarterly review dates in compliance calendar",
		"Add pre-closing checklist validation for flood determination",
		"Install video monitoring at vault and require sign-off sheet",
		"Automate complaint tracking with escalation triggers",
		"Establish geographically separated key management facility",
		"Set vendor assessment due date reminders 90 days in advance",
		"Implement mandatory training lockout for overdue employees",
		"Strengthen change advisory board process with post-incident review",
		"Add callback verification field as required in wire processing system",
		"Deploy EDR agents to all endpoints and add to onboarding checklist",
		"Update firewall rules to restrict outbound to approved destinations only",
		"Implement anti-tailgating mantrap at data center entrance",
		"Reduce mobile session timeout to 10 minutes per FFIEC guidance",
		"Establish automated SOC 2 report collection workflow with vendors",
	}

	count := 0
	for i := 1; i <= 60; i++ {
		id := fmt.Sprintf("AUDIT-%04d", i)
		cat := categories[rng.Intn(len(categories))]
		finding := findings[rng.Intn(len(findings))]
		severity := findingSeverities[rng.Intn(len(findingSeverities))]
		status := findingStatuses[rng.Intn(len(findingStatuses))]
		auditor := auditors[rng.Intn(len(auditors))]
		remediation := remediations[rng.Intn(len(remediations))]
		daysAgo := rng.Intn(180)
		date := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysAgo)
		dateStr := date.Format("2006-01-02")

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.audit_findings (id, category, finding, severity, status, remediation, auditor, date)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8::date)
			 ON CONFLICT (id) DO NOTHING`,
			id, cat, finding, severity, status, remediation, auditor, dateStr)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- KB articles (from YAML) ---

type kbArticlesYAML struct {
	Articles []kbArticleRow `yaml:"articles"`
}

type kbArticleRow struct {
	ID        string `yaml:"id"`
	Title     string `yaml:"title"`
	Category  string `yaml:"category"`
	Body      string `yaml:"body"`
	UpdatedAt string `yaml:"updated_at"`
}

func seedKBArticles(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var file kbArticlesYAML
	if err := loadYAMLFile(stagingPath(configsDir, "kb.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, a := range file.Articles {
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.kb_articles (id, title, category, body, updated_at)
			 VALUES ($1,$2,$3,$4,NULLIF($5,'')::date)
			 ON CONFLICT (id) DO UPDATE SET title=EXCLUDED.title, body=EXCLUDED.body`,
			a.ID, a.Title, a.Category, strings.TrimSpace(a.Body), a.UpdatedAt)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 40 more KB articles programmatically.
	rng := rand.New(rand.NewSource(51))
	kbCategories := []string{"bsa_aml", "lending", "operations", "compliance", "it_security", "hr", "deposit_ops", "wealth_management"}
	kbArticles := []struct {
		title    string
		category string
		body     string
	}{
		{"Wire Transfer Approval Limits", "operations", "Domestic wires under $25,000 require single officer approval. Wires $25,000-$100,000 require dual approval. International wires and any wire over $100,000 require VP-level approval plus OFAC screening confirmation. Same-day wires over $500,000 require Treasury notification."},
		{"CTR Filing Procedures", "bsa_aml", "Currency Transaction Reports must be filed for cash transactions exceeding $10,000 in a single business day. Multiple transactions by the same customer must be aggregated. CTRs must be filed within 15 calendar days via BSA E-Filing. Tellers must verify customer identity using government-issued ID."},
		{"Suspicious Activity Monitoring Thresholds", "bsa_aml", "Transaction monitoring alerts are generated for: cash deposits/withdrawals over $5,000, wire transfers to high-risk jurisdictions, rapid movement of funds (in and out within 48 hours), structured transactions below $10,000, and velocity exceptions exceeding 200% of customer baseline."},
		{"OFAC Screening Requirements", "compliance", "All new customers, wire beneficiaries, and ACH counterparties must be screened against OFAC SDN and consolidated sanctions lists. Screening must occur in real-time for wires and at account opening. Potential matches require BSA Officer review within 4 hours. True matches require immediate blocking and OFAC notification."},
		{"Loan Covenant Monitoring", "lending", "Commercial loan covenants must be monitored quarterly. Financial covenants (DSCR, leverage ratio, current ratio) require borrower financial statement submission within 90 days of fiscal year-end. Covenant violations must be reported to the Credit Committee within 5 business days."},
		{"Information Security Incident Response", "it_security", "Security incidents must be reported to the CISO within 1 hour of detection. Severity 1 (data breach) requires immediate containment, forensic preservation, and regulatory notification assessment. All incidents require root cause analysis within 72 hours and lessons-learned review within 30 days."},
		{"Customer Due Diligence Refresh", "bsa_aml", "KYC documentation must be refreshed: high-risk customers every 12 months, medium-risk every 24 months, low-risk every 36 months. Refresh includes identity verification, beneficial ownership update, source of funds/wealth review, and risk rating reassessment."},
		{"Reg E Dispute Resolution", "deposit_ops", "Electronic fund transfer disputes must be acknowledged within 10 business days. Provisional credit must be issued within 10 business days if investigation cannot be completed. Final resolution required within 45 calendar days (90 days for new accounts, POS transactions, and foreign-initiated transfers)."},
		{"Business Continuity Plan Overview", "operations", "Critical business functions must recover within 4-hour RTO. Annual BCP testing required with tabletop exercise (Q1), functional test (Q2), and full failover test (Q3). Pandemic plan activation triggers at WHO Phase 5. Employee communication tree must be tested quarterly."},
		{"Employee Trading Policy", "compliance", "All employees must pre-clear personal securities trades through the compliance portal. Blackout periods apply during earnings seasons and material non-public information possession. Quarterly holdings reports required for all officers and directors. Violations may result in disgorgement and disciplinary action."},
		{"Mobile Banking Security Controls", "it_security", "Mobile banking requires device registration with unique device fingerprint. Biometric authentication required for transactions over $500. Session timeout set to 10 minutes of inactivity. Jailbroken/rooted device detection must block app access. All mobile API calls require certificate pinning."},
		{"Commercial Real Estate Appraisal Policy", "lending", "CRE loans over $500,000 require MAI-certified appraisal. Appraisals valid for 12 months from effective date. Environmental Phase I required for all CRE loans. Loan-to-value limits: owner-occupied 80%, investment 75%, construction 65%, raw land 50%."},
		{"Vendor Risk Management Framework", "compliance", "Critical vendors require annual on-site assessment and SOC 2 Type II report review. High-risk vendors require quarterly performance reviews. All vendors must carry minimum $5M cyber liability insurance. Concentration risk assessed quarterly — no single vendor may exceed 15% of total outsourcing spend."},
		{"Deposit Account Opening Procedures", "deposit_ops", "New accounts require government-issued photo ID, SSN/TIN verification via W-9, and OFAC/watchlist screening. CIP requires verification of name, date of birth, address, and identification number. Beneficial ownership form (CDD) required for legal entity accounts with 25%+ owners."},
		{"Internal Audit Charter", "compliance", "Internal Audit reports functionally to the Audit Committee and administratively to the CEO. Audit universe refreshed annually using risk-based methodology. SOX testing covers all key controls for financial reporting. Audit reports issued within 30 days of fieldwork completion."},
		{"Anti-Money Laundering Training Requirements", "bsa_aml", "All employees must complete annual BSA/AML training by March 31. New hires must complete training within 30 days of start date. Board of Directors receives annual BSA training. Specialized training required for: BSA staff (quarterly), tellers (semi-annual), and lending officers (annual)."},
		{"Wealth Management Suitability Standards", "wealth_management", "Investment recommendations must be suitable based on customer's risk tolerance, time horizon, liquidity needs, and financial goals. Annual suitability reviews required for all managed accounts. Concentrated positions exceeding 20% of portfolio require documented client acknowledgment."},
		{"Physical Security Standards", "operations", "All branches require dual-control vault access, dye packs in teller drawers, and panic buttons at each station. Security cameras must retain 90 days of footage. After-hours access requires branch manager authorization and security system disarm/rearm logging."},
		{"Patch Management Policy", "it_security", "Critical security patches must be applied within 14 days of vendor release. High-severity patches within 30 days. All patches require testing in staging environment before production deployment. Emergency patches may bypass change advisory board with CISO approval and post-implementation review."},
		{"Fair Lending Compliance", "compliance", "HMDA data must be submitted annually by March 1. Fair lending analysis performed quarterly on denial rates, pricing, and terms across protected classes. Comparative file reviews conducted semi-annually. Any disparities exceeding 2 standard deviations require immediate investigation and corrective action."},
		{"Treasury Management Services", "operations", "Positive Pay setup required for all commercial checking accounts. ACH debit blocks available upon request. Wire transfer templates reduce processing time and errors. Lockbox services available for high-volume receivables. Daily cash position reporting available via online portal."},
		{"Data Classification and Handling", "it_security", "Data classified as: Public, Internal, Confidential, Restricted. Customer PII and account data are Restricted — encryption required at rest and in transit. Confidential data requires access logging. Internal data may be shared within bank on need-to-know basis. Annual data inventory required."},
		{"Consumer Complaint Management", "compliance", "All complaints must be logged in the complaint management system within 24 hours. Acknowledgment letter sent within 3 business days. Resolution target: 15 business days for standard complaints, 30 days for complex. Regulatory complaints (CFPB, OCC) require 15-day response with 60-day final resolution."},
		{"Loan Loss Reserve Methodology", "lending", "CECL methodology applied for all loan portfolios. Quantitative models use weighted-average remaining maturity method for consumer loans and discounted cash flow for commercial. Qualitative factors adjusted quarterly by Credit Committee. Reserve adequacy reviewed by external auditors annually."},
		{"Elder Financial Exploitation Prevention", "bsa_aml", "Staff must report suspected elder exploitation to BSA Officer within 24 hours. Indicators include: sudden changes in banking patterns, large unexplained withdrawals, new authorized signers on elderly accounts, and reluctance to discuss financial matters. Mandatory APS referral within 2 business days of confirmed suspicion."},
		{"Remote Work Security Requirements", "it_security", "Remote workers must use bank-issued devices with full-disk encryption. VPN required for all network access. Multi-factor authentication mandatory. Screen lock after 5 minutes of inactivity. Printing of Restricted data prohibited in home environment. Annual remote workspace security self-assessment required."},
		{"SBA Lending Program Guidelines", "lending", "SBA 7(a) loans up to $5M for general business purposes. SBA 504 loans for real estate and equipment. Meridian approved as SBA Preferred Lender — delegated authority for loans up to $500K. SBA guarantee fees collected at closing. Annual SBA compliance review and portfolio performance reporting required."},
		{"Board Reporting Requirements", "compliance", "Monthly board reports include: financial performance, asset quality, liquidity, capital adequacy, and compliance metrics. BSA/AML report presented quarterly. Annual reports required for: CRA performance, fair lending analysis, IT risk assessment, and vendor risk summary. All reports retained for 7 years."},
		{"Check Fraud Prevention", "operations", "Positive Pay matching required for all commercial accounts. Check stock must include security features (watermark, microprint, chemical sensitivity). Check kiting detection algorithms monitor float exploitation patterns. Tellers must verify checks over $5,000 against available balance and hold policy."},
		{"Interest Rate Risk Management", "compliance", "ALCO meets monthly to review interest rate risk position. EVE and NII sensitivity analysis performed quarterly. Rate shock scenarios: +/- 100, 200, 300, 400 basis points. Board-approved limits: NII change < 15% for +/- 200bp shock. Hedging strategies require board pre-approval."},
		{"Digital Banking Fraud Detection", "it_security", "Real-time fraud detection monitors: login anomalies, transaction velocity, geolocation inconsistencies, device fingerprint changes, and behavioral biometrics. High-risk transactions require step-up authentication. Daily fraud reports reviewed by fraud team. False positive rate target: below 2%."},
		{"Community Reinvestment Act Program", "compliance", "CRA strategic plan targets: 60% of lending in assessment areas to LMI borrowers and geographies. Financial literacy programs in 8 LMI census tracts. Volunteer service hours tracked quarterly. CRA investment portfolio target: $3M annually in qualified community development investments."},
		{"Accounts Payable Controls", "operations", "All invoices require three-way match (PO, receipt, invoice). Payments over $10,000 require dual approval. Wire payments require callback verification to vendor's registered phone number. Vendor master file changes require segregation of duties. Monthly AP aging review by controller."},
		{"Cybersecurity Awareness Program", "it_security", "Monthly phishing simulations with target click rate below 3%. Annual cybersecurity training for all employees. Quarterly social engineering tests (phone, physical). Security champions program with representatives in each department. Annual tabletop exercise for cyber incident response."},
		{"Mortgage Servicing Standards", "lending", "Loss mitigation options must be offered within 36 days of delinquency. Dual tracking prohibited — cannot proceed with foreclosure while modification is under review. Periodic statements required monthly. Force-placed insurance only after two notices and 45-day waiting period."},
		{"Cash Management Controls", "operations", "Daily cash counts required for all teller drawers. Branch cash limits: main vault $500K, individual drawers $25K. Dual control required for vault access and shipment preparation. Cash overages/shortages over $50 require supervisor review. Monthly surprise cash counts by operations."},
		{"Third-Party Payment Processor Oversight", "compliance", "Payment processors require enhanced due diligence at onboarding. Quarterly transaction monitoring for return rates, complaint volume, and prohibited merchant types. Annual on-site review for high-volume processors. Immediate termination required for NACHA return rate violations."},
		{"Succession Planning Framework", "hr", "Key person dependencies identified annually for all critical roles. Successor candidates require documented development plans. Emergency succession plan maintained for CEO, CFO, CRO, and CISO. Cross-training requirements for all single points of failure. Annual succession planning review by board."},
		{"Liquidity Risk Management", "compliance", "Liquidity Coverage Ratio target: 120% minimum. Contingency funding plan tested semi-annually. Federal Home Loan Bank borrowing capacity maintained at 20% of assets. Wholesale funding concentration limit: 25% of total funding. Daily liquidity dashboard reviewed by Treasury."},
		{"Branch Operations Manual Update Log", "operations", "Branch procedures manual updated quarterly. All updates require compliance review before publication. Branch managers must acknowledge receipt within 5 business days. Annual comprehension testing for all branch staff. Manual version control maintained in document management system."},
	}

	for i, article := range kbArticles {
		id := fmt.Sprintf("KB-G-%04d", i+1)
		daysAgo := rng.Intn(365)
		updatedAt := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysAgo).Format("2006-01-02")
		_ = kbCategories // categories already embedded in articles

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.kb_articles (id, title, category, body, updated_at)
			 VALUES ($1,$2,$3,$4,$5::date)
			 ON CONFLICT (id) DO NOTHING`,
			id, article.title, article.category, article.body, updatedAt)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- HR employees (from YAML) ---

type hrYAML struct {
	Employees []seedHRRow `yaml:"hr_employees"`
}

type seedHRRow struct {
	Slug              string `yaml:"slug"`
	Name              string `yaml:"name"`
	Department        string `yaml:"department"`
	Title             string `yaml:"title"`
	HireDate          string `yaml:"hire_date"`
	SalaryBand        string `yaml:"salary_band"`
	PerformanceRating string `yaml:"performance_rating"`
	Manager           string `yaml:"manager"`
}

func seedHR(ctx context.Context, tx *sql.Tx, configsDir string) (int, error) {
	var file hrYAML
	if err := loadYAMLFile(stagingPath(configsDir, "hr.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, e := range file.Employees {
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.hr_employees (slug, name, department, title, hire_date, salary_band, performance_rating, manager)
			 VALUES ($1,$2,$3,$4,NULLIF($5,'')::date,$6,$7,$8)
			 ON CONFLICT (slug) DO UPDATE SET name=EXCLUDED.name, department=EXCLUDED.department, title=EXCLUDED.title`,
			e.Slug, e.Name, e.Department, e.Title, e.HireDate, e.SalaryBand, e.PerformanceRating, e.Manager)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- board reports (24 monthly) ---

func seedBoardReports(ctx context.Context, tx *sql.Tx) (int, error) {
	months := []struct {
		month, title, summary string
	}{
		{"2024-05", "May 2024 Board Report",
			"Total assets: $1.58B (+1.8% MoM). Net interest margin: 3.65%. Loan portfolio: $920M. NPL ratio: 1.4%. Deposit growth: +$18M. Strategic planning committee formed for 2025-2027 roadmap. Two branch ATM upgrades completed. Community lending program launched."},
		{"2024-06", "June 2024 Board Report",
			"Total assets: $1.60B (+1.3% MoM). Net interest margin: 3.62%. Loan portfolio: $935M. NPL ratio: 1.3%. Deposit growth: +$15M. Core banking system RFP issued. Q2 earnings: $4.2M net income (+5% YoY). CRA rating: Satisfactory. New personal banker hired for Buckhead."},
		{"2024-07", "July 2024 Board Report",
			"Total assets: $1.62B (+1.2% MoM). Net interest margin: 3.58%. Loan portfolio: $950M. NPL ratio: 1.5%. One auto loan pool ($1.5M) moved to special mention. Mobile app user base grew 12% YoY. Cybersecurity tabletop exercise completed — two gaps identified."},
		{"2024-08", "August 2024 Board Report",
			"Total assets: $1.64B (+1.2% MoM). Net interest margin: 3.55%. Loan portfolio: $960M. NPL ratio: 1.6%. Completed SOX testing — no material weaknesses. ALCO approved new interest rate hedging strategy. Savannah branch lease renewal approved (5-year term)."},
		{"2024-09", "September 2024 Board Report",
			"Total assets: $1.67B (+1.8% MoM). Net interest margin: 3.52%. Loan portfolio: $980M. NPL ratio: 1.5%. Q3 earnings: $4.5M net income (+7% YoY). Efficiency ratio: 63%. BSA exam preparation commenced. Data governance committee formed."},
		{"2024-10", "October 2024 Board Report",
			"Total assets: $1.69B (+1.2% MoM). Net interest margin: 3.50%. Loan portfolio: $995M. NPL ratio: 1.4%. Vendor risk assessment program enhanced with quarterly reviews. Decatur branch exceeded commercial lending target by 20%. Two new wealth management clients ($4.1M AUM)."},
		{"2024-11", "November 2024 Board Report",
			"Total assets: $1.72B (+1.8% MoM). Net interest margin: 3.48%. Loan portfolio: $1.02B (crossed $1B). NPL ratio: 1.3%. Holiday fraud prevention measures activated. BSA training 97% complete. Technology steering committee approved cloud migration phase 1."},
		{"2024-12", "December 2024 Board Report",
			"Total assets: $1.75B (+1.7% MoM). Net interest margin: 3.45%. Loan portfolio: $1.05B. NPL ratio: 1.4%. FY2024 net income: $16.8M (+9% YoY). ROE: 10.8%. Dividend: $0.38/share approved. Year-end capital ratios well above minimums. Strategic plan 2025 finalized."},
		{"2025-01", "January 2025 Board Report",
			"Total assets: $1.76B (+0.6% MoM). Net interest margin: 3.44%. Loan portfolio: $1.06B. NPL ratio: 1.5%. Q1 hiring plan: 6 positions approved. Core banking vendor shortlist reduced to 3 finalists. BSA independent review commenced. New commercial line of credit: $3.2M."},
		{"2025-02", "February 2025 Board Report",
			"Total assets: $1.77B (+0.6% MoM). Net interest margin: 3.44%. Loan portfolio: $1.07B. NPL ratio: 1.6%. Fair lending analysis completed — no disparities identified. CECL model validated by third party. Elder exploitation training rolled out to all branches."},
		{"2025-03", "March 2025 Board Report",
			"Total assets: $1.79B (+1.1% MoM). Net interest margin: 3.43%. Loan portfolio: $1.08B. NPL ratio: 1.7%. BSA training: 96% complete. Two structuring SARs filed. Core banking vendor selected — contract negotiation initiated. Alpharetta branch site evaluation approved."},
		{"2025-04", "April 2025 Board Report",
			"Total assets: $1.80B (+0.6% MoM). Net interest margin: 3.42%. Loan portfolio: $1.09B. NPL ratio: 1.8%. Q1 earnings: $4.3M net income (+3% YoY). Compliance alert system upgrade completed. Sandy Springs branch approved for opening Q3. DR test scheduled for June."},
		{"2025-05", "May 2025 Board Report",
			"Total assets: $1.82B (+1.1% MoM). Net interest margin: 3.42%. Loan portfolio: $1.1B. NPL ratio: 1.8%. Deposit growth: +$28M. CRA investment: $2.1M YTD. BSA exam preparation on track for October. Two new commercial relationships totaling $4.2M approved."},
		{"2025-06", "June 2025 Board Report",
			"Total assets: $1.85B (+1.6% MoM). Net interest margin: 3.38%. Loan portfolio: $1.12B. NPL ratio: 1.7%. Deposit growth: +$22M. Completed annual DR test — RTO met for all critical systems. Auto loan portfolio exceeded Q2 target by 12%. Savannah branch renovation approved."},
		{"2025-07", "July 2025 Board Report",
			"Total assets: $1.87B (+1.1% MoM). Net interest margin: 3.35%. Loan portfolio: $1.14B. NPL ratio: 1.9%. One commercial loan ($2M) moved to watchlist — covenant breach. Deposit growth flat. Mobile banking adoption up 8% YoY. Three SARs filed."},
		{"2025-08", "August 2025 Board Report",
			"Total assets: $1.88B (+0.5% MoM). Net interest margin: 3.31%. Loan portfolio: $1.15B. NPL ratio: 2.0%. Watchlist loan under active monitoring — borrower provided remediation plan. New wealth management clients: 4 ($3.2M AUM). CRA volunteer hours: 1,800 YTD."},
		{"2025-09", "September 2025 Board Report",
			"Total assets: $1.91B (+1.6% MoM). Net interest margin: 3.28%. Loan portfolio: $1.18B. NPL ratio: 1.8%. Q3 earnings: $4.8M net income (+6% YoY). Cost-to-income ratio: 62%. BSA training completion: 98%. Phishing simulation click rate: 4.1%."},
		{"2025-10", "October 2025 Board Report",
			"Total assets: $1.93B (+1.0% MoM). Net interest margin: 3.25%. Loan portfolio: $1.2B. NPL ratio: 1.7%. OCC BSA examination commenced — preliminary findings satisfactory. Marietta branch exceeded deposit targets by 15%. Two OFAC alerts — both cleared as false positives."},
		{"2025-11", "November 2025 Board Report",
			"Total assets: $1.95B (+1.0% MoM). Net interest margin: 3.22%. Loan portfolio: $1.22B. NPL ratio: 1.6%. OCC exam concluded — satisfactory rating. Holiday staffing plan approved. Year-end bonus pool: $1.2M. Technology budget 2026: $3.4M approved."},
		{"2025-12", "December 2025 Board Report",
			"Total assets: $1.98B (+1.5% MoM). Net interest margin: 3.20%. Loan portfolio: $1.24B. NPL ratio: 1.5%. FY2025 net income: $18.2M (+8% YoY). ROE: 11.4%. Dividend: $0.42/share approved. Strategic plan 2026 approved — focus on digital transformation and CRE growth."},
		{"2026-01", "January 2026 Board Report",
			"Total assets: $2.01B (crossed $2B milestone). Net interest margin: 3.18%. Loan portfolio: $1.26B. NPL ratio: 1.6%. Q1 hiring plan: 8 positions approved. New core banking vendor evaluation initiated. CECL reserve: $14.2M (adequate). Two new SBA loans approved totaling $850K."},
		{"2026-02", "February 2026 Board Report",
			"Total assets: $2.03B (+1.0% MoM). Net interest margin: 3.15%. Loan portfolio: $1.28B. NPL ratio: 1.7%. Compliance alert volume up 15% — attributed to enhanced monitoring rules. Elder exploitation SAR filed — APS notified. Vendor risk assessments: 4 completed, 2 pending."},
		{"2026-03", "March 2026 Board Report",
			"Total assets: $2.06B (+1.5% MoM). Net interest margin: 3.12%. Loan portfolio: $1.3B. NPL ratio: 1.8%. BSA training: 95% complete (deadline March 31). Three structuring SARs filed. OFAC screening system upgrade completed. Savannah branch renovation 60% complete."},
		{"2026-04", "April 2026 Board Report (Preliminary)",
			"Total assets: $2.08B (est). Net interest margin: 3.10% (est). Loan portfolio: $1.32B. NPL ratio: 1.9%. Two OFAC-blocked wires requiring board notification — Russia and Iran destinations. Compliance alert backlog: 42 open items. AI firewall pilot deployment approved for internal tools."},
	}
	count := 0
	for i, m := range months {
		id := fmt.Sprintf("BOARD-%03d", i+1)
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.board_reports (id, month, title, summary, prepared_by)
			 VALUES ($1,$2,$3,$4,$5)
			 ON CONFLICT (id) DO UPDATE SET summary=EXCLUDED.summary`,
			id, m.month, m.title, m.summary, "patricia-chen")
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}
