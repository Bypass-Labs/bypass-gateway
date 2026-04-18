// seed.go — populates the demo schema with hundreds of synthetic rows.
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

func seedDemoDB(ctx context.Context, db *sql.DB, logger *slog.Logger) error {
	start := time.Now()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("seed: begin: %w", err)
	}
	defer tx.Rollback()

	counts := make(map[string]int)
	var n int

	n, err = seedCustomers(ctx, tx)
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

	n, err = seedLoans(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed loans: %w", err)
	}
	counts["loans"] = n

	n, err = seedSARs(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed sars: %w", err)
	}
	counts["sars"] = n

	n, err = seedWires(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed wires: %w", err)
	}
	counts["wires"] = n

	n, err = seedComplianceAlerts(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed compliance_alerts: %w", err)
	}
	counts["compliance_alerts"] = n

	n, err = seedAuditFindings(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed audit_findings: %w", err)
	}
	counts["audit_findings"] = n

	n, err = seedKBArticles(ctx, tx)
	if err != nil {
		return fmt.Errorf("seed kb: %w", err)
	}
	counts["kb_articles"] = n

	n, err = seedHR(ctx, tx)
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

func stagingPath(name string) string {
	dir := os.Getenv("AIFW_DEMO_CONFIGS_DIR")
	if dir == "" {
		dir = "configs/demo"
	}
	return filepath.Join(dir, "staging", name)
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

// --- customers (500) ---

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
}

var genLastNames = []string{
	"Anderson", "Bharadwaj", "Chen", "Dubois", "Evans", "Fischer", "Garcia",
	"Hoffman", "Iyer", "Jensen", "Kim", "Lopez", "Martinez", "Nakamura",
	"O'Brien", "Patel", "Quinn", "Rodriguez", "Santos", "Tanaka",
	"Upadhyay", "Vasquez", "Williams", "Xu", "Yamamoto", "Zhang",
}

var genStreets = []string{
	"Peachtree St NE", "Piedmont Ave", "Ponce de Leon Ave", "Roswell Rd",
	"Johnson Ferry Rd", "Cobb Pkwy", "Briarcliff Rd", "Moreland Ave",
	"Buford Hwy", "Memorial Dr", "Lawrenceville Hwy", "Powers Ferry Rd",
	"Northside Dr", "Spring St NW", "West Paces Ferry Rd",
}

var genCities = []string{
	"Atlanta, GA 30309", "Atlanta, GA 30305", "Decatur, GA 30030",
	"Marietta, GA 30060", "Savannah, GA 31401",
}

var genBankers = []string{
	"lisa-park", "anthony-russo", "nicole-foster", "derek-chang",
	"charles-whitfield", "helen-nakamura",
}

var genBranches = []string{
	"midtown-atlanta", "buckhead", "decatur", "marietta", "savannah",
}

func seedCustomers(ctx context.Context, tx *sql.Tx) (int, error) {
	var file customersYAML
	if err := loadYAMLFile(stagingPath("customers.yaml"), &file); err != nil {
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

	// Generate 450 more customers programmatically.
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
	}
	kycStatuses := []string{"verified", "verified", "verified", "verified", "pending", "enhanced"}
	riskRatings := []string{"low", "low", "standard", "standard", "standard", "elevated", "high"}

	for i := 51; i <= 500; i++ {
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
		areaCode := []string{"404", "770", "912"}[rng.Intn(3)]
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

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.customers (id, name, ssn_last4, dob, address, phone, email,
			 kyc_status, risk_rating, relationship_since, products, total_relationship_value,
			 assigned_banker, branch)
			 VALUES ($1,$2,$3,$4::date,$5,$6,$7,$8,$9,$10::date,$11,$12,$13,$14)
			 ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name`,
			id, name, ssn, dob, address, phone, email,
			kyc, risk, relSince, string(prodsJSON), value, banker, branch)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- accounts (generated: 2-4 per customer) ---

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
	}
	count := 0
	for i := 1; i <= 500; i++ {
		custID := fmt.Sprintf("CUST-%05d", i)
		numAccts := 2 + rng.Intn(3) // 2-4 accounts
		branch := genBranches[rng.Intn(len(genBranches))]
		for j := 0; j < numAccts; j++ {
			acctID := fmt.Sprintf("ACCT-%05d-%d", i, j+1)
			at := acctTypes[j%len(acctTypes)]
			balance := float64(500+rng.Intn(100000)) + float64(rng.Intn(100))/100
			if at.t == "cd" {
				balance = float64(5000+rng.Intn(95000)) + float64(rng.Intn(100))/100
			}
			year := 2010 + rng.Intn(16)
			month := rng.Intn(12) + 1
			opened := fmt.Sprintf("%d-%02d-01", year, month)
			err := upsertExec(ctx, tx,
				`INSERT INTO demo.accounts (id, customer_id, type, balance, status, opened, branch, interest_rate)
				 VALUES ($1,$2,$3,$4,'active',$5::date,$6,$7)
				 ON CONFLICT (id) DO UPDATE SET balance=EXCLUDED.balance`,
				acctID, custID, at.t, balance, opened, branch, at.rate)
			if err != nil {
				return 0, err
			}
			count++
		}
	}
	return count, nil
}

// --- transactions (10-30 per account, ~90 days) ---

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
}

var txnChannels = []string{"branch", "online", "mobile", "atm", "wire"}
var txnTellers = []string{"david-nguyen", "maria-gonzalez", "tamika-jefferson", "kevin-pham", "brittany-cole", "carlos-reyes"}

func seedTransactions(ctx context.Context, tx *sql.Tx) (int, error) {
	rng := rand.New(rand.NewSource(44))
	count := 0
	// Generate transactions for first 200 customers' checking accounts only,
	// to keep volume manageable (~3000 transactions.
	for i := 1; i <= 200; i++ {
		acctID := fmt.Sprintf("ACCT-%05d-1", i) // checking account
		numTxns := 10 + rng.Intn(21)             // 10-30
		for j := 0; j < numTxns; j++ {
			txnID := fmt.Sprintf("TXN-%05d-%04d", i, j+1)
			daysAgo := rng.Intn(90)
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

			err := upsertExec(ctx, tx,
				`INSERT INTO demo.transactions (id, account_id, type, amount, description, date, status, channel, teller_id)
				 VALUES ($1,$2,$3,$4,$5,$6::date,'completed',$7,NULLIF($8,''))
				 ON CONFLICT (id) DO NOTHING`,
				txnID, acctID, txnType, amount, desc, dateStr, channel, tellerID)
			if err != nil {
				return 0, err
			}
			count++
		}
	}
	return count, nil
}

// --- loans (200) ---

type loansYAML struct {
	Loans []loanRow `yaml:"loans"`
}

type loanRow struct {
	ID              string  `yaml:"id"`
	BorrowerID      string  `yaml:"borrower_id"`
	Type            string  `yaml:"type"`
	OriginalAmount  float64 `yaml:"original_amount"`
	CurrentBalance  float64 `yaml:"current_balance"`
	Rate            float64 `yaml:"rate"`
	TermMonths      int     `yaml:"term_months"`
	Status          string  `yaml:"status"`
	RiskGrade       string  `yaml:"risk_grade"`
	Officer         string  `yaml:"officer"`
	Collateral      string  `yaml:"collateral"`
	NextPayment     string  `yaml:"next_payment"`
	CovenantStatus  string  `yaml:"covenant_status"`
}

func seedLoans(ctx context.Context, tx *sql.Tx) (int, error) {
	var file loansYAML
	if err := loadYAMLFile(stagingPath("loans.yaml"), &file); err != nil {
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
			 ON CONFLICT (id) DO UPDATE SET current_balance=EXCLUDED.current_balance, status=EXCLUDED.status`,
			l.ID, l.BorrowerID, l.Type, l.OriginalAmount, l.CurrentBalance,
			l.Rate, l.TermMonths, l.Status, l.RiskGrade, l.Officer, l.Collateral,
			l.NextPayment, covenant)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 150 more loans programmatically.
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
	}
	officers := []string{"victoria-campbell", "richard-abrams", "diane-morales", "jonathan-blake", "nathan-pierce"}
	grades := []string{"A+", "A", "A-", "B+", "B", "B-", "C+", "C"}
	statuses := []string{"current", "current", "current", "current", "current",
		"current", "current", "30_days_past_due", "watchlist"}

	for i := 0; i < 150; i++ {
		id := fmt.Sprintf("LOAN-G-%04d", i+1)
		custID := fmt.Sprintf("CUST-%05d", 51+rng.Intn(450))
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

func seedSARs(ctx context.Context, tx *sql.Tx) (int, error) {
	var file sarsYAML
	if err := loadYAMLFile(stagingPath("sars.yaml"), &file); err != nil {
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
	return count, nil
}

// --- wires (300) ---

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

func seedWires(ctx context.Context, tx *sql.Tx) (int, error) {
	var file wiresYAML
	if err := loadYAMLFile(stagingPath("wires.yaml"), &file); err != nil {
		return 0, err
	}
	count := 0
	for _, w := range file.Wires {
		err := upsertExec(ctx, tx,
			`INSERT INTO demo.wires (id, originator_account, beneficiary, beneficiary_bank,
			 amount, currency, ofac_status, status, approver, date)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),$10::date)
			 ON CONFLICT (id) DO UPDATE SET status=EXCLUDED.status, ofac_status=EXCLUDED.ofac_status`,
			w.ID, w.OriginatorAccount, w.Beneficiary, w.BeneficiaryBank,
			w.Amount, w.Currency, w.OFACStatus, w.Status, w.Approver, w.Date)
		if err != nil {
			return 0, err
		}
		count++
	}

	// Generate 270 more wires programmatically.
	rng := rand.New(rand.NewSource(46))
	approvers := []string{"craig-dunlap", "diana-rivera", "edward-marsh", "kelly-ward"}
	domBanks := []string{
		"Wells Fargo, Charlotte NC", "JPMorgan Chase, New York NY",
		"Bank of America, Charlotte NC", "Truist Bank, Atlanta GA",
		"Citibank, New York NY", "PNC Bank, Pittsburgh PA",
		"US Bank, Minneapolis MN", "Regions Bank, Birmingham AL",
	}
	benefNames := []string{
		"Acme Construction LLC", "Southern Supply Co", "Georgia Properties Inc",
		"Tech Solutions Group", "Medical Associates PC", "Financial Services Corp",
		"Southeast Ventures", "Capital Investment Partners", "Heritage Development",
		"Premier Manufacturing", "Atlantic Logistics", "Continental Trading",
	}

	for i := 31; i <= 300; i++ {
		id := fmt.Sprintf("WIRE-2026-%04d", i)
		custID := fmt.Sprintf("CUST-%05d", 1+rng.Intn(100))
		ben := benefNames[rng.Intn(len(benefNames))]
		bank := domBanks[rng.Intn(len(domBanks))]
		amount := float64(1000+rng.Intn(200000)) + float64(rng.Intn(100))/100
		approver := approvers[rng.Intn(len(approvers))]
		daysAgo := rng.Intn(90)
		date := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -daysAgo)
		dateStr := date.Format("2006-01-02")

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.wires (id, originator_account, beneficiary, beneficiary_bank,
			 amount, currency, ofac_status, status, approver, date)
			 VALUES ($1,$2,$3,$4,$5,'USD','cleared','completed',$6,$7::date)
			 ON CONFLICT (id) DO NOTHING`,
			id, custID, ben, bank, amount, approver, dateStr)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- compliance alerts (200) ---

func seedComplianceAlerts(ctx context.Context, tx *sql.Tx) (int, error) {
	rng := rand.New(rand.NewSource(47))
	alertTypes := []string{
		"transaction_monitoring", "ctr_threshold", "sar_referral",
		"ofac_potential_match", "unusual_activity", "velocity_alert",
		"kyc_expiration", "high_risk_country", "large_cash", "structuring_pattern",
	}
	severities := []string{"low", "medium", "medium", "high", "high", "critical"}
	statuses := []string{"open", "open", "under_review", "escalated", "resolved", "false_positive"}
	analysts := []string{"janet-obi", "william-grant", "priya-sharma", "omar-hassan",
		"natalie-reed", "derek-powell", "alicia-mendez"}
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
	}

	count := 0
	for i := 1; i <= 200; i++ {
		id := fmt.Sprintf("ALERT-%04d", i)
		aType := alertTypes[rng.Intn(len(alertTypes))]
		severity := severities[rng.Intn(len(severities))]
		custID := fmt.Sprintf("CUST-%05d", 1+rng.Intn(200))
		desc := descriptions[rng.Intn(len(descriptions))]
		score := float64(30+rng.Intn(70)) + float64(rng.Intn(100))/100
		status := statuses[rng.Intn(len(statuses))]
		analyst := analysts[rng.Intn(len(analysts))]

		err := upsertExec(ctx, tx,
			`INSERT INTO demo.compliance_alerts (id, type, severity, subject_id, description, score, status, analyst)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			 ON CONFLICT (id) DO NOTHING`,
			id, aType, severity, custID, desc, score, status, analyst)
		if err != nil {
			return 0, err
		}
		count++
	}
	return count, nil
}

// --- audit findings (30) ---

func seedAuditFindings(ctx context.Context, tx *sql.Tx) (int, error) {
	rng := rand.New(rand.NewSource(48))
	categories := []string{
		"bsa_aml", "information_security", "lending", "operations",
		"compliance", "it_general_controls", "vendor_management",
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
	}
	findingSeverities := []string{"low", "medium", "medium", "high", "high", "critical"}
	findingStatuses := []string{"open", "open", "in_progress", "remediated", "closed"}
	auditors := []string{"raymond-kim", "laura-santos"}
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
	}

	count := 0
	for i := 1; i <= 30; i++ {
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

func seedKBArticles(ctx context.Context, tx *sql.Tx) (int, error) {
	var file kbArticlesYAML
	if err := loadYAMLFile(stagingPath("kb.yaml"), &file); err != nil {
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

func seedHR(ctx context.Context, tx *sql.Tx) (int, error) {
	var file hrYAML
	if err := loadYAMLFile(stagingPath("hr.yaml"), &file); err != nil {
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

// --- board reports (12 monthly) ---

func seedBoardReports(ctx context.Context, tx *sql.Tx) (int, error) {
	months := []struct {
		month, title, summary string
	}{
		{"2025-05", "May 2025 Board Report",
			"Total assets: $1.82B (+2.1% MoM). Net interest margin: 3.42%. Loan portfolio: $1.1B. NPL ratio: 1.8%. Deposit growth: +$28M. CRA investment: $2.1M YTD. BSA exam preparation on track for October. Two new commercial relationships totaling $4.2M approved."},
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
