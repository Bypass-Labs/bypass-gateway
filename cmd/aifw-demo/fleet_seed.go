package main

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

// demoCaptureHealthForHost adds capture diagnostics only for proprietary web
// transports that have fixture-backed qualification. Pending provider web
// transports remain blank so the demo does not imply coverage we have not
// verified yet.
func demoCaptureHealthForHost(host string) (protocol, requestStatus, responseStatus string) {
	switch host {
	case "chatgpt.com":
		return "chatgpt_web", "parsed", "parsed"
	case "claude.ai":
		return "claude_web", "parsed", "parsed"
	case "gemini.google.com":
		return "gemini_web", "parsed", "parsed"
	default:
		return "", "", ""
	}
}

// seedRuleTelemetry seeds durable per-rule match evidence for the managed rules
// so the Rules screen's MATCHES column is populated on a fresh demo (otherwise
// every managed rule reads "0 matches" even though the Overview reports
// thousands of blocks). durable_policy_rule_evidence is a VIEW; this seeds its
// underlying verified-client table with one atomic bulk insert. Idempotent via
// the device_id='rule-seed' marker.
func seedRuleTelemetry(db *sql.DB, now time.Time) {
	if db == nil {
		return
	}
	rs := builtin.MustLoad()
	ids := make([]string, 0, len(rs.Rules)+len(rs.Combos))
	for _, r := range rs.Rules {
		ids = append(ids, r.ID)
	}
	for _, c := range rs.Combos {
		ids = append(ids, c.ID)
	}
	ctx := context.Background()
	var pv string
	if err := db.QueryRowContext(ctx, `SELECT version FROM demo.policy_versions WHERE tenant_id='meridian' ORDER BY revision DESC LIMIT 1`).Scan(&pv); err != nil || pv == "" {
		return
	}
	_, _ = db.ExecContext(ctx, `DELETE FROM demo.policy_rule_evidence WHERE tenant_id='meridian' AND device_id='rule-seed'`)
	var rows []string
	var args []any
	seq, p := 0, 1
	for i, id := range ids {
		count := 3 + (i*7+2)%12
		action := "block"
		if i%3 == 0 {
			action = "monitor"
		}
		for j := 0; j < count; j++ {
			rows = append(rows, fmt.Sprintf("('meridian',$%d,'rule-seed',$%d,'pb_00000000000000000000000000000000',$%d,'1',$%d,$%d,$%d,false,'client_reported_policy_verified',$%d)", p, p+1, p+2, p+3, p+4, p+5, p+6))
			args = append(args, fmt.Sprintf("10000000-0000-4000-8000-%012d", seq), pv, id, action, action, action, now.Add(-time.Duration((seq%620)*61)*time.Minute))
			p += 7
			seq++
		}
	}
	if len(rows) == 0 {
		return
	}
	_, _ = db.ExecContext(ctx, `INSERT INTO demo.policy_rule_evidence (tenant_id, request_id, device_id, policy_version, bundle_version, rule_id, rule_version, configured_action, effective_action, outcome, override_applied, evidence_trust, observed_at) VALUES `+strings.Join(rows, ","), args...)
}

// seedFleetActivity populates representative device usage for the meridian demo
// tenant so the Activity and Devices screens show data before a real client has
// enrolled. PostgreSQL keeps these events in the same durable tenant history as
// client traffic; the in-memory fallback keeps them in its bounded ring.
func seedFleetActivity(fs *FleetStore, employees []demoEmployee) error {
	if fs == nil || len(employees) == 0 {
		return nil
	}
	const tenant = "meridian"
	providers := []struct{ name, host, model string }{
		{"OpenAI", "chatgpt.com", "gpt-4o"},
		{"Anthropic", "claude.ai", "claude-sonnet-4"},
		{"Google", "gemini.google.com", "gemini-2.5-pro"},
		{"Microsoft", "copilot.microsoft.com", "copilot"},
		{"Perplexity", "perplexity.ai", "sonar-pro"},
		{"DeepSeek", "chat.deepseek.com", "deepseek-v3"},
	}
	// Weighted toward allow, with a realistic minority of monitor/block.
	verdicts := []string{"allow", "allow", "allow", "monitor", "allow", "allow", "block", "allow", "monitor", "allow"}
	prompts := []string{
		"Summarize the Q3 earnings call highlights for the finance team.",
		"Draft a customer email announcing the new high-yield savings account.",
		"Explain the SOC 2 change-management controls for our upcoming audit.",
		"Review this commercial loan application for missing documentation.",
		"What is our current policy on same-day wire transfer limits?",
		"Generate talking points for the quarterly risk committee meeting.",
		"Rewrite this KYC summary to be clearer for the reviewer.",
	}
	responses := []string{
		"Here is a concise summary of the key points from the call...",
		"Draft email is ready for your review below...",
		"SOC 2 change management requires documented approvals...",
	}
	now := time.Now().UTC()
	limit := len(employees)
	if limit > 24 {
		limit = 24
	}
	// Client source per device, weighted toward the browser extension (the
	// primary client) with a realistic minority of desktop clients so the
	// Activity detail can show where each request originated.
	deviceSources := []string{"extension", "extension", "macos", "windows", "extension", "linux", "macos", "extension"}
	osForSource := map[string][2]string{
		"extension": {"macOS", "14.5"}, "macos": {"macOS", "14.5"},
		"windows": {"Windows", "11"}, "linux": {"Linux", "6.8"},
	}
	hostSuffix := map[string]string{"extension": "-mbp", "macos": "-mbp", "windows": "-pc", "linux": "-linux"}
	var events []UsageEvent
	seq := 0
	for i := 0; i < limit; i++ {
		emp := employees[i]
		src := deviceSources[i%len(deviceSources)]
		deviceID := fmt.Sprintf("seed-device-%02d", i+1)
		host := fmt.Sprintf("%s%s", emp.Slug, hostSuffix[src])
		count := 6 + (i % 7) // 6..12 events per device
		tokensIn, tokensOut := 0, 0
		for j := 0; j < count; j++ {
			p := providers[seq%len(providers)]
			captureProtocol, captureRequestStatus, captureResponseStatus := demoCaptureHealthForHost(p.host)
			in := 40 + (seq*7)%260
			out := 90 + (seq*13)%520
			tokensIn += in
			tokensOut += out
			events = append(events, UsageEvent{
				RequestID:             fmt.Sprintf("00000000-0000-4000-8000-%012d", seq),
				DeviceID:              deviceID,
				Hostname:              host,
				Username:              emp.FullName,
				TenantID:              tenant,
				Source:                src,
				Timestamp:             now.Add(-time.Duration(seq*11) * time.Minute),
				Provider:              p.name,
				Model:                 p.model,
				Host:                  p.host,
				Path:                  "/api/chat",
				StatusCode:            200,
				DurationMs:            int64(140 + (seq*17)%700),
				InputTokens:           in,
				OutputTokens:          out,
				TotalTokens:           in + out,
				UserPrompt:            prompts[seq%len(prompts)],
				AIResponse:            responses[seq%len(responses)],
				CaptureProtocol:       captureProtocol,
				CaptureRequestStatus:  captureRequestStatus,
				CaptureResponseStatus: captureResponseStatus,
				Verdict:               verdicts[seq%len(verdicts)],
			})
			seq++
		}
		_ = fs.RegisterDevice(&FleetDevice{
			DeviceID:       deviceID,
			Hostname:       host,
			OS:             osForSource[src][0],
			OSVersion:      osForSource[src][1],
			Username:       emp.FullName,
			Email:          emp.Email,
			TenantID:       tenant,
			AppID:          "meridian-demo",
			EnrolledAt:     now.Add(-time.Duration(i+1) * 24 * time.Hour),
			LastSeenAt:     now.Add(-time.Duration(i) * 7 * time.Minute),
			TotalRequests:  count,
			TotalTokensIn:  tokensIn,
			TotalTokensOut: tokensOut,
		})
	}
	// Oldest-first so the newest events sort to the top of the feed.
	for l, r := 0, len(events)-1; l < r; l, r = l+1, r-1 {
		events[l], events[r] = events[r], events[l]
	}
	if err := fs.SeedActivityEvents(events); err != nil {
		return err
	}
	seedRuleTelemetry(fs.db, now)
	return nil
}
