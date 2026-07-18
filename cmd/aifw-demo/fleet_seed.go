package main

import (
	"fmt"
	"time"
)

// seedFleetActivity populates the fleet buffer with representative device usage
// for the meridian demo tenant so the Activity and Devices screens show data
// before any real browser extension has enrolled. Without it the demo reads
// 0 devices / "No provider traffic yet" even though the audit store is richly
// seeded, which makes the demo look broken. The activity list is a process-local
// in-memory buffer, so it is seeded directly (SeedActivityEvents) on every
// startup; real extension traffic still adds to the same buffer.
func seedFleetActivity(fs *FleetStore, employees []demoEmployee) {
	if fs == nil || len(employees) == 0 {
		return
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
	var events []UsageEvent
	seq := 0
	for i := 0; i < limit; i++ {
		emp := employees[i]
		deviceID := fmt.Sprintf("seed-device-%02d", i+1)
		host := fmt.Sprintf("%s-mbp", emp.Slug)
		count := 6 + (i % 7) // 6..12 events per device
		tokensIn, tokensOut := 0, 0
		for j := 0; j < count; j++ {
			p := providers[seq%len(providers)]
			in := 40 + (seq*7)%260
			out := 90 + (seq*13)%520
			tokensIn += in
			tokensOut += out
			events = append(events, UsageEvent{
				RequestID:    fmt.Sprintf("00000000-0000-4000-8000-%012d", seq),
				DeviceID:     deviceID,
				Hostname:     host,
				Username:     emp.FullName,
				TenantID:     tenant,
				Timestamp:    now.Add(-time.Duration(seq*11) * time.Minute),
				Provider:     p.name,
				Model:        p.model,
				Host:         p.host,
				Path:         "/api/chat",
				StatusCode:   200,
				DurationMs:   int64(140 + (seq*17)%700),
				InputTokens:  in,
				OutputTokens: out,
				TotalTokens:  in + out,
				UserPrompt:   prompts[seq%len(prompts)],
				AIResponse:   responses[seq%len(responses)],
				Verdict:      verdicts[seq%len(verdicts)],
			})
			seq++
		}
		_ = fs.RegisterDevice(&FleetDevice{
			DeviceID:       deviceID,
			Hostname:       host,
			OS:             "macOS",
			OSVersion:      "14.5",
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
	fs.SeedActivityEvents(events)
}
