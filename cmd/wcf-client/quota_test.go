package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
)

func quotaTestSnapshot() ConfigSnapshot {
	return ConfigSnapshot{TenantID: "tenant-1", AppID: "app-1", DeviceID: "device-1"}
}

func quotaTestPolicy() roleQuotaPolicy {
	return roleQuotaPolicy{
		Role: "it", RPM: 1, TokensPerDay: 80,
		PolicyVersion: "pv_1", BundleVersion: "pb_1",
	}
}

func TestEffectiveRoleQuotaEnforcesMonitorRoleAndLeavesZerosUnlimited(t *testing.T) {
	pe := &PolicyEnforcer{
		roles: []ClientRole{
			{Name: "it", Mode: "monitor", RPM: 1, TokensDay: 80},
			{Name: "other", Mode: "block", RPM: 30, TokensDay: 5000},
		},
		assignedRole: "it", policyVersion: "pv_1", bundleVersion: "pb_1",
	}
	got := pe.EffectiveRoleQuota()
	if got.Role != "it" || got.RPM != 1 || got.TokensPerDay != 80 || !got.active() {
		t.Fatalf("assigned quota = %+v", got)
	}

	pe.roles = []ClientRole{{Name: "smoke", Mode: "monitor"}}
	pe.assignedRole = "smoke"
	if got := pe.EffectiveRoleQuota(); got.active() {
		t.Fatalf("zero budgets must remain unlimited, got %+v", got)
	}
}

func TestEffectiveRoleQuotaDoesNotInferRoleForUnassignedDevice(t *testing.T) {
	pe := &PolicyEnforcer{
		roles: []ClientRole{
			{Name: "hr", Mode: "block", RPM: 3, TokensDay: 30000},
			{Name: "engineering", Mode: "monitor", RPM: 30, TokensDay: 100000},
		},
		policyVersion: "pv_1", bundleVersion: "pb_1",
	}
	if got := pe.EffectiveRoleQuota(); got.active() || got.Role != "" {
		t.Fatalf("unassigned device received synthetic role quota: %+v", got)
	}
}

func TestRoleQuotaRPMPersistsAsTokenBucket(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.TokensPerDay = 0
	m := newRoleQuotaManager(path)

	if lease, block := m.Admit(quotaTestSnapshot(), policy, now); lease != nil || block != nil {
		t.Fatalf("first admission = lease=%v block=%+v", lease, block)
	}
	if _, block := m.Admit(quotaTestSnapshot(), policy, now); block == nil || block.StatusCode != http.StatusTooManyRequests || block.Verdict.Type != "role_rate_limit_exceeded" || roundedUpSeconds(block.RetryAfter) != 60 {
		t.Fatalf("immediate second admission = %+v", block)
	}

	// Recreate the manager to prove a client restart cannot reset the limit.
	reloaded := newRoleQuotaManager(path)
	if _, block := reloaded.Admit(quotaTestSnapshot(), policy, now.Add(30*time.Second)); block == nil || roundedUpSeconds(block.RetryAfter) != 30 {
		t.Fatalf("reloaded admission after 30s = %+v", block)
	}
	if _, block := reloaded.Admit(quotaTestSnapshot(), policy, now.Add(time.Minute)); block != nil {
		t.Fatalf("admission after refill blocked: %+v", block)
	}

	info, err := os.Stat(path)
	if err != nil || info.Size() <= 0 || info.Size() > maxRoleQuotaBytes {
		t.Fatalf("persisted state info = (%v, %v)", info, err)
	}
	// Windows mode bits do not represent Unix group/other permissions.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("persisted state permissions = %o, want 600", info.Mode().Perm())
	}
}

func TestRoleQuotaDailyTokensPersistResetAndFollowLimitChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 23, 59, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	m := newRoleQuotaManager(path)

	lease, block := m.Admit(quotaTestSnapshot(), policy, now)
	if block != nil || lease == nil {
		t.Fatalf("initial token admission = lease=%v block=%+v", lease, block)
	}
	// A legacy/unbounded request can still report more usage than remained after
	// the response, but the overage is persisted and all later calls are denied.
	lease.Complete(roleQuotaCharge{Tokens: 95}, true)
	if _, block := m.Admit(quotaTestSnapshot(), policy, now.Add(time.Second)); block == nil || block.Verdict.Type != "role_token_budget_exceeded" || !strings.Contains(block.Verdict.Reason, "80/80") {
		t.Fatalf("exhausted budget admission = %+v", block)
	}

	reloaded := newRoleQuotaManager(path)
	policy.TokensPerDay = 40
	if _, block := reloaded.Admit(quotaTestSnapshot(), policy, now.Add(2*time.Second)); block == nil {
		t.Fatal("reducing a role limit reset already-recorded usage")
	}
	policy.TokensPerDay = 95 + int(quotaProtocolTokens)
	if lease, block := reloaded.Admit(quotaTestSnapshot(), policy, now.Add(3*time.Second)); block != nil || lease == nil {
		t.Fatalf("raised role limit was not applied immediately: lease=%v block=%+v", lease, block)
	}

	policy.TokensPerDay = int(quotaProtocolTokens)
	if lease, block := reloaded.Admit(quotaTestSnapshot(), policy, now.Add(2*time.Minute)); block != nil || lease == nil {
		t.Fatalf("new UTC day did not reset usage: lease=%v block=%+v", lease, block)
	}
}

func TestRoleQuotaConcurrentAdmissionsCannotBypassLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 10
	policy.TokensPerDay = 0
	m := newRoleQuotaManager(path)

	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, block := m.Admit(quotaTestSnapshot(), policy, now); block == nil {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 10 {
		t.Fatalf("concurrent RPM admissions = %d, want 10", got)
	}

	// A minimum-size request reserves the remaining budget while it is in flight,
	// preventing parallel requests from all passing the same check.
	policy.RPM = 0
	policy.TokensPerDay = int(quotaProtocolTokens)
	other := newRoleQuotaManager(filepath.Join(t.TempDir(), roleQuotaStateFile))
	first, block := other.Admit(quotaTestSnapshot(), policy, now)
	if block != nil || first == nil {
		t.Fatalf("first minimum-size admission = lease=%v block=%+v", first, block)
	}
	if _, block := other.Admit(quotaTestSnapshot(), policy, now); block == nil || block.Verdict.Type != "role_token_budget_exceeded" {
		t.Fatalf("parallel one-token admission = %+v", block)
	}
	first.Complete(roleQuotaCharge{Tokens: int(quotaProtocolTokens)}, true)
}

func TestRoleQuotaAdmissionReservesDeclaredMaximumAndReconcilesUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	m := newRoleQuotaManager(path)

	tooLarge := []byte(`{"prompt":"hello","max_tokens":80}`)
	if lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, tooLarge); lease != nil || block == nil || block.Verdict.Type != "role_token_budget_exceeded" || !strings.Contains(block.Verdict.Reason, "can use up to") {
		t.Fatalf("oversized declared request = lease=%v block=%+v", lease, block)
	}

	bounded := []byte(`{"prompt":"hello","max_output_tokens":10}`)
	lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, bounded)
	if block != nil || lease == nil || lease.reservedTokens <= 10 {
		t.Fatalf("bounded admission = lease=%+v block=%+v", lease, block)
	}
	if got := lease.Complete(roleQuotaCharge{Tokens: 7}, true); got.Tokens != 7 {
		t.Fatalf("applied charge = %+v", got)
	}

	state, exists, err := loadRoleQuotaState(path)
	if err != nil || !exists || state.TokensUsed != 7 || state.PendingTokens != 0 {
		t.Fatalf("reconciled state = %+v exists=%v err=%v", state, exists, err)
	}
}

func TestRoleQuotaUnboundedAdmissionUsesFiniteReservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	policy.TokensPerDay = 800_000
	body := []byte(`{"prompt":"hi"}`)
	m := newRoleQuotaManager(path)

	lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, body)
	if block != nil || lease == nil {
		t.Fatalf("unbounded admission = lease=%+v block=%+v", lease, block)
	}
	wantReservation := saturatingQuotaTokenAdd(
		conservativePayloadTokenCount(int64(len(body))),
		undeclaredOutputTokenReservation,
	)
	if lease.reservedTokens != wantReservation || lease.reservedTokens >= int64(policy.TokensPerDay) {
		t.Fatalf("unbounded reservation = %d, want finite %d below %d", lease.reservedTokens, wantReservation, policy.TokensPerDay)
	}
	status := m.Status(quotaTestSnapshot(), policy, now)
	if status.TokensUsed != 0 || status.TokensReserved != wantReservation || status.TokensRemaining != int64(policy.TokensPerDay)-wantReservation {
		t.Fatalf("provisional quota status = %+v", status)
	}

	candidate := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody:       string(body),
		ResponseBody:      []byte("compressed response prefix"),
		ResponseWireBytes: 32,
		ResponseComplete:  false,
		RetainReservation: true,
		ReservedTokens:    lease.reservedTokens,
	})
	charge := lease.Complete(candidate, true)
	if int64(charge.Tokens) != wantReservation || !charge.Estimated {
		t.Fatalf("unsupported-encoding charge = %+v, want finite %d estimated", charge, wantReservation)
	}
	status = m.Status(quotaTestSnapshot(), policy, now)
	if status.TokensUsed != wantReservation || status.TokensRemaining <= 0 {
		t.Fatalf("unsupported encoding exhausted large budget: %+v", status)
	}
}

func TestRoleQuotaMigratesUnreliableV1TokenUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	legacy := persistedRoleQuotaState{
		SchemaVersion: legacyRoleQuotaStateSchema,
		Scope:         quotaScope(quotaTestSnapshot()),
		UTCDay:        now.Format(time.DateOnly),
		TokensUsed:    800_000,
		PendingTokens: 25_000,
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	m := newRoleQuotaManager(path)
	policy := quotaTestPolicy()
	policy.RPM = 0
	policy.TokensPerDay = 800_000
	status := m.Status(quotaTestSnapshot(), policy, now)
	if !status.AccountingReady || status.TokensUsed != 0 || status.TokensReserved != 0 || status.TokensRemaining != 800_000 {
		t.Fatalf("migrated quota status = %+v", status)
	}
	persisted, exists, err := loadRoleQuotaState(path)
	if err != nil || !exists || persisted.SchemaVersion != roleQuotaStateSchema || persisted.TokensUsed != 0 || persisted.PendingTokens != 0 {
		t.Fatalf("migrated quota state = %+v exists=%v err=%v", persisted, exists, err)
	}
}

func TestRoleQuotaRejectsUnboundedRequestWhoseInputExceedsRemainingBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	body := []byte(`{"prompt":"` + strings.Repeat("x", 1024) + `"}`)

	lease, block := newRoleQuotaManager(path).AdmitRequest(quotaTestSnapshot(), policy, now, body)
	if lease != nil || block == nil || block.Verdict.Type != "role_token_budget_exceeded" {
		t.Fatalf("oversized unbounded input = lease=%v block=%+v", lease, block)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("blocked request unexpectedly created quota state: %v", err)
	}
}

func TestRoleQuotaReservationConservativelyCountsUTF8AndDensePayloads(t *testing.T) {
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	tests := []struct {
		name   string
		prompt string
	}{
		{name: "CJK", prompt: strings.Repeat("界", 20)},
		{name: "emoji", prompt: strings.Repeat("🙂", 12)},
		{name: "dense ASCII", prompt: strings.Repeat("aB3!/", 10)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := []byte(`{"prompt":"` + tc.prompt + `","max_tokens":1}`)
			requested, bounded := quotaRequestReservation(body)
			want := saturatingQuotaTokenAdd(conservativePayloadTokenCount(int64(len(body))), 1)
			if !bounded || requested != want {
				t.Fatalf("reservation = %d bounded=%v, want %d bounded", requested, bounded, want)
			}
			if requested <= int64(policy.TokensPerDay) {
				t.Fatalf("reservation = %d, must exceed the %d-token daily budget", requested, policy.TokensPerDay)
			}
			manager := newRoleQuotaManager(filepath.Join(t.TempDir(), roleQuotaStateFile))
			if lease, block := manager.AdmitRequest(quotaTestSnapshot(), policy, now, body); lease != nil || block == nil || block.Verdict.Type != "role_token_budget_exceeded" {
				t.Fatalf("tokenizer-hostile request bypassed quota: lease=%v block=%+v", lease, block)
			}
		})
	}
}

func TestRoleQuotaDurableReservationSurvivesCompletionPersistFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	m := newRoleQuotaManager(path)

	lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"hello"}`))
	if block != nil || lease == nil || lease.reservedTokens != int64(policy.TokensPerDay) {
		t.Fatalf("durable admission = lease=%+v block=%+v", lease, block)
	}
	persisted, exists, err := loadRoleQuotaState(path)
	if err != nil || !exists || persisted.TokensUsed != 0 || persisted.PendingTokens != lease.reservedTokens {
		t.Fatalf("write-ahead reservation = %+v exists=%v err=%v", persisted, exists, err)
	}

	// Redirect only the live manager's completion write to an impossible path.
	// The original state file models the last durable write left by a real
	// filesystem failure during post-response reconciliation.
	blocker := filepath.Join(dir, "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.path = filepath.Join(blocker, roleQuotaStateFile)
	if applied := lease.Complete(roleQuotaCharge{Tokens: 7}, true); applied.Tokens != 7 || !m.dirty {
		t.Fatalf("failed completion accounting = applied=%+v dirty=%v", applied, m.dirty)
	}

	reloaded := newRoleQuotaManager(path)
	status := reloaded.Status(quotaTestSnapshot(), policy, now)
	if !status.AccountingReady || status.TokensUsed != int64(policy.TokensPerDay) || status.TokensRemaining != 0 || status.TokensReserved != 0 {
		t.Fatalf("recovered conservative accounting = %+v", status)
	}
	if next, denied := reloaded.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"again"}`)); next != nil || denied == nil {
		t.Fatalf("restart reset durable reservation: lease=%v block=%+v", next, denied)
	}
}

func TestRoleQuotaUnboundedAdmissionSerializesDailyBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	m := newRoleQuotaManager(path)

	first, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"first"}`))
	if block != nil || first == nil || first.reservedTokens != int64(policy.TokensPerDay) {
		t.Fatalf("first unbounded admission = lease=%+v block=%+v", first, block)
	}
	if lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"parallel"}`)); lease != nil || block == nil || !strings.Contains(block.Verdict.Reason, "already using") {
		t.Fatalf("parallel unbounded admission = lease=%+v block=%+v", lease, block)
	}
	first.Complete(roleQuotaCharge{}, false)
	if lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"retry"}`)); block != nil || lease == nil {
		t.Fatalf("reservation was not released after failure: lease=%+v block=%+v", lease, block)
	}
}

func TestRoleQuotaUnknownUpstreamOutcomeRetainsReservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 0
	m := newRoleQuotaManager(path)
	lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"hello"}`))
	if block != nil || lease == nil {
		t.Fatalf("admission = lease=%v block=%+v", lease, block)
	}
	charge := lease.CompleteUncertain()
	if charge.Tokens != policy.TokensPerDay || !charge.Estimated {
		t.Fatalf("uncertain charge = %+v", charge)
	}
	if _, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"retry"}`)); block == nil {
		t.Fatal("uncertain upstream outcome released the reserved budget")
	}
}

func TestRoleQuotaCorruptStateFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	if err := os.WriteFile(path, []byte(`{"schema_version":1,"unexpected":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m := newRoleQuotaManager(path)
	if _, block := m.Admit(quotaTestSnapshot(), quotaTestPolicy(), time.Now()); block == nil || block.StatusCode != http.StatusServiceUnavailable || block.Verdict.Type != "role_quota_unavailable" {
		t.Fatalf("corrupt-state admission = %+v", block)
	}
}

func TestRoleQuotaStatusShowsEffectiveRoleAndPersistedUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), roleQuotaStateFile)
	now := time.Date(2026, 7, 14, 12, 0, 0, 0, time.UTC)
	policy := quotaTestPolicy()
	policy.RPM = 1
	m := newRoleQuotaManager(path)
	lease, block := m.AdmitRequest(quotaTestSnapshot(), policy, now, []byte(`{"prompt":"hello","max_tokens":10}`))
	if block != nil || lease == nil {
		t.Fatalf("admission = lease=%v block=%+v", lease, block)
	}
	lease.Complete(roleQuotaCharge{Tokens: 17}, true)

	status := m.Status(quotaTestSnapshot(), policy, now)
	if status.Role != "it" || status.RequestsPerMinute != 1 || status.TokensPerDay != 80 ||
		status.TokensUsed != 17 || status.TokensRemaining != 63 || !status.AccountingReady || status.ResetAt != "2026-07-15T00:00:00Z" {
		t.Fatalf("quota status = %+v", status)
	}

	broken := newRoleQuotaManager(filepath.Join(t.TempDir(), "missing", roleQuotaStateFile))
	broken.loadErr = errors.New("test accounting failure")
	status = broken.Status(quotaTestSnapshot(), policy, now)
	if status.AccountingReady || status.Error == "" {
		t.Fatalf("unavailable quota status = %+v", status)
	}
}

func TestRoleQuotaRequestClassificationAndFallbackAccounting(t *testing.T) {
	claudePath := "/api/organizations/o/chat_conversations/c/completion"
	if !isRoleQuotaRequest(http.MethodPost, claudePath, []byte(`{"prompt":"hello"}`)) {
		t.Fatal("Claude web completion was not classified as a generation request")
	}
	if isRoleQuotaRequest(http.MethodGet, claudePath, nil) {
		t.Fatal("read-only Claude request consumed quota")
	}
	if isRoleQuotaRequest(http.MethodPost, "/api/analytics", []byte(`{"event":"open"}`)) {
		t.Fatal("supporting browser request consumed quota")
	}
	if !isRoleQuotaRequest(http.MethodPost, "/internal/send", []byte(`{"messages":[{"role":"user","content":"hello"}]}`)) {
		t.Fatal("prompt-bearing request was not classified")
	}
	for _, path := range []string{
		"/api/organizations/o/chat_conversations/c/feedback",
		"/api/organizations/o/chat_conversations/c/rename",
		"/api/organizations/o/chat_conversations/c/archive",
		"/v1/messages/count_tokens",
	} {
		if isRoleQuotaRequest(http.MethodPost, path, []byte(`{"prompt":"must not turn this into generation"}`)) {
			t.Errorf("non-generation mutation %q consumed quota", path)
		}
	}

	rawSSE := []byte("data: {\"completion\":\"A conservative fallback response with several words.\"}\n\n")
	charge := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: `{"prompt":"hello from Claude"}`, ResponseBody: rawSSE,
		ResponseWireBytes: int64(len(rawSSE)), ResponseComplete: true, ReservedTokens: 80,
	})
	if charge.Tokens <= 1 || !charge.Estimated {
		t.Fatalf("web-chat fallback charge = %+v", charge)
	}
	exact := quotaChargeForResponse(30, 50, 0, roleQuotaObservation{ResponseComplete: true})
	if exact.Tokens != 80 || exact.Estimated {
		t.Fatalf("provider usage charge = %+v", exact)
	}
}

func TestRoleQuotaFallbackAccountingUsesFullTrafficVolume(t *testing.T) {
	requestBody := `{"prompt":"` + strings.Repeat("r", 64*1024) + `"}`
	responseBody := []byte(strings.Repeat("s", 256*1024))
	complete := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: requestBody, ResponseBody: responseBody,
		ResponseWireBytes: int64(len(responseBody)), ResponseComplete: true,
	})
	wantComplete := saturatingQuotaTokenAdd(
		conservativePayloadTokenCount(int64(len(requestBody))),
		conservativePayloadTokenCount(int64(len(responseBody))),
	)
	if int64(complete.Tokens) != wantComplete || !complete.Estimated {
		t.Fatalf("complete fallback charge = %+v, want %d estimated", complete, wantComplete)
	}

	const fullWireSize = int64(2 * 1024 * 1024)
	incomplete := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: requestBody, ResponseBody: responseBody[:1024],
		ResponseWireBytes: fullWireSize, ResponseComplete: false,
	})
	wantIncomplete := saturatingQuotaTokenAdd(
		conservativePayloadTokenCount(int64(len(requestBody))),
		conservativePayloadTokenCount(fullWireSize),
	)
	if int64(incomplete.Tokens) != wantIncomplete || !incomplete.Estimated {
		t.Fatalf("incomplete fallback charge = %+v, want %d estimated", incomplete, wantIncomplete)
	}
	incompleteUsage := quotaChargeForResponse(30, 0, 30, roleQuotaObservation{
		RequestBody: requestBody, ResponseBody: responseBody[:1024],
		ResponseWireBytes: fullWireSize, ResponseComplete: false,
	})
	if int64(incompleteUsage.Tokens) != wantIncomplete || !incompleteUsage.Estimated {
		t.Fatalf("partial provider usage was trusted: charge=%+v want=%d estimated", incompleteUsage, wantIncomplete)
	}

	compressed := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: `{"prompt":"x"}`, ResponseBody: []byte("compressed-prefix"),
		ResponseWireBytes: 512 * 1024, ResponseComplete: false, RetainReservation: true,
		ReservedTokens: 80,
	})
	if compressed.Tokens != 80 || !compressed.Estimated {
		t.Fatalf("compressed fallback charge = %+v, want full reservation", compressed)
	}
	abortedRelay := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: `{"prompt":"x"}`, ResponseBody: []byte("partial"),
		ResponseWireBytes: 7, ResponseComplete: false, RetainReservation: true,
		ReservedTokens: 80,
	})
	if abortedRelay.Tokens != 80 || !abortedRelay.Estimated {
		t.Fatalf("aborted relay charge = %+v, want full reservation", abortedRelay)
	}
	if quotaResponseNeedsReservation("gzip", true) || !quotaResponseNeedsReservation("gzip", false) ||
		quotaResponseNeedsReservation("br", true) || quotaResponseNeedsReservation("zstd", true) ||
		!quotaResponseNeedsReservation("snappy", true) || quotaResponseNeedsReservation("identity", false) {
		t.Fatal("content-encoding fallback did not distinguish measurable and unmeasurable bodies")
	}
}

func TestRoleQuotaFallbackAccountingCountsUTF8BytesAndSaturates(t *testing.T) {
	requestBody := `{"prompt":"` + strings.Repeat("界", 20) + `"}`
	responseBody := []byte(`{"completion":"` + strings.Repeat("🙂", 20) + `"}`)
	charge := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: requestBody, ResponseBody: responseBody, ResponseComplete: true,
	})
	want := saturatingQuotaTokenAdd(
		conservativePayloadTokenCount(int64(len(requestBody))),
		conservativePayloadTokenCount(int64(len(responseBody))),
	)
	if int64(charge.Tokens) != want || !charge.Estimated {
		t.Fatalf("UTF-8 fallback charge = %+v, want %d estimated", charge, want)
	}

	saturated := quotaChargeForResponse(0, 0, 0, roleQuotaObservation{
		RequestBody: "x", ResponseWireBytes: math.MaxInt64, ResponseComplete: false,
	})
	wantMax := minInt64(maxRecordedTokens, int64(math.MaxInt))
	if int64(saturated.Tokens) != wantMax || !saturated.Estimated {
		t.Fatalf("saturated fallback charge = %+v, want %d estimated", saturated, wantMax)
	}
}

func TestRoleQuotaRetainsReservationWhenDecodedResponseIsIncomplete(t *testing.T) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write([]byte(strings.Repeat("x", maxBodyCapture+1))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	decoded, complete := decompressBodyForCapture(compressed.Bytes(), "gzip")
	if complete || len(decoded) != maxBodyCapture {
		t.Fatalf("oversized decoded capture = (%d bytes, complete=%t)", len(decoded), complete)
	}
	if !quotaResponseNeedsReservation("gzip", complete) {
		t.Fatal("oversized decoded response released its quota reservation")
	}

	malformed := []byte("not a gzip stream")
	decoded, complete = decompressBodyForCapture(malformed, "gzip")
	if complete || !bytes.Equal(decoded, malformed) {
		t.Fatalf("malformed decoded capture = (%q, complete=%t)", decoded, complete)
	}
	if _, complete = decompressBodyForCapture([]byte("unsupported"), "snappy"); complete {
		t.Fatal("unsupported content encoding was treated as measurable")
	}
}

func TestHandleHTTPRoleRPMBlocksBeforeSecondUpstreamCall(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"ok"}]}`)
	}))
	defer upstream.Close()

	cfg := &Config{AppID: "app-1", DeviceID: "device-1", ProxyAddr: "127.0.0.1:0", path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	proxy.SetEnforcer(&PolicyEnforcer{
		roles:        []ClientRole{{Name: "it", Mode: "monitor", ModelsAllow: []string{"*"}, RPM: 1}},
		assignedRole: "it", synced: true, policyVersion: "pv_1", bundleVersion: "pb_1",
	})

	request := func() *httptest.ResponseRecorder {
		body := strings.NewReader(`{"model":"claude-sonnet","messages":[{"role":"user","content":"hello"}]}`)
		req := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/messages", body)
		req.Host = "api.anthropic.com"
		recorder := httptest.NewRecorder()
		proxy.handleHTTP(recorder, req)
		return recorder
	}
	if first := request(); first.Code != http.StatusOK {
		t.Fatalf("first request status=%d body=%s", first.Code, first.Body.String())
	}
	second := request()
	if second.Code != http.StatusTooManyRequests || second.Header().Get("X-WCF-Blocked") != "true" || second.Header().Get("Retry-After") == "" {
		t.Fatalf("second request status=%d headers=%v body=%s", second.Code, second.Header(), second.Body.String())
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 || entries[0].Verdict != "block" || entries[0].QuotaRole != "it" ||
		entries[0].QuotaReasonCode != "role_rate_limit_exceeded" || entries[0].QuotaRequestsPerMin != 1 ||
		entries[0].QuotaRetryAfterSecs <= 0 || len(entries[0].MatchedRules) != 0 ||
		!strings.Contains(entries[0].QuotaReason, "retry") {
		t.Fatalf("quota block request log = %+v", entries)
	}
}

func TestHandleHTTPFullCoverageDoesNotChargeUnknownWebDestination(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	applicationPolicy, err := applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version: "application-v1",
		Mode:    applicationpolicy.ModeMonitor,
		Services: []applicationpolicy.Service{{
			ID: "claude", Domain: "claude.ai", Intent: applicationpolicy.IntentInherit,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{AppID: "app-1", DeviceID: "device-1", path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	proxy.SetEnforcer(&PolicyEnforcer{
		roles: []ClientRole{{Name: "it", Mode: "monitor", ModelsAllow: []string{"*"}, RPM: 1}}, assignedRole: "it",
		applicationPolicy: applicationPolicy, hasApplicationPolicy: true, synced: true,
		policyVersion: "pv_1", bundleVersion: "pb_1",
	})
	if !proxy.RequiresFullApplicationCoverage() || !proxy.isAIHost("collab.example") {
		t.Fatal("test requires Monitor-only full application coverage")
	}
	if proxy.isRoleQuotaDestination("collab.example") {
		t.Fatal("unknown web destination was classified as a role-quota destination")
	}

	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, upstream.URL+"/v1/messages", strings.NewReader(`{"prompt":"hello"}`))
		req.Host = "collab.example"
		recorder := httptest.NewRecorder()
		proxy.handleHTTP(recorder, req)
		return recorder
	}
	if first := request(); first.Code != http.StatusOK {
		t.Fatalf("first request status=%d body=%s", first.Code, first.Body.String())
	}
	if second := request(); second.Code != http.StatusOK {
		t.Fatalf("second request status=%d body=%s", second.Code, second.Body.String())
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2", got)
	}
}

func TestHandleHTTPShortWebChatDoesNotExhaustLargeDailyBudget(t *testing.T) {
	var upstreamCalls atomic.Int64
	encodings := make(chan string, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		encodings <- r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"completion":"hi"}`)
	}))
	defer upstream.Close()

	const dailyLimit = 800_000
	cfg := &Config{AppID: "app-1", DeviceID: "device-1", TenantID: "tenant-1", ProxyAddr: "127.0.0.1:0", path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	proxy.SetEnforcer(&PolicyEnforcer{
		roles:        []ClientRole{{Name: "it", Mode: "monitor", ModelsAllow: []string{"*"}, TokensDay: dailyLimit}},
		assignedRole: "it", synced: true, policyVersion: "pv_1", bundleVersion: "pb_1",
	})

	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, upstream.URL+"/api/organizations/o/chat_conversations/c/completion", strings.NewReader(`{"prompt":"hi"}`))
		req.Host = "claude.ai"
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		recorder := httptest.NewRecorder()
		proxy.handleHTTP(recorder, req)
		return recorder
	}
	if first := request(); first.Code != http.StatusOK {
		t.Fatalf("first short chat status=%d body=%s", first.Code, first.Body.String())
	}
	if encoding := <-encodings; encoding != "identity" {
		t.Fatalf("quota-tracked upstream encoding = %q, want identity", encoding)
	}
	entries := proxy.RecentRequests(1)
	wantCharge := int(saturatingQuotaTokenAdd(
		conservativePayloadTokenCount(int64(len(`{"prompt":"hi"}`))),
		conservativePayloadTokenCount(int64(len(`{"completion":"hi"}`))),
	))
	if len(entries) != 1 || entries[0].QuotaTokensCharged != wantCharge || !entries[0].QuotaTokensEstimated {
		t.Fatalf("short chat quota evidence = %+v", entries)
	}
	status := proxy.quota.Status(cfg.Snapshot(), roleQuotaPolicy{Role: "it", TokensPerDay: dailyLimit}, time.Now())
	if status.TokensUsed != int64(wantCharge) || status.TokensReserved != 0 || status.TokensRemaining != dailyLimit-int64(wantCharge) {
		t.Fatalf("short chat exhausted daily budget: %+v", status)
	}

	if second := request(); second.Code != http.StatusOK {
		t.Fatalf("second short chat status=%d body=%s", second.Code, second.Body.String())
	}
	if encoding := <-encodings; encoding != "identity" {
		t.Fatalf("second quota-tracked upstream encoding = %q, want identity", encoding)
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("upstream calls = %d, want 2", got)
	}
}

func TestHandleHTTPWebChatEstimateExhaustsDailyBudget(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"content":[{"type":"text","text":"This response crosses the small demonstration budget."}]}`)
	}))
	defer upstream.Close()

	cfg := &Config{AppID: "app-1", DeviceID: "device-1", ProxyAddr: "127.0.0.1:0", path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	proxy.SetEnforcer(&PolicyEnforcer{
		roles:        []ClientRole{{Name: "it", Mode: "monitor", ModelsAllow: []string{"*"}, TokensDay: 60}},
		assignedRole: "it", synced: true, policyVersion: "pv_1", bundleVersion: "pb_1",
	})

	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(
			http.MethodPost,
			upstream.URL+"/api/organizations/o/chat_conversations/c/completion",
			strings.NewReader(`{"prompt":"hello from Claude"}`),
		)
		req.Host = "claude.ai"
		recorder := httptest.NewRecorder()
		proxy.handleHTTP(recorder, req)
		return recorder
	}
	if first := request(); first.Code != http.StatusOK {
		t.Fatalf("first web-chat request status=%d body=%s", first.Code, first.Body.String())
	}
	firstEntry := proxy.RecentRequests(1)
	if len(firstEntry) != 1 || !firstEntry[0].IsConversation || firstEntry[0].UserPrompt != "hello from Claude" || !firstEntry[0].QuotaTokensEstimated || firstEntry[0].QuotaTokensCharged <= 60 || firstEntry[0].TotalTokens != firstEntry[0].QuotaTokensCharged {
		t.Fatalf("estimated web-chat usage = %+v", firstEntry)
	}
	second := request()
	if second.Code != http.StatusTooManyRequests || !strings.Contains(second.Body.String(), "role_token_budget_exceeded") {
		t.Fatalf("postpaid token block status=%d body=%s", second.Code, second.Body.String())
	}
	if got := upstreamCalls.Load(); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
}

func TestHandleHTTPFailedGenerationReleasesReservationWithoutFakeCharge(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"provider unavailable with a long diagnostic body"}}`)
	}))
	defer upstream.Close()

	cfg := &Config{AppID: "app-1", DeviceID: "device-1", ProxyAddr: "127.0.0.1:0", path: filepath.Join(t.TempDir(), "client-config.json")}
	proxy := NewProxy(cfg, nil)
	proxy.SetEnforcer(&PolicyEnforcer{
		roles:        []ClientRole{{Name: "it", Mode: "monitor", ModelsAllow: []string{"*"}, TokensDay: 80}},
		assignedRole: "it", synced: true, policyVersion: "pv_1", bundleVersion: "pb_1",
	})

	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, upstream.URL+"/api/organizations/o/chat_conversations/c/completion", strings.NewReader(`{"prompt":"hello from Claude"}`))
		req.Host = "claude.ai"
		recorder := httptest.NewRecorder()
		proxy.handleHTTP(recorder, req)
		return recorder
	}
	if first := request(); first.Code != http.StatusServiceUnavailable {
		t.Fatalf("first failed request status=%d body=%s", first.Code, first.Body.String())
	}
	entry := proxy.RecentRequests(1)
	if len(entry) != 1 || entry[0].QuotaTokensCharged != 0 || entry[0].QuotaTokensEstimated || entry[0].TotalTokens != 0 {
		t.Fatalf("failed request quota evidence = %+v", entry)
	}
	if second := request(); second.Code != http.StatusServiceUnavailable {
		t.Fatalf("released reservation request status=%d body=%s", second.Code, second.Body.String())
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("upstream calls after failed requests = %d, want 2", got)
	}
}

func TestHandleConnectMITMClaudeWebRoleRPMBlocksInsideTLS(t *testing.T) {
	stateDir := t.TempDir()
	ca, err := LoadOrCreateCA(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Mode: "org", AppID: "app-1", DeviceID: "device-1", TenantID: "tenant-1",
		ProxyAddr: "127.0.0.1:0", path: filepath.Join(stateDir, "client-config.json"),
	}
	proxy := NewProxy(cfg, ca)
	policy := quotaTestPolicy()
	policy.TokensPerDay = 0
	proxy.SetEnforcer(&PolicyEnforcer{
		roles:        []ClientRole{{Name: "it", Mode: "monitor", ModelsAllow: []string{"*"}, RPM: 1}},
		assignedRole: "it", synced: true, policyVersion: "pv_1", bundleVersion: "pb_1",
	})
	if _, block := proxy.quota.Admit(cfg.Snapshot(), policy, time.Now()); block != nil {
		t.Fatalf("seed RPM admission: %+v", block)
	}

	proxyServer := httptest.NewServer(proxy)
	defer proxyServer.Close()
	proxyURL, err := url.Parse(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("failed to trust test WCF CA")
	}
	transport := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{RootCAs: roots},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Post(
		"https://claude.ai/api/organizations/o/chat_conversations/c/completion",
		"application/json",
		strings.NewReader(`{"prompt":"hello through Claude web"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("X-WCF-Blocked") != "true" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("MITM quota response status=%d headers=%v body=%s", resp.StatusCode, resp.Header, body)
	}
	entries := proxy.RecentRequests(1)
	if len(entries) != 1 || entries[0].QuotaRole != "it" || entries[0].Verdict != "block" || entries[0].UserPrompt != "hello through Claude web" {
		t.Fatalf("MITM quota request log = %+v", entries)
	}
	providers := proxy.providers.Breakdown()
	if len(providers) != 1 || providers[0].Name != "Claude" || providers[0].Requests != 1 {
		t.Fatalf("MITM quota provider accounting = %+v", providers)
	}
	var timelineRequests int64
	for _, bucket := range proxy.timeline.Buckets() {
		timelineRequests += bucket.Count
	}
	if timelineRequests != 1 {
		t.Fatalf("MITM quota timeline requests = %d, want 1", timelineRequests)
	}
}
