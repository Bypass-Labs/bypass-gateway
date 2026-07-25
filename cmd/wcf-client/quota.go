package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	roleQuotaStateSchema             = 2
	legacyRoleQuotaStateSchema       = 1
	roleQuotaStateFile               = "quota-state.json"
	maxRoleQuotaBytes                = 64 * 1024
	quotaTokenMicros                 = int64(1_000_000)
	maxRecordedTokens                = int64(1_000_000_000_000)
	quotaProtocolTokens              = int64(16)
	undeclaredOutputTokenReservation = int64(4096)
)

type roleQuotaPolicy struct {
	Role          string
	RPM           int
	TokensPerDay  int
	PolicyVersion string
	BundleVersion string
}

func (q roleQuotaPolicy) active() bool {
	return q.RPM > 0 || q.TokensPerDay > 0
}

// EffectiveRoleQuota returns the assigned role's enforced request and token
// budgets. An unassigned device receives the strictest positive budget across
// its effective roles, matching the existing most-restrictive role semantics.
// Budget enforcement is independent of monitor/shadow content-policy modes.
func (pe *PolicyEnforcer) EffectiveRoleQuota() roleQuotaPolicy {
	return pe.evaluationSnapshot().EffectiveRoleQuota()
}

func (snapshot policyEvaluationSnapshot) EffectiveRoleQuota() roleQuotaPolicy {
	quota := roleQuotaPolicy{
		PolicyVersion: snapshot.policyVersion,
		BundleVersion: snapshot.bundleVersion,
	}
	if snapshot.assignedRole != "" {
		for _, role := range snapshot.roles {
			if role.Name == snapshot.assignedRole {
				quota.Role = role.Name
				quota.RPM = role.RPM
				quota.TokensPerDay = role.TokensDay
				return quota
			}
		}
		return roleQuotaPolicy{}
	}

	var names []string
	for _, role := range snapshot.roles {
		if role.RPM <= 0 && role.TokensDay <= 0 {
			continue
		}
		names = append(names, role.Name)
		if role.RPM > 0 && (quota.RPM == 0 || role.RPM < quota.RPM) {
			quota.RPM = role.RPM
		}
		if role.TokensDay > 0 && (quota.TokensPerDay == 0 || role.TokensDay < quota.TokensPerDay) {
			quota.TokensPerDay = role.TokensDay
		}
	}
	if len(names) == 0 {
		return roleQuotaPolicy{}
	}
	sort.Strings(names)
	quota.Role = strings.Join(names, ", ")
	if len(quota.Role) > 256 {
		quota.Role = fmt.Sprintf("effective roles (%d)", len(names))
	}
	return quota
}

type roleQuotaScope struct {
	TenantID string `json:"tenant_id"`
	AppID    string `json:"app_id"`
	DeviceID string `json:"device_id"`
}

func quotaScope(snapshot ConfigSnapshot) roleQuotaScope {
	return roleQuotaScope{
		TenantID: strings.TrimSpace(snapshot.TenantID),
		AppID:    strings.TrimSpace(snapshot.AppID),
		DeviceID: strings.TrimSpace(snapshot.DeviceID),
	}
}

type persistedRoleQuotaState struct {
	SchemaVersion     int            `json:"schema_version"`
	Scope             roleQuotaScope `json:"scope"`
	UTCDay            string         `json:"utc_day"`
	TokensUsed        int64          `json:"tokens_used"`
	PendingTokens     int64          `json:"pending_tokens,omitempty"`
	RateLimit         int            `json:"rate_limit"`
	RateBalanceMicros int64          `json:"rate_balance_micros"`
	RateUpdatedAt     time.Time      `json:"rate_updated_at"`
}

type roleQuotaManager struct {
	mu             sync.Mutex
	path           string
	state          persistedRoleQuotaState
	loadErr        error
	dirty          bool
	reservedTokens int64
	generation     uint64
}

func newRoleQuotaManager(path string) *roleQuotaManager {
	m := &roleQuotaManager{path: path}
	state, exists, err := loadRoleQuotaState(path)
	if err != nil {
		m.loadErr = err
	} else if exists {
		m.state = state
		if state.SchemaVersion == legacyRoleQuotaStateSchema {
			// Version 1 reserved the entire remaining allowance for requests that
			// omitted max_tokens and could later turn that reservation into usage
			// when a browser response used an unsupported encoding. Those token
			// totals cannot be separated from legitimate usage, so reset them once
			// when moving to bounded, measurable version 2 accounting.
			m.state.SchemaVersion = roleQuotaStateSchema
			m.state.TokensUsed = 0
			m.state.PendingTokens = 0
			if err := m.persistLocked(); err != nil {
				m.dirty = true
				slog.Error("role_quota_migration_persist_failed", "err", err)
			} else {
				slog.Info("role_quota_accounting_migrated", "from_schema", legacyRoleQuotaStateSchema, "to_schema", roleQuotaStateSchema)
			}
		} else if state.PendingTokens > 0 {
			// A persisted reservation without a live lease means the previous
			// process stopped before it could reconcile the upstream response.
			// Charge the conservative reservation rather than resetting usage.
			m.state.TokensUsed += state.PendingTokens
			m.state.PendingTokens = 0
			if err := m.persistLocked(); err != nil {
				m.dirty = true
				slog.Error("role_quota_recovery_persist_failed", "err", err)
			}
		}
	}
	return m
}

func (c *Config) roleQuotaStatePath() string {
	if c == nil {
		return filepath.Join(configDir(), roleQuotaStateFile)
	}
	c.mu.RLock()
	path := c.path
	c.mu.RUnlock()
	if path == "" {
		path = configPath()
	}
	return filepath.Join(filepath.Dir(path), roleQuotaStateFile)
}

type roleQuotaLease struct {
	once           sync.Once
	manager        *roleQuotaManager
	generation     uint64
	day            string
	scope          roleQuotaScope
	reservedTokens int64
}

type roleQuotaBlock struct {
	Verdict    *BlockVerdict
	StatusCode int
	RetryAfter time.Duration
}

type roleQuotaCharge struct {
	Tokens    int
	Estimated bool
}

type roleQuotaStatus struct {
	Role              string `json:"role"`
	RequestsPerMinute int    `json:"requests_per_minute"`
	TokensPerDay      int    `json:"tokens_per_day"`
	TokensUsed        int64  `json:"tokens_used"`
	TokensRemaining   int64  `json:"tokens_remaining"`
	TokensReserved    int64  `json:"tokens_reserved,omitempty"`
	ResetAt           string `json:"reset_at,omitempty"`
	AccountingReady   bool   `json:"accounting_ready"`
	Error             string `json:"error,omitempty"`
}

func (m *roleQuotaManager) Status(snapshot ConfigSnapshot, policy roleQuotaPolicy, now time.Time) roleQuotaStatus {
	status := roleQuotaStatus{
		Role: policy.Role, RequestsPerMinute: policy.RPM, TokensPerDay: policy.TokensPerDay,
		AccountingReady: true,
	}
	if policy.TokensPerDay > 0 {
		now = now.UTC()
		status.ResetAt = now.Truncate(24 * time.Hour).Add(24 * time.Hour).Format(time.RFC3339)
	}
	if m == nil {
		status.AccountingReady = false
		status.Error = "Role quota accounting is unavailable; generation requests fail closed."
		return status
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		status.AccountingReady = false
		status.Error = "Role quota accounting is unavailable; generation requests fail closed."
		return status
	}
	if m.dirty {
		status.AccountingReady = false
		status.Error = "Role quota usage is not durably saved; new generation requests fail closed."
	}
	if policy.TokensPerDay <= 0 || m.state.SchemaVersion == 0 ||
		m.state.Scope != quotaScope(snapshot) || m.state.UTCDay != now.UTC().Format(time.DateOnly) {
		status.TokensRemaining = int64(policy.TokensPerDay)
		return status
	}
	status.TokensUsed = m.state.TokensUsed
	status.TokensReserved = m.state.PendingTokens
	status.TokensRemaining = maxInt64(0, int64(policy.TokensPerDay)-status.TokensUsed-status.TokensReserved)
	return status
}

func (m *roleQuotaManager) Admit(snapshot ConfigSnapshot, policy roleQuotaPolicy, now time.Time) (*roleQuotaLease, *roleQuotaBlock) {
	return m.admit(snapshot, policy, now, nil)
}

// AdmitRequest reserves the largest token charge the request declares before
// it reaches the provider. Browser requests commonly omit an output bound, so
// those receive a finite provisional reservation that is reconciled afterward.
func (m *roleQuotaManager) AdmitRequest(snapshot ConfigSnapshot, policy roleQuotaPolicy, now time.Time, requestBody []byte) (*roleQuotaLease, *roleQuotaBlock) {
	return m.admit(snapshot, policy, now, requestBody)
}

func (m *roleQuotaManager) admit(snapshot ConfigSnapshot, policy roleQuotaPolicy, now time.Time, requestBody []byte) (*roleQuotaLease, *roleQuotaBlock) {
	if m == nil || !policy.active() {
		return nil, nil
	}
	now = now.UTC()
	scope := quotaScope(snapshot)
	day := now.Format(time.DateOnly)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return nil, quotaUnavailableBlock(policy, m.loadErr)
	}
	if m.state.SchemaVersion == 0 || m.state.Scope != scope || m.state.UTCDay != day {
		m.resetLocked(scope, day)
	}
	if m.dirty {
		if err := m.persistLocked(); err != nil {
			return nil, quotaUnavailableBlock(policy, err)
		}
		m.dirty = false
	}

	var tokenReservation int64
	if policy.TokensPerDay > 0 {
		limit := int64(policy.TokensPerDay)
		remaining := limit - m.state.TokensUsed - m.state.PendingTokens
		if remaining <= 0 {
			return nil, quotaTokenBudgetBlock(policy, m.state.TokensUsed, m.state.PendingTokens, 0)
		}
		requested, bounded := quotaRequestReservation(requestBody)
		if requested > remaining {
			return nil, quotaTokenBudgetBlock(policy, m.state.TokensUsed, m.state.PendingTokens, requested)
		}
		tokenReservation = requested
		if !bounded {
			tokenReservation = saturatingQuotaTokenAdd(requested, undeclaredOutputTokenReservation)
			if tokenReservation > remaining {
				tokenReservation = remaining
			}
		}
		if tokenReservation <= 0 {
			tokenReservation = 1
		}
	}

	before := m.state
	reservedBefore := m.reservedTokens
	if policy.RPM > 0 {
		m.refillRateLocked(policy.RPM, now)
		if m.state.RateBalanceMicros < quotaTokenMicros {
			retry := quotaRetryAfter(m.state.RateBalanceMicros, policy.RPM)
			return nil, &roleQuotaBlock{
				StatusCode: 429,
				RetryAfter: retry,
				Verdict: &BlockVerdict{
					Blocked: true, Mode: "block", Rule: policy.Role, Type: "role_rate_limit_exceeded",
					Label:         "Role request limit reached",
					Reason:        fmt.Sprintf("Role %q allows %d AI generation request%s per minute; retry in %d second%s", policy.Role, policy.RPM, plural(policy.RPM), roundedUpSeconds(retry), plural(int(roundedUpSeconds(retry)))),
					PolicyVersion: policy.PolicyVersion, BundleVersion: policy.BundleVersion,
				},
			}
		}
		m.state.RateBalanceMicros -= quotaTokenMicros
		m.state.RateUpdatedAt = now
	}

	if policy.TokensPerDay > 0 {
		if tokenReservation > maxRecordedTokens-m.state.PendingTokens {
			m.state = before
			return nil, quotaUnavailableBlock(policy, errors.New("role quota reservation overflow"))
		}
		m.state.PendingTokens += tokenReservation
		m.reservedTokens += tokenReservation
	}
	if err := m.persistLocked(); err != nil {
		m.state = before
		m.reservedTokens = reservedBefore
		return nil, quotaUnavailableBlock(policy, err)
	}
	if policy.TokensPerDay <= 0 {
		return nil, nil
	}
	return &roleQuotaLease{
		manager: m, generation: m.generation, day: day, scope: scope, reservedTokens: tokenReservation,
	}, nil
}

func (m *roleQuotaManager) resetLocked(scope roleQuotaScope, day string) {
	m.generation++
	m.reservedTokens = 0
	m.dirty = false
	m.state = persistedRoleQuotaState{
		SchemaVersion: roleQuotaStateSchema,
		Scope:         scope,
		UTCDay:        day,
	}
}

func (m *roleQuotaManager) refillRateLocked(limit int, now time.Time) {
	capacity := int64(limit) * quotaTokenMicros
	if m.state.RateLimit != limit || m.state.RateUpdatedAt.IsZero() {
		m.state.RateLimit = limit
		m.state.RateBalanceMicros = capacity
		m.state.RateUpdatedAt = now
		return
	}
	if !now.After(m.state.RateUpdatedAt) || m.state.RateBalanceMicros >= capacity {
		if m.state.RateBalanceMicros > capacity {
			m.state.RateBalanceMicros = capacity
		}
		return
	}
	elapsed := now.Sub(m.state.RateUpdatedAt)
	if elapsed >= time.Minute {
		m.state.RateBalanceMicros = capacity
		m.state.RateUpdatedAt = now
		return
	}
	// elapsed nanoseconds * requests/minute / 60,000 yields microtokens.
	refill := elapsed.Nanoseconds() * int64(limit) / 60_000
	if refill > 0 {
		m.state.RateBalanceMicros = minInt64(capacity, m.state.RateBalanceMicros+refill)
		m.state.RateUpdatedAt = now
	}
}

func quotaRetryAfter(balanceMicros int64, rpm int) time.Duration {
	if rpm <= 0 || balanceMicros >= quotaTokenMicros {
		return 0
	}
	missing := quotaTokenMicros - maxInt64(0, balanceMicros)
	nanos := (missing*60_000 + int64(rpm) - 1) / int64(rpm)
	return time.Duration(nanos)
}

func roundedUpSeconds(duration time.Duration) int64 {
	if duration <= 0 {
		return 0
	}
	return int64((duration + time.Second - 1) / time.Second)
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func quotaUnavailableBlock(policy roleQuotaPolicy, err error) *roleQuotaBlock {
	slog.Error("role_quota_state_unavailable", "err", err)
	return &roleQuotaBlock{
		StatusCode: 503,
		Verdict: &BlockVerdict{
			Blocked: true, Mode: "block", Rule: policy.Role, Type: "role_quota_unavailable",
			Label:         "Role quota unavailable",
			Reason:        "Role quota state is unavailable; request denied to prevent a budget bypass",
			PolicyVersion: policy.PolicyVersion, BundleVersion: policy.BundleVersion,
		},
	}
}

func quotaTokenBudgetBlock(policy roleQuotaPolicy, used, reserved, requested int64) *roleQuotaBlock {
	limit := int64(policy.TokensPerDay)
	displayedUsed := minInt64(maxInt64(0, used), limit)
	reason := fmt.Sprintf("Role %q has used its daily token budget (%d/%d tokens); access resets at 00:00 UTC", policy.Role, displayedUsed, policy.TokensPerDay)
	label := "Daily token budget exhausted"
	remaining := limit - used - reserved
	if requested > 0 && requested > remaining {
		if remaining < 0 {
			remaining = 0
		}
		label = "Request exceeds daily token budget"
		reason = fmt.Sprintf("Role %q has %d daily token%s remaining, but this request can use up to %d; reduce the request token limit or wait until 00:00 UTC", policy.Role, remaining, plural(int(remaining)), requested)
	} else if reserved > 0 && used < limit {
		label = "Daily token budget reserved"
		reason = fmt.Sprintf("Role %q has an AI generation already using the remaining daily token budget; retry after it completes", policy.Role)
	}
	return &roleQuotaBlock{
		StatusCode: http.StatusTooManyRequests,
		Verdict: &BlockVerdict{
			Blocked: true, Mode: "block", Rule: policy.Role, Type: "role_token_budget_exceeded",
			Label: label, Reason: reason,
			PolicyVersion: policy.PolicyVersion, BundleVersion: policy.BundleVersion,
		},
	}
}

// Complete releases the admission reservation and records successful usage
// exactly once. It returns the charge actually applied, allowing request logs to
// distinguish provider errors from successful estimated or reported usage.
func (l *roleQuotaLease) Complete(charge roleQuotaCharge, shouldCharge bool) roleQuotaCharge {
	if l == nil || l.manager == nil {
		return roleQuotaCharge{}
	}
	var applied roleQuotaCharge
	l.once.Do(func() {
		m := l.manager
		m.mu.Lock()
		defer m.mu.Unlock()
		if l.generation != m.generation || l.day != m.state.UTCDay || l.scope != m.state.Scope {
			return
		}
		if l.reservedTokens >= m.reservedTokens {
			m.reservedTokens = 0
		} else {
			m.reservedTokens -= l.reservedTokens
		}
		if l.reservedTokens > m.state.PendingTokens {
			m.loadErr = errors.New("role quota reservation state is inconsistent")
			slog.Error("role_quota_reservation_inconsistent")
			return
		}
		m.state.PendingTokens -= l.reservedTokens
		if shouldCharge && charge.Tokens > 0 {
			applied = charge
			amount := int64(charge.Tokens)
			if amount > maxRecordedTokens-m.state.TokensUsed {
				m.state.TokensUsed = maxRecordedTokens
			} else {
				m.state.TokensUsed += amount
			}
		}
		if err := m.persistLocked(); err != nil {
			m.dirty = true
			slog.Error("role_quota_usage_persist_failed", "err", err)
		}
	})
	return applied
}

// CompleteUncertain retains the admission reservation when dispatch reached
// the upstream but no response proved whether generation work occurred.
// Releasing it would let repeated connection failures bypass a daily budget.
func (l *roleQuotaLease) CompleteUncertain() roleQuotaCharge {
	if l == nil || l.reservedTokens <= 0 {
		return roleQuotaCharge{}
	}
	amount := minInt64(l.reservedTokens, int64(math.MaxInt))
	return l.Complete(roleQuotaCharge{Tokens: int(amount), Estimated: true}, true)
}

func (m *roleQuotaManager) persistLocked() error {
	encoded, err := json.Marshal(m.state)
	if err != nil {
		return fmt.Errorf("encode role quota state: %w", err)
	}
	if len(encoded) == 0 || len(encoded) > maxRoleQuotaBytes {
		return errors.New("role quota state exceeds the supported size")
	}
	dir := filepath.Dir(m.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create role quota state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".role-quota-state-*")
	if err != nil {
		return fmt.Errorf("create role quota state: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("secure role quota state: %w", err)
	}
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		return fmt.Errorf("write role quota state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("flush role quota state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close role quota state: %w", err)
	}
	if err := os.Rename(tmpName, m.path); err != nil {
		return fmt.Errorf("publish role quota state: %w", err)
	}
	return nil
}

func loadRoleQuotaState(path string) (persistedRoleQuotaState, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return persistedRoleQuotaState{}, false, nil
	}
	if err != nil {
		return persistedRoleQuotaState{}, false, fmt.Errorf("inspect role quota state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxRoleQuotaBytes {
		return persistedRoleQuotaState{}, false, errors.New("role quota state is not a bounded regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return persistedRoleQuotaState{}, false, fmt.Errorf("read role quota state: %w", err)
	}
	var state persistedRoleQuotaState
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return persistedRoleQuotaState{}, false, fmt.Errorf("decode role quota state: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return persistedRoleQuotaState{}, false, errors.New("role quota state contains trailing data")
	}
	if err := validateRoleQuotaState(state); err != nil {
		return persistedRoleQuotaState{}, false, err
	}
	return state, true, nil
}

func validateRoleQuotaState(state persistedRoleQuotaState) error {
	if state.SchemaVersion != roleQuotaStateSchema && state.SchemaVersion != legacyRoleQuotaStateSchema {
		return fmt.Errorf("unsupported role quota state schema %d", state.SchemaVersion)
	}
	for name, value := range map[string]string{
		"tenant_id": state.Scope.TenantID, "app_id": state.Scope.AppID, "device_id": state.Scope.DeviceID,
	} {
		if len(value) > 512 || containsControl(value) {
			return fmt.Errorf("role quota state has an invalid %s", name)
		}
	}
	parsedDay, err := time.Parse(time.DateOnly, state.UTCDay)
	if err != nil || parsedDay.Format(time.DateOnly) != state.UTCDay {
		return errors.New("role quota state has an invalid UTC day")
	}
	if state.TokensUsed < 0 || state.TokensUsed > maxRecordedTokens ||
		state.PendingTokens < 0 || state.PendingTokens > maxRecordedTokens-state.TokensUsed {
		return errors.New("role quota state has an invalid token count")
	}
	if state.RateLimit < 0 || state.RateLimit > 10_000_000 {
		return errors.New("role quota state has an invalid rate limit")
	}
	capacity := int64(state.RateLimit) * quotaTokenMicros
	if state.RateBalanceMicros < 0 || state.RateBalanceMicros > capacity {
		return errors.New("role quota state has an invalid rate balance")
	}
	if state.RateLimit == 0 {
		if state.RateBalanceMicros != 0 || !state.RateUpdatedAt.IsZero() {
			return errors.New("role quota state has rate data without a rate limit")
		}
	} else if state.RateUpdatedAt.IsZero() {
		return errors.New("role quota state is missing its rate timestamp")
	}
	return nil
}

func isRoleQuotaRequest(method, path string, body []byte) bool {
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH":
	default:
		return false
	}
	lowerPath := strings.ToLower(path)
	if isNonGenerationMutationPath(lowerPath) {
		return false
	}
	if isConversationPath(lowerPath) {
		return true
	}
	return extractUserPrompt(body) != "" || extractQuotaPrompt(body) != ""
}

func extractQuotaPrompt(body []byte) string {
	var payload struct {
		Prompt json.RawMessage `json:"prompt"`
	}
	if json.Unmarshal(body, &payload) != nil || len(payload.Prompt) == 0 || bytes.Equal(payload.Prompt, []byte("null")) {
		return ""
	}
	var text string
	if json.Unmarshal(payload.Prompt, &text) == nil {
		return truncateStr(text, 16*1024)
	}
	return truncateStr(string(payload.Prompt), 16*1024)
}

func quotaRequestReservation(body []byte) (int64, bool) {
	inputEstimate := conservativePayloadTokenCount(int64(len(body)))
	outputLimit, bounded := declaredOutputTokenLimit(body)
	if !bounded {
		return inputEstimate, false
	}
	return saturatingQuotaTokenAdd(inputEstimate, outputLimit), true
}

// requestMeasurableQuotaResponse asks the upstream for an identity-encoded
// response whenever a daily-token reservation is active. Browsers advertise
// Brotli and other encodings that the local client cannot safely measure; if an
// upstream ignores this preference, the finite admission reservation remains
// the conservative fallback instead of consuming the whole daily allowance.
func requestMeasurableQuotaResponse(req *http.Request, lease *roleQuotaLease) {
	if req == nil || lease == nil || lease.reservedTokens <= 0 {
		return
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set("Accept-Encoding", "identity")
}

func declaredOutputTokenLimit(body []byte) (int64, bool) {
	var payload struct {
		MaxTokens           json.RawMessage `json:"max_tokens"`
		MaxOutputTokens     json.RawMessage `json:"max_output_tokens"`
		MaxCompletionTokens json.RawMessage `json:"max_completion_tokens"`
		MaxTokensToSample   json.RawMessage `json:"max_tokens_to_sample"`
		GenerationConfig    struct {
			MaxOutputTokens json.RawMessage `json:"maxOutputTokens"`
		} `json:"generationConfig"`
	}
	if len(body) == 0 || json.Unmarshal(body, &payload) != nil {
		return 0, false
	}
	values := []json.RawMessage{
		payload.MaxTokens,
		payload.MaxOutputTokens,
		payload.MaxCompletionTokens,
		payload.MaxTokensToSample,
		payload.GenerationConfig.MaxOutputTokens,
	}
	var largest int64
	for _, raw := range values {
		if len(raw) == 0 {
			continue
		}
		var value int64
		if json.Unmarshal(raw, &value) == nil && value > largest {
			largest = value
		}
	}
	return largest, largest > 0
}

type roleQuotaObservation struct {
	RequestBody       string
	ResponseBody      []byte
	ResponseWireBytes int64
	ResponseComplete  bool
	RetainReservation bool
	ReservedTokens    int64
}

func quotaChargeForResponse(input, output, total int, observation roleQuotaObservation) roleQuotaCharge {
	if !observation.ResponseComplete {
		// Usage found in a bounded prefix is not final. Anthropic streams, for
		// example, report input usage near the start and output usage at the end.
		input, output, total = 0, 0, 0
	}
	if input < 0 {
		input = 0
	}
	if output < 0 {
		output = 0
	}
	if total < 0 {
		total = 0
	}
	if total <= 0 && (input > 0 || output > 0) {
		if input > math.MaxInt-output {
			total = math.MaxInt
		} else {
			total = input + output
		}
	}
	if total > 0 {
		maxCharge := minInt64(maxRecordedTokens, int64(math.MaxInt))
		if int64(total) > maxCharge {
			total = int(maxCharge)
		}
		return roleQuotaCharge{Tokens: total}
	}
	requestEstimate := conservativePayloadTokenCount(int64(len(observation.RequestBody)))
	responseEstimate := conservativePayloadTokenCount(int64(len(observation.ResponseBody)))
	if !observation.ResponseComplete && !observation.RetainReservation {
		if wireEstimate := conservativePayloadTokenCount(observation.ResponseWireBytes); wireEstimate > responseEstimate {
			responseEstimate = wireEstimate
		}
	}
	estimated := saturatingQuotaTokenAdd(requestEstimate, responseEstimate)
	if observation.RetainReservation && observation.ReservedTokens > estimated {
		estimated = observation.ReservedTokens
	}
	maxCharge := minInt64(maxRecordedTokens, int64(math.MaxInt))
	if estimated > maxCharge {
		estimated = maxCharge
	}
	if estimated <= 0 {
		estimated = 1
	}
	return roleQuotaCharge{Tokens: int(estimated), Estimated: true}
}

// conservativePayloadTokenCount uses the tokenizer-independent upper bound of
// one token per payload byte. The fixed allowance covers provider-side message
// framing that is not present in the captured JSON or SSE body.
func conservativePayloadTokenCount(size int64) int64 {
	if size < 0 {
		size = 0
	}
	if size >= maxRecordedTokens-quotaProtocolTokens {
		return maxRecordedTokens
	}
	return size + quotaProtocolTokens
}

func saturatingQuotaTokenAdd(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a >= maxRecordedTokens || b >= maxRecordedTokens-a {
		return maxRecordedTokens
	}
	return a + b
}

func quotaResponseNeedsReservation(contentEncoding string, captureComplete bool) bool {
	contentEncoding = strings.ToLower(strings.TrimSpace(contentEncoding))
	if contentEncoding == "" || contentEncoding == "identity" {
		return false
	}
	// Supported encodings are decoded by decompressBody when the complete
	// encoded body was captured. Unknown encodings and truncated compressed
	// streams have no trustworthy expanded size, so keep the reservation.
	if captureComplete && (contentEncoding == "gzip" || contentEncoding == "deflate" ||
		contentEncoding == "br" || contentEncoding == "zstd") {
		return false
	}
	return true
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
