package proxy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
)

const (
	budgetCounterTTL          = 49 * time.Hour
	budgetCleanupTimeout      = 2 * time.Second
	undeclaredMaxOutputTokens = int64(4096)
)

type tokenBudgetReservation struct {
	key      string
	reserved int64
	limit    int64
	settled  bool
}

// enforceRoleBudgets applies the effective role budgets after policy has
// selected the role but before an upstream request can be issued.
func (s *Server) enforceRoleBudgets(ctx context.Context, st *pipelineState, id *identity.Identity, req *llmclient.ChatRequest) *proxyError {
	if st == nil || st.decision == nil {
		return s.budgetStoreError(st, errors.New("missing policy decision"))
	}

	store := s.roleBudgetStore()
	hsub := hmacSub(s.roleBudgetHMACSalt(), id.Sub)
	budgets := st.decision.Budgets
	if budgets.RequestsPerMinute < 0 || budgets.TokensPerDay < 0 {
		return s.budgetStoreError(st, errors.New("invalid negative policy budget"))
	}
	if req.MaxTokens < 0 {
		st.setAuditOutcome("error", "gateway", "invalid_request")
		return errInvalidRequest(errors.New("max_tokens must not be negative"))
	}
	if budgets.RequestsPerMinute > 0 {
		key := budgetRequestsKey(id.Tenant, hsub)
		allowed, _, err := rateTake(ctx, store, key, time.Minute, int64(budgets.RequestsPerMinute))
		if err != nil {
			return s.budgetStoreError(st, err)
		}
		if !allowed {
			perr := errRequestBudgetExceeded()
			st.markAuditProxyError(perr)
			return perr
		}
	}
	if budgets.TokensPerDay == 0 {
		return nil
	}

	return s.reserveTokenBudget(ctx, st, id.Tenant, hsub, req, int64(budgets.TokensPerDay))
}

func (s *Server) reserveTokenBudget(ctx context.Context, st *pipelineState, tenantID, hsub string, req *llmclient.ChatRequest, limit int64) *proxyError {
	promptTokens := conservativePromptTokens(req)
	key := budgetTokensKey(s.cfg.NowFn(), tenantID, hsub)

	if req.MaxTokens > 0 {
		reserved, ok := checkedAdd(promptTokens, int64(req.MaxTokens))
		if !ok || reserved > limit {
			perr := errTokenBudgetExceeded(s.cfg.NowFn())
			st.markAuditProxyError(perr)
			return perr
		}
		used, err := s.roleBudgetStore().IncrBy(ctx, key, reserved)
		if err != nil {
			return s.budgetStoreError(st, err)
		}
		if used < 0 || used > limit {
			if rollbackErr := s.rollbackBudgetCounter(ctx, key, reserved); rollbackErr != nil {
				return s.budgetStoreError(st, rollbackErr)
			}
			if used < 0 {
				return s.budgetStoreError(st, errors.New("negative token budget counter"))
			}
			perr := errTokenBudgetExceeded(s.cfg.NowFn())
			st.markAuditProxyError(perr)
			return perr
		}
		if err := s.roleBudgetStore().Expire(ctx, key, budgetCounterTTL); err != nil {
			if rollbackErr := s.rollbackBudgetCounter(ctx, key, reserved); rollbackErr != nil {
				return s.budgetStoreError(st, errors.Join(err, fmt.Errorf("rollback reservation: %w", rollbackErr)))
			}
			return s.budgetStoreError(st, err)
		}
		st.tokenBudget = &tokenBudgetReservation{key: key, reserved: reserved, limit: limit}
		return nil
	}

	// An omitted max_tokens is otherwise unbounded. Apply a finite provider
	// bound and reserve it atomically. Near exhaustion, one retry shrinks that
	// bound to the remaining capacity observed by the failed first attempt.
	maxOutput := undeclaredMaxOutputTokens
	if available := limit - promptTokens; available < maxOutput {
		maxOutput = available
	}
	if maxOutput <= 0 {
		perr := errTokenBudgetExceeded(s.cfg.NowFn())
		st.markAuditProxyError(perr)
		return perr
	}
	reserved := promptTokens + maxOutput
	used, err := s.roleBudgetStore().IncrBy(ctx, key, reserved)
	if err != nil {
		return s.budgetStoreError(st, err)
	}
	if used < 0 {
		if rollbackErr := s.rollbackBudgetCounter(ctx, key, reserved); rollbackErr != nil {
			return s.budgetStoreError(st, rollbackErr)
		}
		return s.budgetStoreError(st, errors.New("negative token budget counter"))
	}
	if used > limit {
		prior := used - reserved
		if rollbackErr := s.rollbackBudgetCounter(ctx, key, reserved); rollbackErr != nil {
			return s.budgetStoreError(st, rollbackErr)
		}
		if prior < 0 {
			return s.budgetStoreError(st, errors.New("negative token budget counter"))
		}
		reserved = limit - prior
		if reserved <= promptTokens {
			perr := errTokenBudgetExceeded(s.cfg.NowFn())
			st.markAuditProxyError(perr)
			return perr
		}
		used, err = s.roleBudgetStore().IncrBy(ctx, key, reserved)
		if err != nil {
			return s.budgetStoreError(st, err)
		}
		if used < 0 || used > limit {
			if rollbackErr := s.rollbackBudgetCounter(ctx, key, reserved); rollbackErr != nil {
				return s.budgetStoreError(st, rollbackErr)
			}
			if used < 0 {
				return s.budgetStoreError(st, errors.New("negative token budget counter"))
			}
			perr := errTokenBudgetExceeded(s.cfg.NowFn())
			st.markAuditProxyError(perr)
			return perr
		}
	}
	if err := s.roleBudgetStore().Expire(ctx, key, budgetCounterTTL); err != nil {
		if rollbackErr := s.rollbackBudgetCounter(ctx, key, reserved); rollbackErr != nil {
			return s.budgetStoreError(st, errors.Join(err, fmt.Errorf("rollback reservation: %w", rollbackErr)))
		}
		return s.budgetStoreError(st, err)
	}
	st.tokenBudget = &tokenBudgetReservation{key: key, reserved: reserved, limit: limit}
	req.MaxTokens = int(reserved - promptTokens)
	return nil
}

// reconcileNonStreamingBudget replaces the admission reservation with exact
// provider-reported usage. Missing usage retains the conservative reservation.
func (s *Server) reconcileNonStreamingBudget(ctx context.Context, st *pipelineState, usage llmclient.Usage) *proxyError {
	reservation := st.tokenBudget
	if reservation == nil || reservation.settled {
		return nil
	}
	actual, reported, err := reportedTokenUsage(usage)
	if err != nil {
		st.markAuditProxyError(errUpstream(err))
		return errUpstream(err)
	}
	if !reported {
		reservation.settled = true
		return nil
	}

	delta := actual - reservation.reserved
	if delta != 0 {
		used, err := s.roleBudgetStore().IncrBy(ctx, reservation.key, delta)
		if err != nil {
			return s.budgetStoreError(st, err)
		}
		if used < 0 {
			return s.budgetStoreError(st, errors.New("negative token budget counter after reconciliation"))
		}
		if err := s.roleBudgetStore().Expire(ctx, reservation.key, budgetCounterTTL); err != nil {
			return s.budgetStoreError(st, err)
		}
		reservation.settled = true
		if used > reservation.limit {
			perr := errTokenBudgetExceeded(s.cfg.NowFn())
			st.markAuditProxyError(perr)
			return perr
		}
		return nil
	}
	reservation.settled = true
	return nil
}

// releaseTokenBudget is only for failures known to occur before an upstream
// request starts (for example, no configured upstream). Once upstream work may
// have happened, retaining the reservation is the fail-closed accounting path.
func (s *Server) releaseTokenBudget(ctx context.Context, st *pipelineState) *proxyError {
	if st == nil || st.tokenBudget == nil || st.tokenBudget.settled {
		return nil
	}
	reservation := st.tokenBudget
	used, err := s.adjustBudgetCounterForCleanup(ctx, reservation.key, -reservation.reserved)
	if err != nil {
		return s.budgetStoreError(st, err)
	}
	if used < 0 {
		_, repairErr := s.adjustBudgetCounterForCleanup(ctx, reservation.key, reservation.reserved)
		return s.budgetStoreError(st, errors.Join(
			errors.New("negative token budget counter after release"),
			repairErr,
		))
	}
	reservation.settled = true
	return nil
}

func (s *Server) rollbackBudgetCounter(ctx context.Context, key string, amount int64) error {
	_, err := s.adjustBudgetCounterForCleanup(ctx, key, -amount)
	return err
}

func (s *Server) adjustBudgetCounterForCleanup(ctx context.Context, key string, delta int64) (int64, error) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), budgetCleanupTimeout)
	defer cancel()
	return s.roleBudgetStore().IncrBy(cleanupCtx, key, delta)
}

func (s *Server) roleBudgetStore() BudgetStore {
	if s.cfg.BudgetStore != nil {
		return s.cfg.BudgetStore
	}
	return s.cfg.Store
}

func (s *Server) roleBudgetHMACSalt() []byte {
	if len(s.cfg.RateLimit.BudgetHMACSalt) != 0 {
		return s.cfg.RateLimit.BudgetHMACSalt
	}
	return s.cfg.RateLimit.HMACSalt
}

func (s *Server) budgetStoreError(st *pipelineState, err error) *proxyError {
	if st != nil {
		st.setAuditOutcome("error", "budget", "budget_store_error")
	}
	return errInternal(fmt.Errorf("budget store: %w", err))
}

func budgetRequestsKey(tenantID, hsub string) string {
	return "budget:rpm:" + tenantID + ":" + hsub
}

func budgetTokensKey(now time.Time, tenantID, hsub string) string {
	return "budget:tokens:" + tenantID + ":" + hsub + ":" + now.UTC().Format("2006-01-02")
}

func conservativePromptTokens(req *llmclient.ChatRequest) int64 {
	// A byte-per-token estimate plus protocol overhead deliberately
	// over-reserves across UTF-8 tokenizers. Exact provider usage replaces it
	// for non-streaming responses.
	total := int64(16 + len(req.Model) + len(req.User) + len(req.ToolChoice) + len(req.ResponseFormat))
	for _, message := range req.Messages {
		total = saturatingAdd(total, 8+len(message.Role)+len(message.Content)+len(message.Name)+len(message.ToolCallID))
		for _, call := range message.ToolCalls {
			total = saturatingAdd(total, 12+len(call.ID)+len(call.Type)+len(call.Function.Name)+len(call.Function.Arguments))
		}
	}
	for _, tool := range req.Tools {
		total = saturatingAdd(total, 12+len(tool.Type)+len(tool.Function.Name)+len(tool.Function.Description)+len(tool.Function.Parameters))
	}
	if total < 1 {
		return 1
	}
	return total
}

func reportedTokenUsage(usage llmclient.Usage) (int64, bool, error) {
	if usage.PromptTokens < 0 || usage.CompletionTokens < 0 || usage.TotalTokens < 0 {
		return 0, false, errors.New("upstream returned negative token usage")
	}
	parts, ok := checkedAdd(int64(usage.PromptTokens), int64(usage.CompletionTokens))
	if !ok {
		return 0, false, errors.New("upstream token usage overflow")
	}
	total := int64(usage.TotalTokens)
	if parts > total {
		total = parts
	}
	if total == 0 {
		return 0, false, nil
	}
	return total, true, nil
}

func checkedAdd(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return 0, false
	}
	if b < 0 && a < math.MinInt64-b {
		return 0, false
	}
	return a + b, true
}

func saturatingAdd(a int64, b int) int64 {
	if b <= 0 {
		return a
	}
	if int64(b) > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + int64(b)
}

func retryAfterUTCReset(now time.Time) int {
	now = now.UTC()
	next := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, time.UTC)
	seconds := int(math.Ceil(next.Sub(now).Seconds()))
	if seconds < 1 {
		return 1
	}
	return seconds
}

func retryAfterValue(seconds int) string {
	return strconv.Itoa(seconds)
}
