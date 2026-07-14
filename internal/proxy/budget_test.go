package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/sharedstore"
)

var budgetTestNow = time.Date(2026, time.July, 14, 12, 0, 0, 0, time.UTC)

func newBudgetUnitServer(store sharedstore.Store) *Server {
	return &Server{cfg: ServerConfig{
		Store:     store,
		NowFn:     func() time.Time { return budgetTestNow },
		RateLimit: RateLimitConfig{HMACSalt: []byte("budget-test-salt")},
	}}
}

func budgetTestIdentity() *identity.Identity {
	return &identity.Identity{Tenant: "acme", Sub: "alice@example.com"}
}

func budgetTestState(tokens, rpm int) *pipelineState {
	return &pipelineState{decision: &policy.Decision{Budgets: policy.Budgets{
		TokensPerDay: tokens, RequestsPerMinute: rpm,
	}}}
}

func budgetTestRequest(maxTokens int) *llmclient.ChatRequest {
	return &llmclient.ChatRequest{
		Model:     "gpt-4o-mini",
		MaxTokens: maxTokens,
		Messages:  []llmclient.Message{{Role: "user", Content: "hello"}},
	}
}

func TestRoleBudget_ConcurrentDeclaredReservationsNeverExceedLimit(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	srv := newBudgetUnitServer(store)
	id := budgetTestIdentity()

	const workers = 32
	var allowed atomic.Int32
	var denied atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st := budgetTestState(100, 0)
			if perr := srv.enforceRoleBudgets(context.Background(), st, id, budgetTestRequest(30)); perr == nil {
				allowed.Add(1)
			} else if perr.code == "token_budget_exceeded" {
				denied.Add(1)
			} else {
				t.Errorf("unexpected error: %+v", perr)
			}
		}()
	}
	close(start)
	wg.Wait()

	if allowed.Load() != 1 || denied.Load() != workers-1 {
		t.Fatalf("allowed=%d denied=%d", allowed.Load(), denied.Load())
	}
	key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(srv.cfg.RateLimit.HMACSalt, id.Sub))
	used, err := store.GetCounter(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if used <= 0 || used > 100 {
		t.Fatalf("reserved counter=%d, want 1..100", used)
	}
}

func TestRoleBudget_UnboundedConcurrentRequestHasExclusiveBoundedReservation(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	srv := newBudgetUnitServer(store)
	id := budgetTestIdentity()

	const workers = 24
	var allowed atomic.Int32
	var bounded atomic.Bool
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := budgetTestRequest(0)
			if perr := srv.enforceRoleBudgets(context.Background(), budgetTestState(100, 0), id, req); perr == nil {
				allowed.Add(1)
				if req.MaxTokens > 0 {
					bounded.Store(true)
				}
			} else if perr.code != "token_budget_exceeded" {
				t.Errorf("unexpected error: %+v", perr)
			}
		}()
	}
	close(start)
	wg.Wait()

	if allowed.Load() != 1 || !bounded.Load() {
		t.Fatalf("allowed=%d bounded=%v", allowed.Load(), bounded.Load())
	}
	key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(srv.cfg.RateLimit.HMACSalt, id.Sub))
	used, err := store.GetCounter(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if used != 100 {
		t.Fatalf("reserved counter=%d, want 100", used)
	}
}

func TestRoleBudget_ExactUsageReconcilesAndSurvivesServerReplacement(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	id := budgetTestIdentity()
	srv1 := newBudgetUnitServer(store)
	st1 := budgetTestState(100, 0)
	if perr := srv1.enforceRoleBudgets(context.Background(), st1, id, budgetTestRequest(30)); perr != nil {
		t.Fatalf("first admission: %v", perr)
	}
	if perr := srv1.reconcileNonStreamingBudget(context.Background(), st1, llmclient.Usage{PromptTokens: 4, CompletionTokens: 6, TotalTokens: 10}); perr != nil {
		t.Fatalf("reconcile: %v", perr)
	}

	key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(srv1.cfg.RateLimit.HMACSalt, id.Sub))
	used, err := store.GetCounter(context.Background(), key)
	if err != nil || used != 10 {
		t.Fatalf("reconciled counter=%d err=%v", used, err)
	}

	// A new Server instance sharing the same store must see the existing daily
	// usage and reserve only what remains.
	srv2 := newBudgetUnitServer(store)
	st2 := budgetTestState(100, 0)
	req2 := budgetTestRequest(0)
	if perr := srv2.enforceRoleBudgets(context.Background(), st2, id, req2); perr != nil {
		t.Fatalf("replacement server admission: %v", perr)
	}
	if req2.MaxTokens <= 0 {
		t.Fatalf("replacement server left request unbounded: %+v", req2)
	}
	used, err = store.GetCounter(context.Background(), key)
	if err != nil || used != 100 {
		t.Fatalf("replacement reservation counter=%d err=%v", used, err)
	}
}

func TestRoleBudget_MissingUsageRetainsConservativeReservation(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	srv := newBudgetUnitServer(store)
	id := budgetTestIdentity()
	st := budgetTestState(100, 0)
	req := budgetTestRequest(20)
	if perr := srv.enforceRoleBudgets(context.Background(), st, id, req); perr != nil {
		t.Fatal(perr)
	}
	want := st.tokenBudget.reserved
	if perr := srv.reconcileNonStreamingBudget(context.Background(), st, llmclient.Usage{}); perr != nil {
		t.Fatal(perr)
	}
	key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(srv.cfg.RateLimit.HMACSalt, id.Sub))
	got, err := store.GetCounter(context.Background(), key)
	if err != nil || got != want {
		t.Fatalf("counter=%d want=%d err=%v", got, want, err)
	}
}

func TestRoleBudget_RejectsNegativeMaxTokensWithoutTokenLimit(t *testing.T) {
	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
	defer store.Close()
	srv := newBudgetUnitServer(store)
	req := budgetTestRequest(-1)
	perr := srv.enforceRoleBudgets(context.Background(), budgetTestState(0, 0), budgetTestIdentity(), req)
	if perr == nil || perr.status != http.StatusBadRequest || perr.code != "invalid_request" {
		t.Fatalf("negative max_tokens error=%+v, want invalid_request", perr)
	}
}

type expireFailBudgetStore struct {
	sharedstore.Store
}

func (s expireFailBudgetStore) Expire(ctx context.Context, key string, ttl time.Duration) error {
	if strings.HasPrefix(key, "budget:tokens:") {
		return errors.New("expire unavailable")
	}
	return s.Store.Expire(ctx, key, ttl)
}

func TestRoleBudget_ExpireFailureRollsBackAdmission(t *testing.T) {
	for _, maxTokens := range []int{30, 0} {
		t.Run(fmt.Sprintf("max_tokens_%d", maxTokens), func(t *testing.T) {
			store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
			defer store.Close()
			srv := newBudgetUnitServer(expireFailBudgetStore{Store: store})
			id := budgetTestIdentity()
			st := budgetTestState(100, 0)
			req := budgetTestRequest(maxTokens)

			perr := srv.enforceRoleBudgets(context.Background(), st, id, req)
			if perr == nil || perr.code != "internal_error" {
				t.Fatalf("admission error=%+v, want internal_error", perr)
			}
			if st.tokenBudget != nil {
				t.Fatalf("failed admission retained reservation: %+v", st.tokenBudget)
			}
			if maxTokens == 0 && req.MaxTokens != 0 {
				t.Fatalf("failed unbounded admission mutated max_tokens=%d", req.MaxTokens)
			}
			key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(srv.cfg.RateLimit.HMACSalt, id.Sub))
			used, err := store.GetCounter(context.Background(), key)
			if err != nil || used != 0 {
				t.Fatalf("failed admission counter=%d want=0 err=%v", used, err)
			}
		})
	}
}

type cancelAfterIncrementStore struct {
	sharedstore.Store
	cancel context.CancelFunc
	once   sync.Once
}

func (s *cancelAfterIncrementStore) IncrBy(ctx context.Context, key string, n int64) (int64, error) {
	used, err := s.Store.IncrBy(ctx, key, n)
	if err == nil && n > 0 && strings.HasPrefix(key, "budget:tokens:") {
		s.once.Do(s.cancel)
	}
	return used, err
}

func TestRoleBudget_RollbackAndReleaseIgnoreRequestCancellation(t *testing.T) {
	t.Run("denied reservation rollback", func(t *testing.T) {
		store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
		defer store.Close()
		id := budgetTestIdentity()
		base := newBudgetUnitServer(store)
		key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(base.cfg.RateLimit.HMACSalt, id.Sub))
		if _, err := store.IncrBy(context.Background(), key, 90); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		wrapped := &cancelAfterIncrementStore{Store: store, cancel: cancel}
		srv := newBudgetUnitServer(wrapped)
		perr := srv.enforceRoleBudgets(ctx, budgetTestState(100, 0), id, budgetTestRequest(30))
		if perr == nil || perr.code != "token_budget_exceeded" {
			t.Fatalf("admission error=%+v, want token_budget_exceeded", perr)
		}
		used, err := store.GetCounter(context.Background(), key)
		if err != nil || used != 90 {
			t.Fatalf("canceled rollback counter=%d want=90 err=%v", used, err)
		}
	})

	t.Run("pre-upstream release", func(t *testing.T) {
		store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{})
		defer store.Close()
		srv := newBudgetUnitServer(store)
		id := budgetTestIdentity()
		st := budgetTestState(100, 0)
		if perr := srv.enforceRoleBudgets(context.Background(), st, id, budgetTestRequest(30)); perr != nil {
			t.Fatal(perr)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if perr := srv.releaseTokenBudget(ctx, st); perr != nil {
			t.Fatalf("release after cancellation: %v", perr)
		}
		key := budgetTokensKey(budgetTestNow, id.Tenant, hmacSub(srv.cfg.RateLimit.HMACSalt, id.Sub))
		used, err := store.GetCounter(context.Background(), key)
		if err != nil || used != 0 {
			t.Fatalf("canceled release counter=%d want=0 err=%v", used, err)
		}
	})
}

func TestProxy_RoleRequestBudgetReturnsStructured429AndAudit(t *testing.T) {
	var upstreamCalls atomic.Int32
	r := newRig(t, func(w http.ResponseWriter, req *http.Request) {
		upstreamCalls.Add(1)
		upstreamSimpleAllow(w, req)
	})
	hsub := hmacSub(r.srv.cfg.RateLimit.HMACSalt, "smoke-user")
	key := budgetRequestsKey("acme", hsub)
	for range 60 {
		if _, err := r.store.SlidingWindowIncr(context.Background(), key, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	auditStore := enableAuditCapture(t, r)

	resp := r.post("/v1/chat/completions", benignChat(), authHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
	if resp.Header.Get("Retry-After") != "60" {
		t.Fatalf("Retry-After=%q", resp.Header.Get("Retry-After"))
	}
	var envelope ErrorEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error.Code != "request_budget_exceeded" {
		t.Fatalf("error=%+v", envelope.Error)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream called %d times", upstreamCalls.Load())
	}
	record := awaitAuditRecord(t, auditStore)
	if record.Verdict != "block" || record.VerdictSource != "budget" || record.VerdictReasonCode != "request_budget_exceeded" {
		t.Fatalf("audit=%+v", record)
	}
}

func TestProxy_NonStreamingRoleTokenBudgetReconcilesReportedUsage(t *testing.T) {
	r := newRig(t, upstreamSimpleAllow)
	resp := r.post("/v1/chat/completions", benignChat(), authHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
	hsub := hmacSub(r.srv.cfg.RateLimit.HMACSalt, "smoke-user")
	key := budgetTokensKey(r.srv.cfg.NowFn(), "acme", hsub)
	used, err := r.store.GetCounter(context.Background(), key)
	if err != nil || used != 2 {
		t.Fatalf("counter=%d want=2 err=%v", used, err)
	}
}

func TestProxy_RoleTokenBudgetReturnsStructured429AndAudit(t *testing.T) {
	var upstreamCalls atomic.Int32
	r := newRig(t, func(w http.ResponseWriter, req *http.Request) {
		upstreamCalls.Add(1)
		upstreamSimpleAllow(w, req)
	})
	hsub := hmacSub(r.srv.cfg.RateLimit.HMACSalt, "smoke-user")
	key := budgetTokensKey(r.srv.cfg.NowFn(), "acme", hsub)
	if _, err := r.store.IncrBy(context.Background(), key, 9990); err != nil {
		t.Fatal(err)
	}
	auditStore := enableAuditCapture(t, r)
	body := `{"model":"gpt-4o-mini","max_tokens":1,"messages":[{"role":"user","content":"hello"}]}`

	resp := r.post("/v1/chat/completions", body, authHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("token budget response omitted Retry-After")
	}
	var envelope ErrorEnvelope
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error.Code != "token_budget_exceeded" {
		t.Fatalf("error=%+v", envelope.Error)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream called %d times", upstreamCalls.Load())
	}
	used, err := r.store.GetCounter(context.Background(), key)
	if err != nil || used != 9990 {
		t.Fatalf("denied reservation was not rolled back: used=%d err=%v", used, err)
	}
	record := awaitAuditRecord(t, auditStore)
	if record.Verdict != "block" || record.VerdictSource != "budget" || record.VerdictReasonCode != "token_budget_exceeded" {
		t.Fatalf("audit=%+v", record)
	}
}

func TestProxy_StreamingRoleTokenBudgetReconcilesAndForwardsReportedUsage(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, req *http.Request) {
		var upstreamReq llmclient.ChatRequest
		if err := json.NewDecoder(req.Body).Decode(&upstreamReq); err != nil {
			t.Errorf("decode upstream request: %v", err)
		}
		if upstreamReq.StreamOptions == nil || !upstreamReq.StreamOptions.IncludeUsage {
			t.Errorf("upstream stream options=%+v, want include_usage", upstreamReq.StreamOptions)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":\"stop\"}]}\n\n"))
		_, _ = w.Write([]byte("data: {\"id\":\"x\",\"choices\":[],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	})
	req := budgetTestRequest(50)
	req.Stream = true
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resp := r.post("/v1/chat/completions", string(body), authHeaders())
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
	if !strings.Contains(string(raw), `"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}`) {
		t.Fatalf("forwarded stream omitted OpenAI usage chunk: %s", raw)
	}
	hsub := hmacSub(r.srv.cfg.RateLimit.HMACSalt, "smoke-user")
	key := budgetTokensKey(r.srv.cfg.NowFn(), "acme", hsub)
	used, err := r.store.GetCounter(context.Background(), key)
	if err != nil || used != 2 {
		t.Fatalf("stream counter=%d want=2 err=%v", used, err)
	}
}

func TestProxy_StreamingRoleTokenBudgetRetainsReservationWithoutUsage(t *testing.T) {
	r := newRig(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"id\":\"x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":\"stop\"}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	})
	req := budgetTestRequest(50)
	req.Stream = true
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resp := r.post("/v1/chat/completions", string(body), authHeaders())
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	hsub := hmacSub(r.srv.cfg.RateLimit.HMACSalt, "smoke-user")
	key := budgetTokensKey(r.srv.cfg.NowFn(), "acme", hsub)
	used, err := r.store.GetCounter(context.Background(), key)
	want := conservativePromptTokens(req) + 50
	if err != nil || used != want {
		t.Fatalf("stream counter=%d want=%d err=%v", used, want, err)
	}
}

type failingBudgetStore struct {
	sharedstore.Store
	failRPM bool
}

func (s failingBudgetStore) SlidingWindowIncr(ctx context.Context, key string, window time.Duration) (int64, error) {
	if s.failRPM && strings.HasPrefix(key, "budget:rpm:") {
		return 0, errors.New("budget store unavailable")
	}
	return s.Store.SlidingWindowIncr(ctx, key, window)
}

func TestProxy_RoleBudgetStoreErrorFailsClosed(t *testing.T) {
	var upstreamCalls atomic.Int32
	r := newRig(t, func(w http.ResponseWriter, req *http.Request) {
		upstreamCalls.Add(1)
		upstreamSimpleAllow(w, req)
	})
	r.srv.cfg.BudgetStore = failingBudgetStore{Store: r.store, failRPM: true}
	auditStore := enableAuditCapture(t, r)

	resp := r.post("/v1/chat/completions", benignChat(), authHeaders())
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%s", resp.StatusCode, raw)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream called %d times", upstreamCalls.Load())
	}
	record := awaitAuditRecord(t, auditStore)
	if record.Verdict != "error" || record.VerdictSource != "budget" || record.VerdictReasonCode != "budget_store_error" {
		t.Fatalf("audit=%+v", record)
	}
}
