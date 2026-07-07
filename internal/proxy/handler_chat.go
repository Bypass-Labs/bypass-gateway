package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tools/scopetoken"
	"github.com/google/uuid"
)

// handleChat is /v1/chat/completions.
func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, errInvalidRequest(nil))
		return
	}
	s.inflight.Add(1)
	defer s.inflight.Done()

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.Limits.MaxRequestBytes)

	// Pre-auth source-IP rate limit.
	ctx := r.Context()
	ip := stripPort(r.RemoteAddr)
	if ok, _, err := rateTake(ctx, s.cfg.Store, "rl:ip:"+ip+":1s", time.Second, s.cfg.RateLimit.PerIPRPS); err != nil {
		writeError(w, errInternal(err))
		return
	} else if !ok {
		writeError(w, errRateLimited())
		return
	}

	// Identity resolution.
	id, err := s.cfg.Resolver.Resolve(ctx, r)
	if err != nil {
		if errors.Is(err, identity.ErrNoCredentials) {
			writeError(w, errAuthMissing())
			return
		}
		writeError(w, errAuthInvalid(err))
		return
	}
	ctx = WithIdentity(ctx, id)
	ctx = withTenantID(ctx, id.Tenant)

	// Pre-auth tenant rate limit.
	if ok, _, err := rateTake(ctx, s.cfg.Store, "rl:t:"+id.Tenant+":1s", time.Second, s.cfg.RateLimit.PerTenantRPS); err != nil {
		writeError(w, errInternal(err))
		return
	} else if !ok {
		writeError(w, errRateLimited())
		return
	}
	// Post-auth per-(tenant,hmac(sub)) RPS.
	hsub := hmacSub(s.cfg.RateLimit.HMACSalt, id.Sub)
	if ok, _, err := rateTake(ctx, s.cfg.Store, "rl:ts:"+id.Tenant+":"+hsub+":1s", time.Second, s.cfg.RateLimit.PerUserRPS); err != nil {
		writeError(w, errInternal(err))
		return
	} else if !ok {
		writeError(w, errRateLimited())
		return
	}
	if ok, _, err := rateTake(ctx, s.cfg.Store, "rl:ts:"+id.Tenant+":"+hsub+":60s", time.Minute, s.cfg.RateLimit.PerUserPerMinute); err != nil {
		writeError(w, errInternal(err))
		return
	} else if !ok {
		writeError(w, errRateLimited())
		return
	}

	// Body decode.
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, errTooLarge())
			return
		}
		writeError(w, errInvalidRequest(err))
		return
	}
	var req llmclient.ChatRequest
	if err := json.Unmarshal(bodyBytes, &req); err != nil {
		writeError(w, errInvalidRequest(err))
		return
	}
	if len(req.Messages) > s.cfg.Limits.MaxMessages {
		writeError(w, errTooManyMessages())
		return
	}
	for _, m := range req.Messages {
		if len(m.Content) > s.cfg.Limits.MaxMessageContentBytes {
			writeError(w, errTooLarge())
			return
		}
	}

	// Run input pipeline.
	st, perr := s.runInputPipeline(ctx, id, &req)
	if perr != nil {
		writeError(w, perr)
		return
	}

	// Pick upstream.
	upstream, ok := s.cfg.Upstreams[id.Tenant]
	if !ok {
		writeError(w, errUpstreamUnavailable())
		return
	}

	if req.Stream {
		s.serveStreaming(w, r, st, upstream, &req)
		return
	}

	resp, err := upstream.ChatCompletions(ctx, &req)
	if err != nil {
		s.cfg.Logger.LogAttrs(ctx, slog.LevelWarn, "upstream_error",
			slog.String("component", "proxy"),
			slog.String("request_id", RequestIDFromContext(ctx)),
			slog.String("err", err.Error()))
		writeError(w, errUpstream(err))
		return
	}

	// Output pipeline.
	if perr := s.runOutputPipeline(ctx, st, resp); perr != nil {
		writeError(w, perr)
		return
	}

	// Verdict headers for desktop client dashboard.
	w.Header().Set("X-AIFW-Verdict", st.decision.Verdict.String())
	w.Header().Set("X-AIFW-Detection", st.det.Verdict)
	if len(st.det.MatchedRules) > 0 {
		w.Header().Set("X-AIFW-Matched-Rules", strings.Join(st.det.MatchedRules, ","))
	}
	w.Header().Set("X-AIFW-Request-Id", st.requestID)

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.cfg.Logger.Warn("response encode failed", "err", err)
	}

	// Audit record — fire-and-forget via the async writer.
	s.writeAuditRecord(st, id, &req)
}

// writeAuditRecord constructs an audit.Record from pipeline state and enqueues
// it in the audit writer. Nil-safe: no-op when the writer is not configured.
func (s *Server) writeAuditRecord(st *pipelineState, id *identity.Identity, req *llmclient.ChatRequest) {
	if s.cfg.AuditWriter == nil {
		return
	}

	// Temporary identity hash: SHA-256(sub + tenant).
	idHash := sha256.Sum256([]byte(id.Sub + id.Tenant))
	ipHash := sha256.Sum256([]byte(id.SourceIP + id.Tenant))

	// Record what the client REQUESTED (captured before the allow-filter), not
	// the post-filter subset still in req.Tools. Stripped tools are recorded
	// separately as ToolsStripped.
	toolsReq := st.requestedTools

	var reasonCode string
	if len(st.decision.ReasonCodes) > 0 {
		reasonCode = string(st.decision.ReasonCodes[0])
	}

	latency := time.Since(st.startedAt)

	rec := audit.Record{
		ID:                    uuid.New().String(),
		Ts:                    st.startedAt,
		Tenant:                id.Tenant,
		IdentityHMAC:          idHash[:],
		AuthMethod:            string(id.AuthMethod),
		SourceIPHMAC:          ipHash[:],
		SessionID:             id.SessionID,
		Role:                  st.decision.Role,
		PolicyVersion:         st.decision.PolicyVersion,
		CatalogVersion:        st.decision.CatalogVersion,
		Model:                 req.Model,
		ToolsRequested:        toolsReq,
		ToolsStripped:         st.decision.StrippedTools,
		DetectionVerdict:      st.det.Verdict,
		DetectionRulesMatched: st.det.MatchedRules,
		Verdict:               st.decision.Verdict.String(),
		VerdictSource:         st.decision.VerdictSource,
		VerdictReasonCode:     reasonCode,
		LatencyMs:             int(latency.Milliseconds()),
	}
	s.cfg.AuditWriter.Write(&rec)

	if s.cfg.AuditFeed != nil {
		s.cfg.AuditFeed.Notify(rec)
	}
}

// pipelineState is shared between input + output stages.
type pipelineState struct {
	identity  *identity.Identity
	decision  *policy.Decision
	det       *detection.DetectResult
	startedAt time.Time
	requestID string
	// requestedTools is the tool set the client asked for, captured BEFORE the
	// allow-filter mutates req.Tools — so the audit records what was requested,
	// not the post-filter subset.
	requestedTools []string
}

// runInputPipeline runs TRD §5.1 steps 5–8 against the parsed request.
func (s *Server) runInputPipeline(ctx context.Context, id *identity.Identity, req *llmclient.ChatRequest) (*pipelineState, *proxyError) {
	text := canonicalizeMessages(req.Messages)
	det, err := s.cfg.Detector.Detect(ctx, detection.DetectInput{
		Tenant:         id.Tenant,
		PolicyVersion:  s.cfg.Policy.Versions().PolicyVersion,
		CatalogVersion: s.cfg.Policy.Versions().CatalogVersion,
		Text:           text,
		Sub:            id.Sub,
		SessionID:      id.SessionID,
	})
	if err != nil {
		return nil, errInternal(err)
	}
	if det.Verdict == "block" {
		return nil, errContentBlocked()
	}
	toolRefs := make([]policy.ToolRef, 0, len(req.Tools))
	requestedTools := make([]string, 0, len(req.Tools))
	for _, t := range req.Tools {
		toolRefs = append(toolRefs, policy.ToolRef{Name: t.Function.Name})
		requestedTools = append(requestedTools, t.Function.Name) // captured before the allow-filter below
	}
	decision, err := s.cfg.Policy.Evaluate(ctx, id, &policy.Request{
		Identity:  id,
		RoleNames: id.Roles,
		Model:     req.Model,
		Tools:     toolRefs,
	})
	if err != nil {
		return nil, errInternal(err)
	}
	if decision.Verdict == policy.VerdictBlock {
		return nil, errPolicyDenied()
	}
	// Filter tools by allowed set.
	if len(req.Tools) > 0 {
		allowed := make(map[string]struct{}, len(decision.AllowedTools))
		for _, n := range decision.AllowedTools {
			allowed[n] = struct{}{}
		}
		filtered := req.Tools[:0]
		for _, t := range req.Tools {
			if _, ok := allowed[t.Function.Name]; ok {
				filtered = append(filtered, t)
			}
		}
		req.Tools = filtered
	}
	return &pipelineState{
		identity:       id,
		decision:       decision,
		det:            det,
		startedAt:      s.cfg.NowFn(),
		requestID:      RequestIDFromContext(ctx),
		requestedTools: requestedTools,
	}, nil
}

// runOutputPipeline runs TRD §5.2 stages 1–4.
func (s *Server) runOutputPipeline(ctx context.Context, st *pipelineState, resp *llmclient.ChatResponse) *proxyError {
	for ci := range resp.Choices {
		choice := &resp.Choices[ci]
		// Tool-call authorization.
		if len(choice.Message.ToolCalls) > 0 {
			authedCalls := choice.Message.ToolCalls[:0]
			for tci := range choice.Message.ToolCalls {
				tc := choice.Message.ToolCalls[tci]
				argsMap, err := parseToolCallArgs(tc.Function.Arguments)
				if err != nil {
					return errUpstream(err)
				}
				authDec, err := s.cfg.Policy.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
					Identity:  st.identity,
					RoleNames: st.decision.Roles,
					Tool:      tc.Function.Name,
					Args:      argsMap,
				})
				if err != nil {
					return errInternal(err)
				}
				if authDec.Verdict == policy.VerdictBlock {
					// Strip the call (block mode).
					continue
				}
				if err := s.mintAndStage(ctx, st, &tc, argsMap, authDec); err != nil {
					return errInternal(err)
				}
				authedCalls = append(authedCalls, tc)
			}
			choice.Message.ToolCalls = authedCalls
		}
		// Detection on assistant content.
		if c := choice.Message.Content; c != "" {
			det, err := s.cfg.Detector.Detect(ctx, detection.DetectInput{
				Tenant:         st.identity.Tenant,
				PolicyVersion:  st.decision.PolicyVersion,
				CatalogVersion: st.decision.CatalogVersion,
				Text:           c,
				Sub:            st.identity.Sub,
				SessionID:      st.identity.SessionID,
			})
			if err != nil {
				return errInternal(err)
			}
			if det.Verdict == "block" {
				return errContentBlocked()
			}
		}
	}
	return nil
}

// mintAndStage mints a scope token, records jti, and stages JWS in mailbox.
// The JWS is NEVER returned to the client.
func (s *Server) mintAndStage(ctx context.Context, st *pipelineState, tc *llmclient.ToolCall, argsMap map[string]string, authDec *policy.ToolAuthDecision) error {
	issuer, ok := s.cfg.Issuers[st.identity.Tenant]
	if !ok {
		return fmt.Errorf("no scope-token issuer for tenant %s", st.identity.Tenant)
	}
	uri := s.toolURI(tc.Function.Name)
	jws, jti, err := issuer.Mint(ctx, scopetoken.MintInput{
		Identity:        st.identity,
		ToolName:        tc.Function.Name,
		ToolURI:         uri,
		Method:          "POST",
		Args:            argsMap,
		Scopes:          authDec.MatchedScopes,
		PolicyVersion:   authDec.PolicyVersion,
		ParentRequestID: st.requestID,
	})
	if err != nil {
		// ErrEmptyScopes means policy gave us nothing → treat as denied.
		if errors.Is(err, scopetoken.ErrEmptyScopes) {
			return nil
		}
		return err
	}
	key := scopetoken.MailboxKey(st.identity.Tenant, st.requestID, tc.ID)
	if err := scopetoken.Stage(ctx, s.cfg.Store, key, jws, scopetoken.HardCapTTL+5*time.Second); err != nil {
		return err
	}
	// Forensic log: NEVER include the jws bytes.
	s.cfg.Logger.LogAttrs(ctx, slog.LevelInfo, "scope_token_minted",
		slog.String("event", "scopetoken.minted"),
		slog.String("component", "proxy"),
		slog.String("tool", tc.Function.Name),
		slog.String("kid", issuer.CurrentKid()),
		slog.String("jti_prefix", jti[:8]),
		slog.Int("scopes_count", len(authDec.MatchedScopes)),
	)
	return nil
}

// toolURI returns the canonical aud/htu for a tool.
func (s *Server) toolURI(name string) string {
	if s.cfg.Catalog != nil {
		if t, ok := s.cfg.Catalog.ToolByName(name); ok && t.Source != "" {
			return t.Source
		}
	}
	return "aifw://tool/" + name
}

// canonicalizeMessages joins messages into a role-tagged single text blob
// suitable for the detector.
func canonicalizeMessages(msgs []llmclient.Message) string {
	var sb strings.Builder
	for i, m := range msgs {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString(m.Role)
		sb.WriteString(": ")
		sb.WriteString(m.Content)
	}
	return sb.String()
}

// parseToolCallArgs decodes the JSON-encoded arguments of a tool_call into
// the flat map[string]string the policy engine expects.
func parseToolCallArgs(raw string) (map[string]string, error) {
	if raw == "" {
		return map[string]string{}, nil
	}
	var generic map[string]any
	if err := json.Unmarshal([]byte(raw), &generic); err != nil {
		return nil, fmt.Errorf("tool_call args decode: %w", err)
	}
	out := make(map[string]string, len(generic))
	for k, v := range generic {
		switch x := v.(type) {
		case string:
			out[k] = x
		case float64:
			out[k] = fmt.Sprintf("%v", x)
		case bool:
			out[k] = fmt.Sprintf("%v", x)
		default:
			b, _ := json.Marshal(v)
			out[k] = string(b)
		}
	}
	return out, nil
}

// stripPort strips ":port" from a host:port. Defensive copy of identity helper.
func stripPort(remote string) string {
	if i := strings.LastIndex(remote, ":"); i > 0 {
		return remote[:i]
	}
	return remote
}
