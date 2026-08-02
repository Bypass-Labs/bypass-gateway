package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/enforcement"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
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
	if s.cfg.AuditWriter != nil {
		salt, auditErr := s.loadAuditSalt(ctx, id.Tenant)
		if auditErr != nil {
			if releaseErr := s.releaseTokenBudget(ctx, st); releaseErr != nil {
				writeError(w, releaseErr)
				return
			}
			writeError(w, auditErr)
			return
		}
		st.auditSalt = salt
		defer s.writeAuditRecord(st, id, &req)
	}
	if perr != nil {
		writeError(w, perr)
		return
	}

	// Pick upstream.
	upstream, ok := s.cfg.Upstreams[id.Tenant]
	if !ok {
		if releaseErr := s.releaseTokenBudget(ctx, st); releaseErr != nil {
			writeError(w, releaseErr)
			return
		}
		perr := errUpstreamUnavailable()
		st.markAuditProxyError(perr)
		writeError(w, perr)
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
		perr := errUpstream(err)
		st.markAuditProxyError(perr)
		writeError(w, perr)
		return
	}
	if perr := s.reconcileNonStreamingBudget(ctx, st, resp.Usage); perr != nil {
		writeError(w, perr)
		return
	}

	// Output pipeline.
	if perr := s.runOutputPipeline(ctx, st, resp); perr != nil {
		st.markAuditProxyError(perr)
		writeError(w, perr)
		return
	}

	// Verdict headers for desktop client dashboard.
	st.writeVerdictHeaders(w.Header())

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		s.cfg.Logger.Warn("response encode failed", "err", err)
		st.setAuditOutcome("error", "transport", "response_write_failed")
	}
}

// writeAuditRecord constructs an audit.Record from pipeline state and enqueues
// it in the audit writer. Nil-safe: no-op when the writer is not configured.
func (s *Server) writeAuditRecord(st *pipelineState, id *identity.Identity, req *llmclient.ChatRequest) {
	if s.cfg.AuditWriter == nil {
		return
	}

	idHash := auditFieldHMAC(st.auditSalt, "identity", id.Sub)
	ipHash := auditFieldHMAC(st.auditSalt, "source_ip", id.SourceIP)

	// Record what the client REQUESTED (captured before the allow-filter), not
	// the post-filter subset still in req.Tools. Stripped tools are recorded
	// separately as ToolsStripped.
	toolsReq := st.requestedTools

	role := strings.Join(id.Roles, ",")
	var policyVersion, catalogVersion string
	if st.policyEngine != nil {
		versions := st.policyEngine.Versions()
		policyVersion = versions.PolicyVersion
		catalogVersion = versions.CatalogVersion
	}
	toolsStripped := []string{}
	verdict := st.auditVerdict
	verdictSource := st.auditSource
	reasonCode := st.auditReason
	if st.decision != nil {
		role = st.decision.Role
		policyVersion = st.decision.PolicyVersion
		catalogVersion = st.decision.CatalogVersion
		toolsStripped = st.decision.StrippedTools
		if verdict == "" {
			verdict = st.decision.Verdict.String()
		}
		if verdictSource == "" {
			verdictSource = st.decision.VerdictSource
		}
		if reasonCode == "" && len(st.decision.ReasonCodes) > 0 {
			reasonCode = string(st.decision.ReasonCodes[0])
		}
	}
	if verdict == "" {
		verdict = "error"
	}
	if verdictSource == "" {
		verdictSource = "gateway"
	}
	detectionVerdict := "not_run"
	var detectionRules []string
	if st.det != nil {
		detectionVerdict = st.det.Verdict
		detectionRules = st.det.MatchedRules
	} else if verdictSource == "detection" && verdict == "block" {
		detectionVerdict = "block"
	}

	latency := time.Since(st.startedAt)

	rec := audit.Record{
		ID:                    uuid.New().String(),
		Ts:                    st.startedAt,
		Tenant:                id.Tenant,
		IdentityHMAC:          idHash,
		AuthMethod:            string(id.AuthMethod),
		SourceIPHMAC:          ipHash,
		SessionID:             id.SessionID,
		Role:                  role,
		PolicyVersion:         policyVersion,
		CatalogVersion:        catalogVersion,
		Model:                 req.Model,
		ToolsRequested:        toolsReq,
		ToolsStripped:         toolsStripped,
		DetectionVerdict:      detectionVerdict,
		DetectionRulesMatched: detectionRules,
		Verdict:               verdict,
		VerdictSource:         verdictSource,
		VerdictReasonCode:     reasonCode,
		LatencyMs:             int(latency.Milliseconds()),
	}
	s.cfg.AuditWriter.Write(&rec)
}

// pipelineState is shared between input + output stages.
type pipelineState struct {
	identity  *identity.Identity
	decision  *policy.Decision
	det       *detection.DetectResult
	startedAt time.Time
	requestID string
	// auditSalt is loaded before any audited upstream request. It is scoped to
	// the authenticated tenant and never persisted in the record itself.
	auditSalt []byte
	// requestedTools is the tool set the client asked for, captured BEFORE the
	// allow-filter mutates req.Tools — so the audit records what was requested,
	// not the post-filter subset.
	requestedTools      []string
	auditVerdict        string
	auditSource         string
	auditReason         string
	mode                tenant.Mode
	observed            bool
	observedSource      string
	observedReason      string
	tokenBudget         *tokenBudgetReservation
	policyEngine        *policy.Engine
	contentHandling     string
	redactionCount      int
	redactionCategories []string
}

func (st *pipelineState) setAuditOutcome(verdict, source, reason string) {
	st.auditVerdict = verdict
	st.auditSource = source
	st.auditReason = reason
}

func (st *pipelineState) observe(source, reason string) {
	if !st.observed {
		st.observed = true
		st.observedSource = source
		st.observedReason = reason
	}
	st.setAuditOutcome("would_block", st.observedSource, st.observedReason)
}

func (st *pipelineState) recordDetection(det *detection.DetectResult) {
	if det == nil {
		return
	}
	if st.det == nil || det.Verdict == "block" {
		st.det = det
	}
}

func (st *pipelineState) recordRedaction(summary detection.RedactionSummary) {
	if summary.Count == 0 {
		return
	}
	st.contentHandling = "redacted"
	st.redactionCount += summary.Count
	seen := make(map[string]bool, len(st.redactionCategories)+len(summary.Categories))
	for _, category := range st.redactionCategories {
		seen[category] = true
	}
	for _, category := range summary.Categories {
		if !seen[category] {
			st.redactionCategories = append(st.redactionCategories, category)
			seen[category] = true
		}
	}
	sort.Strings(st.redactionCategories)
}

func (st *pipelineState) writeVerdictHeaders(h http.Header) {
	verdict := "allow"
	if st.decision != nil {
		verdict = st.decision.Verdict.String()
	}
	if st.observed {
		verdict = "would_block"
		h.Set("X-AIFW-Verdict-Source", st.observedSource)
		h.Set("X-AIFW-Reason-Code", st.observedReason)
	} else if st.auditVerdict == "block" || st.auditVerdict == "error" {
		verdict = st.auditVerdict
		h.Set("X-AIFW-Verdict-Source", st.auditSource)
		h.Set("X-AIFW-Reason-Code", st.auditReason)
	}
	h.Set("X-AIFW-Verdict", verdict)
	h.Set("X-AIFW-Mode", string(st.mode))
	if st.det != nil {
		h.Set("X-AIFW-Detection", st.det.Verdict)
		if len(st.det.MatchedRules) > 0 {
			h.Set("X-AIFW-Matched-Rules", strings.Join(st.det.MatchedRules, ","))
		}
	}
	if st.contentHandling != "" {
		h.Set("X-AIFW-Content-Handling", st.contentHandling)
		h.Set("X-AIFW-Redaction-Count", strconv.Itoa(st.redactionCount))
		if len(st.redactionCategories) > 0 {
			h.Set("X-AIFW-Redaction-Categories", strings.Join(st.redactionCategories, ","))
		}
	}
	h.Set("X-AIFW-Request-Id", st.requestID)
}

func detectionHasPII(det *detection.DetectResult) bool {
	if det == nil {
		return false
	}
	for _, ruleID := range det.MatchedRules {
		if strings.HasPrefix(ruleID, "R-EN-PII-") {
			return true
		}
	}
	return false
}

func detectionOnlyHasPII(det *detection.DetectResult) bool {
	if det == nil || len(det.MatchedRules) == 0 {
		return false
	}
	for _, ruleID := range det.MatchedRules {
		if !strings.HasPrefix(ruleID, "R-EN-PII-") {
			return false
		}
	}
	return true
}

func redactChatRequest(req *llmclient.ChatRequest) detection.RedactionSummary {
	var total detection.RedactionSummary
	if req == nil {
		return total
	}
	for i := range req.Messages {
		redacted, summary := detection.RedactText(req.Messages[i].Content)
		if summary.Count == 0 {
			continue
		}
		req.Messages[i].Content = redacted
		total = mergeRedactionSummaries(total, summary)
	}
	return total
}

func mergeRedactionSummaries(left, right detection.RedactionSummary) detection.RedactionSummary {
	left.Count += right.Count
	seen := make(map[string]bool, len(left.Categories)+len(right.Categories))
	for _, category := range left.Categories {
		seen[category] = true
	}
	for _, category := range right.Categories {
		if !seen[category] {
			left.Categories = append(left.Categories, category)
			seen[category] = true
		}
	}
	sort.Strings(left.Categories)
	return left
}

func (st *pipelineState) markAuditProxyError(perr *proxyError) {
	if perr == nil {
		return
	}
	switch perr.code {
	case "content_blocked":
		st.setAuditOutcome("block", "detection", perr.code)
	case "policy_denied", "tool_call_denied":
		st.setAuditOutcome("block", "policy", perr.code)
	case "rate_limit_exceeded":
		st.setAuditOutcome("block", "rate_limit", perr.code)
	case "request_budget_exceeded", "token_budget_exceeded":
		st.setAuditOutcome("block", "budget", perr.code)
	case "upstream_error", "upstream_timeout", "stream_aborted":
		st.setAuditOutcome("error", "upstream", perr.code)
	default:
		st.setAuditOutcome("error", "gateway", perr.code)
	}
}

// runInputPipeline runs TRD §5.1 steps 5–8 against the parsed request.
func (s *Server) runInputPipeline(ctx context.Context, id *identity.Identity, req *llmclient.ChatRequest) (*pipelineState, *proxyError) {
	requestedTools := make([]string, 0, len(req.Tools))
	for _, tool := range req.Tools {
		requestedTools = append(requestedTools, tool.Function.Name)
	}
	st := &pipelineState{
		identity:       id,
		startedAt:      s.cfg.NowFn(),
		requestID:      RequestIDFromContext(ctx),
		requestedTools: requestedTools,
		auditVerdict:   "allow",
		auditSource:    "policy",
	}
	pe := s.policySnapshot(id.Tenant)
	st.policyEngine = pe
	if pe == nil {
		st.setAuditOutcome("error", "policy", "policy_unavailable")
		return st, errInternal(errors.New("policy unavailable for tenant"))
	}
	versions := pe.Versions()
	modeDecision, err := pe.Evaluate(ctx, id, &policy.Request{
		Identity:  id,
		RoleNames: id.Roles,
	})
	if err != nil {
		st.setAuditOutcome("error", "policy", "policy_error")
		return st, errInternal(err)
	}
	st.decision = modeDecision
	st.mode = modeDecision.Mode
	if modeDecision.Verdict == policy.VerdictBlock {
		st.setAuditOutcome("block", modeDecision.VerdictSource, firstDecisionReason(modeDecision))
		return st, errPolicyDenied()
	}
	for i := range req.Messages {
		message := &req.Messages[i]
		if message.Role != "tool" || message.Content == "" {
			continue
		}
		result, err := s.cfg.Sanitizer.Sanitize(ctx, detection.SanitizeInput{
			Tenant:         id.Tenant,
			RoleID:         strings.Join(id.Roles, ","),
			PolicyVersion:  versions.PolicyVersion,
			CatalogVersion: versions.CatalogVersion,
			Sub:            id.Sub,
			SessionID:      id.SessionID,
			ToolName:       message.Name,
			Result:         []byte(message.Content),
		})
		if err != nil {
			st.setAuditOutcome("error", "detection", "tool_result_sanitize_error")
			return st, errInternal(err)
		}
		if result != nil && result.Blocked {
			st.recordDetection(&detection.DetectResult{Verdict: "block", ReasonCode: result.ReasonCode, MatchedRules: result.Matched})
			if enforcement.Adapt(st.mode, true) == enforcement.Deny {
				st.setAuditOutcome("block", "detection", result.ReasonCode)
				return st, errContentBlocked()
			}
			st.observe("detection", result.ReasonCode)
			continue
		}
		message.Content = string(result.Wrapped)
	}

	text := canonicalizeMessages(req.Messages)
	det, err := s.cfg.Detector.Detect(ctx, detection.DetectInput{
		Tenant:         id.Tenant,
		PolicyVersion:  versions.PolicyVersion,
		CatalogVersion: versions.CatalogVersion,
		Text:           text,
		Sub:            id.Sub,
		SessionID:      id.SessionID,
	})
	if err != nil {
		st.setAuditOutcome("error", "detection", "detection_error")
		return st, errInternal(err)
	}
	st.recordDetection(det)
	piiMatched := detectionHasPII(det)
	piiOnly := detectionOnlyHasPII(det)
	if piiMatched {
		switch modeDecision.PIIPolicy {
		case tenant.PIIRedact:
			summary := redactChatRequest(req)
			if summary.Count == 0 {
				// A governed detector reported PII, but no supported value could
				// be safely transformed. Never forward it unchanged.
				st.setAuditOutcome("block", "detection", string(policy.ReasonPIIBlocked))
				return st, errContentBlocked()
			}
			st.recordRedaction(summary)
		case tenant.PIILog:
			st.observe("detection", string(policy.ReasonPIILogged))
		case tenant.PIIBlock:
			if enforcement.Adapt(st.mode, true) == enforcement.Deny {
				st.setAuditOutcome("block", "detection", string(policy.ReasonPIIBlocked))
				return st, errContentBlocked()
			}
			st.observe("detection", string(policy.ReasonPIIBlocked))
		}
	}
	if det.Verdict == "block" && !(piiOnly && modeDecision.PIIPolicy == tenant.PIIRedact) &&
		!(piiOnly && (modeDecision.PIIPolicy == tenant.PIILog || modeDecision.PIIPolicy == tenant.PIIBlock)) {
		if enforcement.Adapt(st.mode, true) == enforcement.Deny {
			st.setAuditOutcome("block", "detection", det.ReasonCode)
			return st, errContentBlocked()
		}
		st.observe("detection", det.ReasonCode)
	}
	toolRefs := make([]policy.ToolRef, 0, len(req.Tools))
	for _, t := range req.Tools {
		toolRefs = append(toolRefs, policy.ToolRef{Name: t.Function.Name})
	}
	decision, err := pe.Evaluate(ctx, id, &policy.Request{
		Identity:  id,
		RoleNames: id.Roles,
		Model:     req.Model,
		Tools:     toolRefs,
	})
	if err != nil {
		st.setAuditOutcome("error", "policy", "policy_error")
		return st, errInternal(err)
	}
	st.decision = decision
	st.mode = decision.Mode
	if !st.observed {
		st.auditSource = decision.VerdictSource
		if len(decision.ReasonCodes) > 0 {
			st.auditReason = string(decision.ReasonCodes[0])
		}
	}
	if decision.Verdict == policy.VerdictBlock {
		if enforcement.Adapt(st.mode, true) == enforcement.Deny {
			st.auditVerdict = "block"
			return st, errPolicyDenied()
		}
		st.observe(decision.VerdictSource, firstDecisionReason(decision))
		return st, s.enforceRoleBudgets(ctx, st, id, req)
	}
	// Filter tools by allowed set.
	if len(req.Tools) > 0 {
		if len(decision.StrippedTools) > 0 && enforcement.Adapt(st.mode, true) == enforcement.Observe {
			st.observe(decision.VerdictSource, firstDecisionReason(decision))
			return st, s.enforceRoleBudgets(ctx, st, id, req)
		}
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
	return st, s.enforceRoleBudgets(ctx, st, id, req)
}

func firstDecisionReason(decision *policy.Decision) string {
	if decision == nil || len(decision.ReasonCodes) == 0 {
		return "policy_denied"
	}
	return string(decision.ReasonCodes[0])
}

// runOutputPipeline runs TRD §5.2 stages 1–4.
func (s *Server) runOutputPipeline(ctx context.Context, st *pipelineState, resp *llmclient.ChatResponse) *proxyError {
	if st == nil || st.policyEngine == nil {
		return errInternal(errors.New("request policy snapshot unavailable"))
	}
	pe := st.policyEngine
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
				authDec, err := pe.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
					Identity:  st.identity,
					RoleNames: st.decision.Roles,
					Tool:      tc.Function.Name,
					Args:      argsMap,
				})
				if err != nil {
					return errInternal(err)
				}
				if authDec.Verdict == policy.VerdictBlock {
					reason := "tool_call_denied"
					if len(authDec.ReasonCodes) > 0 {
						reason = string(authDec.ReasonCodes[0])
					}
					if enforcement.Adapt(st.mode, true) == enforcement.Observe {
						st.observe(authDec.VerdictSource, reason)
						authedCalls = append(authedCalls, tc)
						continue
					}
					st.decision.StrippedTools = append(st.decision.StrippedTools, tc.Function.Name)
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
			st.recordDetection(det)
			piiMatched := detectionHasPII(det)
			piiOnly := detectionOnlyHasPII(det)
			if piiMatched {
				switch st.decision.PIIPolicy {
				case tenant.PIIRedact:
					redacted, summary := detection.RedactText(choice.Message.Content)
					if summary.Count == 0 {
						return errContentBlocked()
					}
					choice.Message.Content = redacted
					st.recordRedaction(summary)
				case tenant.PIILog:
					st.observe("detection", string(policy.ReasonPIILogged))
				case tenant.PIIBlock:
					if enforcement.Adapt(st.mode, true) == enforcement.Deny {
						return errContentBlocked()
					}
					st.observe("detection", string(policy.ReasonPIIBlocked))
				}
			}
			if det.Verdict == "block" && !piiOnly {
				if enforcement.Adapt(st.mode, true) == enforcement.Deny {
					return errContentBlocked()
				}
				st.observe("detection", det.ReasonCode)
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
