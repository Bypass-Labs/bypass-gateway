package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/enforcement"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/tenant"
)

// serveStreaming runs the SSE pump for a streaming chat request.
//
// All assistant content and tool-call deltas are quarantined until the
// upstream stream completes. The complete assistant text is then inspected
// before any bytes are released to the client or any scope token is staged.
func (s *Server) serveStreaming(w http.ResponseWriter, r *http.Request, st *pipelineState, upstream *llmclient.Client, req *llmclient.ChatRequest) {
	ctx := r.Context()
	streamOptions := llmclient.StreamOptions{IncludeUsage: true}
	if req.StreamOptions != nil {
		streamOptions = *req.StreamOptions
		streamOptions.IncludeUsage = true
	}
	req.StreamOptions = &streamOptions
	stream, err := upstream.StreamChatCompletions(ctx, req)
	if err != nil {
		perr := errUpstream(err)
		st.markAuditProxyError(perr)
		writeError(w, perr)
		return
	}
	defer stream.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, _ := w.(http.Flusher)

	deadline := time.Now().Add(s.cfg.Limits.StreamWallClock)
	streamCtx, streamCancel := context.WithDeadline(ctx, deadline)
	defer streamCancel()
	idleDeadline := time.Now().Add(s.cfg.Limits.StreamIdleTimeout)

	toolBuf := llmclient.NewToolCallBuffer()
	quarantine := newStreamQuarantine(s.cfg.Limits.MaxStreamBytes)
	var bytesReceived int64
	var reportedUsage llmclient.Usage
	var reportedTokens int64

	emitErr := func(perr *proxyError) {
		st.markAuditProxyError(perr)
		st.writeVerdictHeaders(w.Header())
		ev, _ := json.Marshal(map[string]any{
			"error": map[string]any{"code": perr.code, "message": perr.message},
		})
		_, _ = w.Write([]byte("data: " + string(ev) + "\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}

	for {
		now := time.Now()
		if now.After(deadline) {
			emitErr(errStreamAborted(context.DeadlineExceeded))
			return
		}
		if now.After(idleDeadline) {
			emitErr(errStreamAborted(context.DeadlineExceeded))
			return
		}
		// Drive recv on a child ctx with the smaller of (idle, wall) remaining.
		remIdle := idleDeadline.Sub(now)
		remWall := deadline.Sub(now)
		rem := remIdle
		if remWall < rem {
			rem = remWall
		}
		recvCtx, cancel := context.WithTimeout(streamCtx, rem)
		chunk, recvErr := recvWithCtx(recvCtx, stream)
		cancel()
		if errors.Is(recvErr, io.EOF) {
			if perr := s.reconcileNonStreamingBudget(streamCtx, st, reportedUsage); perr != nil {
				emitErr(perr)
				return
			}
			if perr := quarantine.captureRemainingToolCalls(toolBuf); perr != nil {
				emitErr(perr)
				return
			}
			if perr := s.inspectStreamContent(streamCtx, st, quarantine); perr != nil {
				if errors.Is(perr, context.DeadlineExceeded) {
					perr = errStreamAborted(perr)
				}
				emitErr(perr)
				return
			}
			frames, perr := s.materializeStream(streamCtx, st, quarantine)
			if perr != nil {
				if errors.Is(perr, context.DeadlineExceeded) {
					perr = errStreamAborted(perr)
				}
				emitErr(perr)
				return
			}
			if err := streamCtx.Err(); err != nil {
				emitErr(errStreamAborted(err))
				return
			}
			st.writeVerdictHeaders(w.Header())
			w.WriteHeader(http.StatusOK)
			for _, frame := range frames {
				if _, err := w.Write(frame); err != nil {
					st.setAuditOutcome("error", "transport", "client_disconnected")
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if _, err := w.Write([]byte("data: [DONE]\n\n")); err != nil {
				st.setAuditOutcome("error", "transport", "client_disconnected")
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		if recvErr != nil {
			if errors.Is(recvErr, context.DeadlineExceeded) {
				emitErr(errStreamAborted(recvErr))
				return
			}
			emitErr(errUpstream(recvErr))
			return
		}
		idleDeadline = time.Now().Add(s.cfg.Limits.StreamIdleTimeout)
		if chunk.Usage != nil {
			actual, reported, usageErr := reportedTokenUsage(*chunk.Usage)
			if usageErr != nil {
				emitErr(errUpstream(usageErr))
				return
			}
			if reported && actual >= reportedTokens {
				reportedTokens = actual
				reportedUsage = *chunk.Usage
			}
			// OpenAI terminal usage chunks carry an empty choices array. Normalize
			// providers that omit it so forwarding remains schema-compatible.
			if chunk.Choices == nil {
				chunk.Choices = []llmclient.ChunkChoice{}
			}
		}
		chunkJSON, err := json.Marshal(chunk)
		if err != nil {
			emitErr(errUpstream(err))
			return
		}
		bytesReceived += int64(len(chunkJSON) + len("data: \n\n"))
		if bytesReceived > s.cfg.Limits.MaxStreamBytes {
			emitErr(errStreamAborted(nil))
			return
		}

		// Buffer tool_call deltas and reconstruct content by choice. Nothing is
		// emitted until the complete response has passed output detection.
		hasToolCallDelta := false
		hasContent := false
		for _, c := range chunk.Choices {
			if c.Index < 0 || c.Index > 65535 {
				emitErr(errUpstream(errors.New("choice index out of bounds")))
				return
			}
			if len(c.Delta.ToolCalls) > 0 {
				hasToolCallDelta = true
				if err := toolBuf.Apply(c); err != nil {
					emitErr(errUpstream(err))
					return
				}
			}
			if c.Delta.Content != "" {
				hasContent = true
				if perr := quarantine.appendContent(c.Index, c.Delta.Content); perr != nil {
					emitErr(perr)
					return
				}
			}
			if c.FinishReason == "tool_calls" {
				if perr := quarantine.captureToolCalls(toolBuf, c.Index); perr != nil {
					emitErr(perr)
					return
				}
			}
		}
		if hasContent || (chunk.Choices != nil && !hasToolCallDelta) {
			// Forward content/finish chunks. If the chunk also carries tool_call
			// deltas (mixed chunk), strip them from each choice's delta before
			// forwarding so that tool_call content only ever reaches the client
			// via the quarantined coalesced authorization path (invariant).
			toForward := chunk
			if hasToolCallDelta && hasContent {
				sanitized := make([]llmclient.ChunkChoice, len(chunk.Choices))
				for i, c := range chunk.Choices {
					sanitized[i] = c
					sanitized[i].Delta.ToolCalls = nil
				}
				toForward = &llmclient.ChatChunk{
					ID:      chunk.ID,
					Object:  chunk.Object,
					Created: chunk.Created,
					Model:   chunk.Model,
					Choices: sanitized,
				}
			}
			if perr := quarantine.appendChunk(toForward); perr != nil {
				emitErr(perr)
				return
			}
		}
	}
}

type streamQuarantineItem struct {
	frame []byte
	tools *pendingToolCalls
}

type pendingToolCalls struct {
	choiceIndex int
	calls       []llmclient.ToolCall
}

// streamQuarantine bounds every in-memory representation by MaxStreamBytes.
// Content is retained separately from frames so split-token attacks can be
// inspected as one logical assistant response per choice.
type streamQuarantine struct {
	items           []streamQuarantineItem
	content         map[int]*strings.Builder
	redactedContent map[int]string
	contentBytes    int64
	frameBytes      int64
	maxBytes        int64
}

func newStreamQuarantine(maxBytes int64) *streamQuarantine {
	return &streamQuarantine{
		content:         make(map[int]*strings.Builder),
		redactedContent: make(map[int]string),
		maxBytes:        maxBytes,
	}
}

func (q *streamQuarantine) appendContent(choiceIndex int, content string) *proxyError {
	q.contentBytes += int64(len(content))
	if q.contentBytes > q.maxBytes {
		return errStreamAborted(nil)
	}
	b := q.content[choiceIndex]
	if b == nil {
		b = &strings.Builder{}
		q.content[choiceIndex] = b
	}
	b.WriteString(content)
	return nil
}

func (q *streamQuarantine) appendChunk(chunk *llmclient.ChatChunk) *proxyError {
	b, err := json.Marshal(chunk)
	if err != nil {
		return errUpstream(err)
	}
	frame := []byte("data: " + string(b) + "\n\n")
	q.frameBytes += int64(len(frame))
	if q.frameBytes > q.maxBytes {
		return errStreamAborted(nil)
	}
	q.items = append(q.items, streamQuarantineItem{frame: frame})
	return nil
}

func (q *streamQuarantine) captureToolCalls(buf *llmclient.ToolCallBuffer, choiceIndex int) *proxyError {
	calls, err := buf.Finalize(choiceIndex)
	if err != nil {
		return errUpstream(err)
	}
	buf.Consume(choiceIndex)
	if len(calls) > 0 {
		q.items = append(q.items, streamQuarantineItem{tools: &pendingToolCalls{
			choiceIndex: choiceIndex,
			calls:       calls,
		}})
	}
	return nil
}

func (q *streamQuarantine) captureRemainingToolCalls(buf *llmclient.ToolCallBuffer) *proxyError {
	for _, choiceIndex := range buf.ChoiceIndices() {
		if perr := q.captureToolCalls(buf, choiceIndex); perr != nil {
			return perr
		}
	}
	return nil
}

func (s *Server) inspectStreamContent(ctx context.Context, st *pipelineState, q *streamQuarantine) *proxyError {
	choiceIndices := make([]int, 0, len(q.content))
	for choiceIndex := range q.content {
		choiceIndices = append(choiceIndices, choiceIndex)
	}
	sort.Ints(choiceIndices)
	for _, choiceIndex := range choiceIndices {
		content := q.content[choiceIndex].String()
		if content == "" {
			continue
		}
		det, err := s.cfg.Detector.Detect(ctx, detection.DetectInput{
			Tenant:         st.identity.Tenant,
			RoleID:         strings.Join(st.decision.Roles, ","),
			PolicyVersion:  st.decision.PolicyVersion,
			CatalogVersion: st.decision.CatalogVersion,
			Text:           content,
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
				redacted, summary := detection.RedactText(content)
				if summary.Count == 0 {
					return errContentBlocked()
				}
				q.redactedContent[choiceIndex] = redacted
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
	return nil
}

// materializeStream authorizes quarantined tool calls and renders their
// coalesced SSE frames only after assistant content has passed inspection.
func (s *Server) materializeStream(ctx context.Context, st *pipelineState, q *streamQuarantine) ([][]byte, *proxyError) {
	if st == nil || st.policyEngine == nil {
		return nil, errInternal(errors.New("request policy snapshot unavailable"))
	}
	pe := st.policyEngine
	frames := make([][]byte, 0, len(q.items))
	redactedEmitted := make(map[int]bool, len(q.redactedContent))
	var bytesOut int64
	appendFrame := func(frame []byte) *proxyError {
		bytesOut += int64(len(frame))
		if bytesOut > q.maxBytes {
			return errStreamAborted(nil)
		}
		frames = append(frames, frame)
		return nil
	}

	for _, item := range q.items {
		if item.tools == nil {
			frame, err := rewriteRedactedStreamFrame(item.frame, q.redactedContent, redactedEmitted)
			if err != nil {
				return nil, errUpstream(err)
			}
			if perr := appendFrame(frame); perr != nil {
				return nil, perr
			}
			continue
		}

		authedCalls := make([]llmclient.ToolCall, 0, len(item.tools.calls))
		for i := range item.tools.calls {
			tc := item.tools.calls[i]
			argsMap, err := parseToolCallArgs(tc.Function.Arguments)
			if err != nil {
				return nil, errUpstream(err)
			}
			authDec, err := pe.AuthorizeToolCall(ctx, &policy.ToolCallRequest{
				Identity:  st.identity,
				RoleNames: st.decision.Roles,
				Tool:      tc.Function.Name,
				Args:      argsMap,
			})
			if err != nil {
				return nil, errInternal(err)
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
				return nil, errInternal(err)
			}
			authedCalls = append(authedCalls, tc)
		}
		if len(authedCalls) == 0 {
			continue
		}
		chunk := llmclient.ChatChunk{
			Object: "chat.completion.chunk",
			Choices: []llmclient.ChunkChoice{{
				Index: item.tools.choiceIndex,
				Delta: llmclient.ChunkDelta{
					ToolCalls: convertToDeltas(authedCalls),
				},
				FinishReason: "tool_calls",
			}},
		}
		b, err := json.Marshal(chunk)
		if err != nil {
			return nil, errInternal(err)
		}
		if perr := appendFrame([]byte("data: " + string(b) + "\n\n")); perr != nil {
			return nil, perr
		}
	}
	return frames, nil
}

func rewriteRedactedStreamFrame(frame []byte, redacted map[int]string, emitted map[int]bool) ([]byte, error) {
	if len(redacted) == 0 {
		return frame, nil
	}
	payload := strings.TrimSpace(strings.TrimPrefix(string(frame), "data:"))
	var chunk llmclient.ChatChunk
	if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
		return nil, err
	}
	changed := false
	for i := range chunk.Choices {
		choice := &chunk.Choices[i]
		content, ok := redacted[choice.Index]
		if !ok || choice.Delta.Content == "" {
			continue
		}
		if emitted[choice.Index] {
			choice.Delta.Content = ""
		} else {
			choice.Delta.Content = content
			emitted[choice.Index] = true
		}
		changed = true
	}
	if !changed {
		return frame, nil
	}
	b, err := json.Marshal(&chunk)
	if err != nil {
		return nil, err
	}
	return []byte("data: " + string(b) + "\n\n"), nil
}

func convertToDeltas(calls []llmclient.ToolCall) []llmclient.ToolCallDelta {
	out := make([]llmclient.ToolCallDelta, 0, len(calls))
	for i, c := range calls {
		out = append(out, llmclient.ToolCallDelta{
			Index: i, ID: c.ID, Type: c.Type,
			Function: llmclient.ToolCallDeltaFn{Name: c.Function.Name, Arguments: c.Function.Arguments},
		})
	}
	return out
}

// recvWithCtx wraps Stream.Recv so a ctx deadline triggers cancellation
// without spawning a long-lived goroutine.
func recvWithCtx(ctx context.Context, s *llmclient.Stream) (*llmclient.ChatChunk, error) {
	type result struct {
		ch  *llmclient.ChatChunk
		err error
	}
	resCh := make(chan result, 1)
	go func() {
		ch, err := s.Recv()
		resCh <- result{ch, err}
	}()
	select {
	case <-ctx.Done():
		// Force-close the underlying body so the in-flight Recv returns.
		_ = s.Close()
		<-resCh
		return nil, ctx.Err()
	case r := <-resCh:
		return r.ch, r.err
	}
}
