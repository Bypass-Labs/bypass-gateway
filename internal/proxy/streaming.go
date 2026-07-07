package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
)

// serveStreaming runs the SSE pump for a streaming chat request.
//
// Tool_call deltas are buffered and ONLY forwarded to the client after the
// upstream emits finish_reason="tool_calls" (or stream end), at which point
// each complete tool_call is authorized via policy.AuthorizeToolCall. If
// authorized, a scope token is minted + staged in the mailbox; the JWS is
// NEVER injected into the SSE stream.
func (s *Server) serveStreaming(w http.ResponseWriter, r *http.Request, st *pipelineState, upstream *llmclient.Client, req *llmclient.ChatRequest) {
	ctx := r.Context()
	stream, err := upstream.StreamChatCompletions(ctx, req)
	if err != nil {
		writeError(w, errUpstream(err))
		return
	}
	defer stream.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	// Verdict headers for desktop client dashboard (input detection only;
	// output detection runs per-chunk and can't be in headers).
	w.Header().Set("X-AIFW-Verdict", st.decision.Verdict.String())
	w.Header().Set("X-AIFW-Detection", st.det.Verdict)
	if len(st.det.MatchedRules) > 0 {
		w.Header().Set("X-AIFW-Matched-Rules", strings.Join(st.det.MatchedRules, ","))
	}
	w.Header().Set("X-AIFW-Request-Id", st.requestID)
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	deadline := time.Now().Add(s.cfg.Limits.StreamWallClock)
	idleDeadline := time.Now().Add(s.cfg.Limits.StreamIdleTimeout)

	buf := llmclient.NewToolCallBuffer()
	var bytesOut int64

	emitErr := func(code, msg string) {
		ev, _ := json.Marshal(map[string]any{
			"error": map[string]any{"code": code, "message": msg},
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
			emitErr("stream_aborted", "Streaming response aborted.")
			return
		}
		if now.After(idleDeadline) {
			emitErr("stream_aborted", "Streaming response aborted.")
			return
		}
		// Drive recv on a child ctx with the smaller of (idle, wall) remaining.
		remIdle := idleDeadline.Sub(now)
		remWall := deadline.Sub(now)
		rem := remIdle
		if remWall < rem {
			rem = remWall
		}
		recvCtx, cancel := context.WithTimeout(ctx, rem)
		chunk, recvErr := recvWithCtx(recvCtx, stream)
		cancel()
		if errors.Is(recvErr, io.EOF) {
			// Flush any tool calls buffered at end-of-stream; a flush error
			// (auth/mint/parse) must surface as an SSE error, not be swallowed
			// while [DONE] is still written as if the stream succeeded.
			if perr := s.flushBufferedToolCalls(ctx, st, buf, w, flusher); perr != nil {
				emitErr(perr.code, perr.message)
				return
			}
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		if recvErr != nil {
			if errors.Is(recvErr, context.DeadlineExceeded) {
				emitErr("stream_aborted", "Streaming response aborted.")
				return
			}
			emitErr("upstream_error", "Upstream model unavailable.")
			return
		}
		idleDeadline = time.Now().Add(s.cfg.Limits.StreamIdleTimeout)

		// Buffer tool_call deltas; do NOT emit them inline.
		hasToolCallDelta := false
		hasContent := false
		for _, c := range chunk.Choices {
			if len(c.Delta.ToolCalls) > 0 {
				hasToolCallDelta = true
				if err := buf.Apply(c); err != nil {
					emitErr("upstream_error", "Upstream invalid response.")
					return
				}
			}
			if c.Delta.Content != "" {
				hasContent = true
			}
			if c.FinishReason == "tool_calls" {
				if perr := s.flushBufferedToolCalls(ctx, st, buf, w, flusher); perr != nil {
					// Surface the failure as an in-band SSE error + [DONE] instead
					// of closing the stream silently (the client can't otherwise
					// tell a failed stream from a completed one).
					emitErr(perr.code, perr.message)
					return
				}
			}
		}
		if hasContent || (chunk.Choices != nil && !hasToolCallDelta) {
			// Forward content/finish chunks. If the chunk also carries tool_call
			// deltas (mixed chunk), strip them from each choice's delta before
			// forwarding so that tool_call content only ever reaches the client
			// via the coalesced flushBufferedToolCalls path (invariant).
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
			b, _ := json.Marshal(toForward)
			out := []byte("data: " + string(b) + "\n\n")
			bytesOut += int64(len(out))
			if bytesOut > s.cfg.Limits.MaxStreamBytes {
				emitErr("stream_aborted", "Streaming response aborted.")
				return
			}
			if _, err := w.Write(out); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

// flushBufferedToolCalls authorizes and emits a coalesced tool_call delta.
// It iterates only choice indices actually present in the buffer (fixing the
// silent-drop of indices >= 16), and consumes each bucket after emitting so
// a subsequent call (e.g. the EOF-path flush after a finish_reason flush) is
// a no-op (fixing the double-emit defect).
func (s *Server) flushBufferedToolCalls(ctx context.Context, st *pipelineState, buf *llmclient.ToolCallBuffer, w http.ResponseWriter, flusher http.Flusher) *proxyError {
	for _, ci := range buf.ChoiceIndices() {
		calls, err := buf.Finalize(ci)
		if err != nil {
			return errUpstream(err)
		}
		// Consume the bucket now so a later flush call is idempotent.
		buf.Consume(ci)
		if len(calls) == 0 {
			continue
		}
		authedCalls := calls[:0]
		for i := range calls {
			tc := calls[i]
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
				continue
			}
			if err := s.mintAndStage(ctx, st, &tc, argsMap, authDec); err != nil {
				return errInternal(err)
			}
			authedCalls = append(authedCalls, tc)
		}
		if len(authedCalls) == 0 {
			continue
		}
		// Emit a coalesced chunk with the complete tool_calls.
		out := llmclient.ChatChunk{
			Object: "chat.completion.chunk",
			Choices: []llmclient.ChunkChoice{{
				Index: ci,
				Delta: llmclient.ChunkDelta{
					ToolCalls: convertToDeltas(authedCalls),
				},
				FinishReason: "tool_calls",
			}},
		}
		b, _ := json.Marshal(out)
		_, _ = w.Write([]byte("data: " + string(b) + "\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}
	return nil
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
