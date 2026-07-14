package llmclient

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync/atomic"
)

// MaxSSELineBytes caps a single SSE line at 1 MiB.
const MaxSSELineBytes = 1 << 20

// MaxBadSSELines caps the number of malformed lines tolerated before abort.
const MaxBadSSELines = 16

// ChatChunk is one SSE delta from the upstream stream.
type ChatChunk struct {
	ID      string        `json:"id"`
	Object  string        `json:"object"`
	Created int64         `json:"created"`
	Model   string        `json:"model"`
	Choices []ChunkChoice `json:"choices"`
	Usage   *Usage        `json:"usage,omitempty"`
}

// ChunkChoice is one choice slice in a ChatChunk.
type ChunkChoice struct {
	Index        int        `json:"index"`
	Delta        ChunkDelta `json:"delta"`
	FinishReason string     `json:"finish_reason"`
}

// ChunkDelta is the incremental message-fragment carried by an SSE event.
type ChunkDelta struct {
	Role      string          `json:"role,omitempty"`
	Content   string          `json:"content,omitempty"`
	ToolCalls []ToolCallDelta `json:"tool_calls,omitempty"`
}

// ToolCallDelta is one chunk of a tool_call's incremental form.
type ToolCallDelta struct {
	Index    int             `json:"index"`
	ID       string          `json:"id,omitempty"`
	Type     string          `json:"type,omitempty"`
	Function ToolCallDeltaFn `json:"function,omitempty"`
}

// ToolCallDeltaFn is the function-shape part of a tool_call delta.
type ToolCallDeltaFn struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}

// Stream is a forward-only SSE reader.
type Stream struct {
	body io.ReadCloser
	br   *bufio.Reader
	// done is atomic because Close() may be called from a canceller goroutine
	// concurrently with an in-flight Recv() (see proxy recvWithCtx).
	done     atomic.Bool
	badLines int
}

func newStream(body io.ReadCloser) *Stream {
	return &Stream{body: body, br: bufio.NewReaderSize(body, 32*1024)}
}

// Close releases the underlying body.
func (s *Stream) Close() error {
	s.done.Store(true)
	return s.body.Close()
}

// Recv reads one chunk. Returns io.EOF when the stream's terminal
// "data: [DONE]" sentinel arrives. Malformed events tear the stream down.
func (s *Stream) Recv() (*ChatChunk, error) {
	if s.done.Load() {
		return nil, io.EOF
	}
	for {
		line, err := s.readLine()
		if err != nil {
			s.done.Store(true)
			if errors.Is(err, io.EOF) {
				return nil, io.EOF
			}
			return nil, fmt.Errorf("%w: read: %v", ErrUpstreamInvalidResponse, err)
		}
		if line == "" {
			// event boundary; we treat each data: line as its own event for simplicity
			continue
		}
		// Comments
		if strings.HasPrefix(line, ":") {
			continue
		}
		// Standard SSE control fields (event:, id:, retry:) are valid and must
		// be skipped, not counted as malformed — otherwise a compliant provider
		// that emits them tears the stream down after MaxBadSSELines.
		if strings.HasPrefix(line, "event:") || strings.HasPrefix(line, "id:") || strings.HasPrefix(line, "retry:") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			s.badLines++
			if s.badLines > MaxBadSSELines {
				s.done.Store(true)
				return nil, fmt.Errorf("%w: too many malformed sse lines", ErrUpstreamInvalidResponse)
			}
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "[DONE]" {
			s.done.Store(true)
			return nil, io.EOF
		}
		if payload == "" {
			continue
		}
		var chunk ChatChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			s.done.Store(true)
			return nil, fmt.Errorf("%w: chunk decode: %v", ErrUpstreamInvalidResponse, err)
		}
		return &chunk, nil
	}
}

// readLine reads a single line bounded at MaxSSELineBytes.
func (s *Stream) readLine() (string, error) {
	var sb strings.Builder
	for {
		chunk, isPrefix, err := s.br.ReadLine()
		if err != nil {
			return "", err
		}
		if sb.Len()+len(chunk) > MaxSSELineBytes {
			return "", fmt.Errorf("sse line exceeds %d bytes", MaxSSELineBytes)
		}
		sb.Write(chunk)
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

// ToolCallBuffer reassembles incremental tool_call deltas into complete
// ToolCall values keyed by (choiceIndex, toolCallIndex). The buffer is
// owned by the proxy streaming pump and is flushed when the upstream
// emits finish_reason="tool_calls" for a choice (or the stream ends).
type ToolCallBuffer struct {
	// per choice index → per tool_call index → accumulator
	choices map[int]map[int]*toolCallAccum
}

type toolCallAccum struct {
	id   string
	typ  string
	name string
	args strings.Builder
}

// NewToolCallBuffer returns an empty buffer.
func NewToolCallBuffer() *ToolCallBuffer {
	return &ToolCallBuffer{choices: make(map[int]map[int]*toolCallAccum)}
}

// Apply incorporates one ChunkChoice into the buffer. Returns an error if
// the indices are out of bounds (defense against pathological upstreams).
func (b *ToolCallBuffer) Apply(c ChunkChoice) error {
	if c.Index < 0 || c.Index > 65535 {
		return fmt.Errorf("%w: choice index out of bounds", ErrUpstreamInvalidResponse)
	}
	for _, tcd := range c.Delta.ToolCalls {
		if tcd.Index < 0 || tcd.Index > 65535 {
			return fmt.Errorf("%w: tool_call index out of bounds", ErrUpstreamInvalidResponse)
		}
		bucket, ok := b.choices[c.Index]
		if !ok {
			bucket = make(map[int]*toolCallAccum)
			b.choices[c.Index] = bucket
		}
		acc, ok := bucket[tcd.Index]
		if !ok {
			acc = &toolCallAccum{}
			bucket[tcd.Index] = acc
		}
		if tcd.ID != "" {
			acc.id = tcd.ID
		}
		if tcd.Type != "" {
			acc.typ = tcd.Type
		}
		if tcd.Function.Name != "" {
			acc.name = tcd.Function.Name
		}
		if tcd.Function.Arguments != "" {
			acc.args.WriteString(tcd.Function.Arguments)
		}
	}
	return nil
}

// ChoiceIndices returns the sorted list of choice indices currently in the buffer.
func (b *ToolCallBuffer) ChoiceIndices() []int {
	out := make([]int, 0, len(b.choices))
	for ci := range b.choices {
		out = append(out, ci)
	}
	sort.Ints(out)
	return out
}

// Consume removes the choice bucket for choiceIndex, making a subsequent
// Finalize(choiceIndex) return nothing. This makes flushBufferedToolCalls
// idempotent: the finish_reason flush consumes each bucket; the EOF-path
// flush then finds nothing to re-emit.
func (b *ToolCallBuffer) Consume(choiceIndex int) {
	delete(b.choices, choiceIndex)
}

// Finalize returns the assembled ToolCalls for the given choice index.
// The arguments string for each call must parse as JSON; non-JSON args
// produce ErrUpstreamInvalidResponse.
func (b *ToolCallBuffer) Finalize(choiceIndex int) ([]ToolCall, error) {
	bucket, ok := b.choices[choiceIndex]
	if !ok {
		return nil, nil
	}
	// Iterate in index order.
	max := -1
	for k := range bucket {
		if k > max {
			max = k
		}
	}
	out := make([]ToolCall, 0, len(bucket))
	for i := 0; i <= max; i++ {
		acc, ok := bucket[i]
		if !ok {
			continue
		}
		args := acc.args.String()
		if args == "" {
			args = "{}"
		}
		var probe interface{}
		if err := json.Unmarshal([]byte(args), &probe); err != nil {
			return nil, fmt.Errorf("%w: tool_call args not JSON: %v", ErrUpstreamInvalidResponse, err)
		}
		typ := acc.typ
		if typ == "" {
			typ = "function"
		}
		out = append(out, ToolCall{
			ID:       acc.id,
			Type:     typ,
			Function: ToolCallFunction{Name: acc.name, Arguments: args},
		})
	}
	return out, nil
}
