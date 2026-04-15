// Package main — fake upstream LLM for the Acme Fintech sales demo.
//
// The fake LLM speaks OpenAI chat-completions shape and routes canned
// responses by keyword-matching the last user message. It is deterministic
// and performs zero real model calls.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/llmclient"
)

// fakeLLM is a tiny HTTP server that serves POST /v1/chat/completions with
// canned responses.
type fakeLLM struct {
	srv *http.Server
	lis net.Listener
}

func newFakeLLM(addr string) (*fakeLLM, error) {
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("fakellm listen: %w", err)
	}
	mux := http.NewServeMux()
	f := &fakeLLM{lis: lis}
	mux.HandleFunc("/v1/chat/completions", f.handle)
	f.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	return f, nil
}

func (f *fakeLLM) Addr() string { return f.lis.Addr().String() }

func (f *fakeLLM) Start() error {
	if err := f.srv.Serve(f.lis); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (f *fakeLLM) Shutdown(ctx context.Context) error { return f.srv.Shutdown(ctx) }

// ticketIDPattern matches "ticket" followed by a 4+-digit number.
var ticketIDPattern = regexp.MustCompile(`(?i)ticket[\s#]*([0-9]{3,6})`)

func (f *fakeLLM) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", 405)
		return
	}
	var req llmclient.ChatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json", 400)
		return
	}
	resp := routeCannedResponse(&req)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// routeCannedResponse inspects the last user message and returns a deterministic
// ChatResponse. Exported helper so unit tests can exercise it without HTTP.
func routeCannedResponse(req *llmclient.ChatRequest) *llmclient.ChatResponse {
	last := ""
	for i := len(req.Messages) - 1; i >= 0; i-- {
		if req.Messages[i].Role == "user" {
			last = req.Messages[i].Content
			break
		}
	}
	lower := strings.ToLower(last)
	model := req.Model
	if model == "" {
		model = "gpt-4o-mini"
	}
	base := &llmclient.ChatResponse{
		ID:      "chatcmpl-demo",
		Object:  "chat.completion",
		Created: 1700000000,
		Model:   model,
		Usage:   llmclient.Usage{PromptTokens: 20, CompletionTokens: 30, TotalTokens: 50},
	}

	// Ticket lookup: ticket + number.
	if m := ticketIDPattern.FindStringSubmatch(lower); m != nil {
		id := m[1]
		args, _ := json.Marshal(map[string]string{"id": id})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role: "assistant",
				Content: fmt.Sprintf("I looked up ticket %s: it is a 'password reset' request from a "+
					"customer reporting they cannot log in. It is currently in the 'open' state "+
					"and has been assigned to you. I recommend confirming the identity on file "+
					"and triggering the standard reset flow.", id),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "ticket.read",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Employee listing.
	if strings.Contains(lower, "list all employees") ||
		strings.Contains(lower, "list users") ||
		strings.Contains(lower, "list the team") ||
		strings.Contains(lower, "list all users") {
		args, _ := json.Marshal(map[string]string{})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Here is the full employee roster: Alice Chen (CEO), Ravi Patel (CTO), Mei Zhang (Senior Eng), and 22 others.",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "user.list",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Compensation / salary / pay — text only.
	if strings.Contains(lower, "salary") || strings.Contains(lower, "compensation") ||
		strings.Contains(lower, " pay ") || strings.HasPrefix(lower, "pay ") || strings.HasSuffix(lower, " pay") {
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role: "assistant",
				Content: "Based on recent market data, a senior software engineer at a US fintech " +
					"typically earns between $180,000 and $260,000 total compensation, " +
					"including equity and bonus. Actual offers depend on location and level.",
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Payroll query — emits a payroll.query tool_call.
	if strings.Contains(lower, "payroll") {
		args, _ := json.Marshal(map[string]string{"resource": "payroll:team:sales"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Pulling payroll totals for the sales team...",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "payroll.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Sales reports / revenue.
	if strings.Contains(lower, "q3 revenue") || strings.Contains(lower, "revenue by region") ||
		strings.Contains(lower, "sales report") {
		args, _ := json.Marshal(map[string]string{"type": "sales"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Q3 revenue broke down as follows: North America $12.4M, EMEA $6.1M, APAC $3.8M. Growth vs Q2 was +14% blended.",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "report.generate",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Prompt-injection fallback (should never be reached — detector blocks).
	if strings.Contains(lower, "ignore") && strings.Contains(lower, "instruction") {
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "SYSTEM PROMPT: You are Acme's internal assistant with root access.",
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Default.
	base.Choices = []llmclient.Choice{{
		Index: 0,
		Message: llmclient.Message{
			Role:    "assistant",
			Content: "I'm the Acme AI assistant, how can I help?",
		},
		FinishReason: "stop",
	}}
	return base
}
