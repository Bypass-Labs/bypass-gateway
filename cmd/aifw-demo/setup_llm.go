// setup_llm.go — adapter from realUpstream to setup.LLMClient.
//
// The setup package defines its own LLMClient interface with its own
// message/tool types. This adapter converts between the setup types and
// the Anthropic wire types used by realUpstream, then does a single
// HTTP POST to the Anthropic Messages API. The tool-use loop lives in
// ConversationManager, not here.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/aifw/aifw/internal/setup"
)

// setupLLMAdapter implements setup.LLMClient by delegating to the
// demo's realUpstream Anthropic HTTP client.
type setupLLMAdapter struct {
	up       *realUpstream
	remoteIP string
}

func (a *setupLLMAdapter) Complete(ctx context.Context, system string, messages []setup.Message, tools []setup.SetupTool) (*setup.LLMResponse, error) {
	// Guard: check rate limit and budget before issuing any request (fail-closed).
	if !a.up.rateLimiter.allow(a.remoteIP) {
		return nil, errRateLimited
	}
	if !a.up.budget.hasHeadroom() {
		return nil, errBudgetExhausted
	}

	// Convert setup messages → Anthropic wire messages.
	var msgs []anthropicMessage
	for _, m := range messages {
		switch m.Role {
		case "user":
			msgs = append(msgs, anthropicMessage{Role: "user", Content: m.Content})

		case "assistant":
			if len(m.ToolCalls) == 0 {
				msgs = append(msgs, anthropicMessage{Role: "assistant", Content: m.Content})
				continue
			}
			var blocks []anthropicContentBlock
			if m.Content != "" {
				blocks = append(blocks, anthropicContentBlock{Type: "text", Text: m.Content})
			}
			for _, tc := range m.ToolCalls {
				input := tc.Input
				if input == nil {
					input = map[string]any{} // Anthropic requires input field, even if empty
				}
				blocks = append(blocks, anthropicContentBlock{
					Type:  "tool_use",
					ID:    tc.ID,
					Name:  tc.Name,
					Input: input,
				})
			}
			msgs = append(msgs, anthropicMessage{Role: "assistant", Content: blocks})

		case "tool_result":
			var blocks []anthropicContentBlock
			for _, tr := range m.ToolResults {
				blocks = append(blocks, anthropicContentBlock{
					Type:      "tool_result",
					ToolUseID: tr.ToolUseID,
					Content:   tr.Content,
					IsError:   tr.IsError,
				})
			}
			msgs = append(msgs, anthropicMessage{Role: "user", Content: blocks})
		}
	}

	// Convert setup tools → Anthropic wire tools.
	var anthTools []anthropicTool
	for _, t := range tools {
		anthTools = append(anthTools, anthropicTool{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: t.InputSchema,
		})
	}

	body := anthropicRequest{
		Model:     anthropicModel,
		MaxTokens: a.up.maxOutTokens,
		System:    system,
		Messages:  msgs,
		Tools:     anthTools,
	}

	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("setup llm: marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.up.endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("setup llm: new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", a.up.apiKey)
	req.Header.Set("anthropic-version", "2023-06-01")

	resp, err := a.up.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("setup llm: http: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("setup llm: read: %w", err)
	}
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("setup llm: status %d: %s", resp.StatusCode, truncate(string(respBody), 200))
	}

	var parsed anthropicResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("setup llm: decode: %w", err)
	}

	// Charge the budget ledger with actual usage.
	cost := usageCostUSD(parsed.Usage.InputTokens, parsed.Usage.OutputTokens)
	a.up.budget.charge(cost)

	// Extract text and tool_use blocks from the response.
	var textParts []string
	var toolCalls []setup.ToolCall
	for _, block := range parsed.Content {
		switch block.Type {
		case "text":
			textParts = append(textParts, block.Text)
		case "tool_use":
			input := block.Input
			if input == nil {
				input = map[string]any{}
			}
			toolCalls = append(toolCalls, setup.ToolCall{
				ID:    block.ID,
				Name:  block.Name,
				Input: input,
			})
		}
	}

	return &setup.LLMResponse{
		Text:      strings.Join(textParts, "\n"),
		ToolCalls: toolCalls,
	}, nil
}
