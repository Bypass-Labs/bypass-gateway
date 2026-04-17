// setup_llm.go — minimal Anthropic adapter for production AI-guided setup.
//
// The production daemon does not have the demo's realUpstream type, so
// this file provides a standalone LLM client that POSTs directly to
// Anthropic's Messages API. It implements setup.LLMClient.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/setup"
)

const (
	prodSetupModel      = "claude-sonnet-4-5"
	prodSetupMaxTokens  = 4096
	prodSetupEndpoint   = "https://api.anthropic.com/v1/messages"
	prodSetupAPIVersion = "2023-06-01"
)

type prodSetupLLM struct {
	apiKey string
	client *http.Client
	logger *slog.Logger
}

func newProdSetupLLM(apiKey string, logger *slog.Logger) *prodSetupLLM {
	return &prodSetupLLM{
		apiKey: apiKey,
		client: &http.Client{Timeout: 60 * time.Second},
		logger: logger,
	}
}

// Anthropic wire types — minimal subset for setup only.

type prodAnthropicRequest struct {
	Model     string               `json:"model"`
	MaxTokens int                  `json:"max_tokens"`
	System    string               `json:"system,omitempty"`
	Messages  []prodAnthropicMsg   `json:"messages"`
	Tools     []prodAnthropicTool  `json:"tools,omitempty"`
}

type prodAnthropicMsg struct {
	Role    string `json:"role"`
	Content any    `json:"content"` // string or []prodAnthropicBlock
}

type prodAnthropicTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

type prodAnthropicBlock struct {
	Type      string         `json:"type"`
	Text      string         `json:"text,omitempty"`
	ID        string         `json:"id,omitempty"`
	Name      string         `json:"name,omitempty"`
	Input     map[string]any `json:"input,omitempty"`
	ToolUseID string         `json:"tool_use_id,omitempty"`
	Content   string         `json:"content,omitempty"`
	IsError   bool           `json:"is_error,omitempty"`
}

type prodAnthropicResponse struct {
	Content []prodAnthropicBlock `json:"content"`
	Usage   struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

func (p *prodSetupLLM) Complete(ctx context.Context, system string, messages []setup.Message, tools []setup.SetupTool) (*setup.LLMResponse, error) {
	var msgs []prodAnthropicMsg
	for _, m := range messages {
		switch m.Role {
		case "user":
			msgs = append(msgs, prodAnthropicMsg{Role: "user", Content: m.Content})
		case "assistant":
			if len(m.ToolCalls) == 0 {
				msgs = append(msgs, prodAnthropicMsg{Role: "assistant", Content: m.Content})
				continue
			}
			var blocks []prodAnthropicBlock
			if m.Content != "" {
				blocks = append(blocks, prodAnthropicBlock{Type: "text", Text: m.Content})
			}
			for _, tc := range m.ToolCalls {
				blocks = append(blocks, prodAnthropicBlock{
					Type: "tool_use", ID: tc.ID, Name: tc.Name, Input: tc.Input,
				})
			}
			msgs = append(msgs, prodAnthropicMsg{Role: "assistant", Content: blocks})
		case "tool_result":
			var blocks []prodAnthropicBlock
			for _, tr := range m.ToolResults {
				blocks = append(blocks, prodAnthropicBlock{
					Type: "tool_result", ToolUseID: tr.ToolUseID, Content: tr.Content, IsError: tr.IsError,
				})
			}
			msgs = append(msgs, prodAnthropicMsg{Role: "user", Content: blocks})
		}
	}

	var anthTools []prodAnthropicTool
	for _, t := range tools {
		anthTools = append(anthTools, prodAnthropicTool{
			Name: t.Name, Description: t.Description, InputSchema: t.InputSchema,
		})
	}

	body := prodAnthropicRequest{
		Model:     prodSetupModel,
		MaxTokens: prodSetupMaxTokens,
		System:    system,
		Messages:  msgs,
		Tools:     anthTools,
	}

	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("setup llm: marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, prodSetupEndpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("setup llm: new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-api-key", p.apiKey)
	req.Header.Set("anthropic-version", prodSetupAPIVersion)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("setup llm: http: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("setup llm: read: %w", err)
	}
	if resp.StatusCode >= 400 {
		detail := string(respBody)
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return nil, fmt.Errorf("setup llm: status %d: %s", resp.StatusCode, detail)
	}

	var parsed prodAnthropicResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("setup llm: decode: %w", err)
	}

	p.logger.Info("setup_llm_usage",
		"input_tokens", parsed.Usage.InputTokens,
		"output_tokens", parsed.Usage.OutputTokens)

	var textParts []string
	var toolCalls []setup.ToolCall
	for _, block := range parsed.Content {
		switch block.Type {
		case "text":
			textParts = append(textParts, block.Text)
		case "tool_use":
			toolCalls = append(toolCalls, setup.ToolCall{
				ID: block.ID, Name: block.Name, Input: block.Input,
			})
		}
	}

	return &setup.LLMResponse{
		Text:      strings.Join(textParts, "\n"),
		ToolCalls: toolCalls,
	}, nil
}
