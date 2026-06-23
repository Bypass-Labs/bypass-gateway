package setup

import (
	"context"
	"log/slog"
	"sync"
	"testing"
)

// mockLLM always returns the same text response with no tool calls.
type mockLLM struct {
	textResponse string
}

func (m *mockLLM) Complete(_ context.Context, _ string, _ []Message, _ []SetupTool) (*LLMResponse, error) {
	return &LLMResponse{Text: m.textResponse}, nil
}

// mockLLMSequence returns responses in order from a slice.
type mockLLMSequence struct {
	responses []*LLMResponse
	idx       int
}

func (m *mockLLMSequence) Complete(_ context.Context, _ string, _ []Message, _ []SetupTool) (*LLMResponse, error) {
	if m.idx >= len(m.responses) {
		return &LLMResponse{Text: "done"}, nil
	}
	resp := m.responses[m.idx]
	m.idx++
	return resp, nil
}

func TestConversation_Start(t *testing.T) {
	mock := &mockLLM{textResponse: "Hello! Tell me about your company."}
	mgr := NewConversationManager(mock, slog.Default())

	convID, greeting, err := mgr.Start(context.Background(), "acme")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if convID == "" {
		t.Fatal("expected non-empty conversation ID")
	}
	if greeting == "" {
		t.Fatal("expected non-empty greeting")
	}
	if greeting != "Hello! Tell me about your company." {
		t.Fatalf("unexpected greeting: %s", greeting)
	}
}

func TestConversation_SendMessage(t *testing.T) {
	mock := &mockLLM{textResponse: "Great, so you have a support team."}
	mgr := NewConversationManager(mock, slog.Default())

	convID, _, err := mgr.Start(context.Background(), "acme")
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	resp, _, err := mgr.SendMessage(context.Background(), convID, "We have 15 support agents")
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if resp == "" {
		t.Fatal("expected non-empty response")
	}
}

func TestConversation_ToolCallBuildsConfig(t *testing.T) {
	mock := &mockLLMSequence{
		responses: []*LLMResponse{
			{Text: "Welcome!"}, // greeting for Start
			{ToolCalls: []ToolCall{{ID: "1", Name: "add_tool", Input: map[string]any{
				"name": "ticket.read", "description": "Read ticket",
				"side_effect": "read", "risk": "medium",
			}}}},
			{Text: "I've added the ticket reading tool."},
		},
	}
	mgr := NewConversationManager(mock, slog.Default())

	convID, _, err := mgr.Start(context.Background(), "acme")
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	_, snap, err := mgr.SendMessage(context.Background(), convID, "They look up tickets")
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(snap.Tools) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(snap.Tools))
	}
	if snap.Tools[0].Name != "ticket.read" {
		t.Fatalf("expected tool name ticket.read, got %s", snap.Tools[0].Name)
	}
}

func TestConversation_InvalidID(t *testing.T) {
	mgr := NewConversationManager(&mockLLM{}, slog.Default())

	_, _, err := mgr.SendMessage(context.Background(), "bad-id", "hello")
	if err == nil {
		t.Fatal("expected error for invalid conversation ID")
	}
}

func TestConversation_GetConfig(t *testing.T) {
	mock := &mockLLM{textResponse: "Hi"}
	mgr := NewConversationManager(mock, slog.Default())

	convID, _, _ := mgr.Start(context.Background(), "acme")
	snap, err := mgr.GetConfig(convID)
	if err != nil {
		t.Fatalf("get config: %v", err)
	}
	if snap.Tenant != "acme" {
		t.Fatalf("expected tenant acme, got %s", snap.Tenant)
	}
}

func TestConversation_GetConfig_InvalidID(t *testing.T) {
	mgr := NewConversationManager(&mockLLM{}, slog.Default())

	_, err := mgr.GetConfig("bad-id")
	if err == nil {
		t.Fatal("expected error for invalid conversation ID")
	}
}

func TestConversation_GetBuilder(t *testing.T) {
	mock := &mockLLM{textResponse: "Hi"}
	mgr := NewConversationManager(mock, slog.Default())

	convID, _, _ := mgr.Start(context.Background(), "acme")
	b, err := mgr.GetBuilder(convID)
	if err != nil {
		t.Fatalf("get builder: %v", err)
	}
	if b == nil {
		t.Fatal("expected non-nil builder")
	}
}

func TestConversation_GetBuilder_InvalidID(t *testing.T) {
	mgr := NewConversationManager(&mockLLM{}, slog.Default())

	_, err := mgr.GetBuilder("bad-id")
	if err == nil {
		t.Fatal("expected error for invalid conversation ID")
	}
}

func TestExecuteSetupTool_AllTools(t *testing.T) {
	builder := NewConfigBuilder("test")

	// add_tool
	result, err := executeSetupTool(builder, "add_tool", map[string]any{
		"name": "search", "description": "Search docs", "side_effect": "read", "risk": "low",
	})
	if err != nil {
		t.Fatalf("add_tool: %v", err)
	}
	if result == "" {
		t.Fatal("expected non-empty result")
	}

	// add_scope
	_, err = executeSetupTool(builder, "add_scope", map[string]any{
		"pattern": "customer:*", "classification": "confidential", "pii": true,
	})
	if err != nil {
		t.Fatalf("add_scope: %v", err)
	}

	// add_topic
	_, err = executeSetupTool(builder, "add_topic", map[string]any{
		"id": "finance", "description": "Financial data",
	})
	if err != nil {
		t.Fatalf("add_topic: %v", err)
	}

	// add_role
	_, err = executeSetupTool(builder, "add_role", map[string]any{
		"name": "support", "tools_allow": []string{"search"}, "tokens_per_day": 10000,
	})
	if err != nil {
		t.Fatalf("add_role: %v", err)
	}

	// set_identity
	_, err = executeSetupTool(builder, "set_identity", map[string]any{
		"method": "jwt", "issuers": []string{"https://auth.example.com"},
	})
	if err != nil {
		t.Fatalf("set_identity: %v", err)
	}

	// add_api_key
	_, err = executeSetupTool(builder, "add_api_key", map[string]any{
		"id": "key-1", "sub": "svc-bot", "roles": []string{"support"},
	})
	if err != nil {
		t.Fatalf("add_api_key: %v", err)
	}

	// get_current_config
	configResult, err := executeSetupTool(builder, "get_current_config", map[string]any{})
	if err != nil {
		t.Fatalf("get_current_config: %v", err)
	}
	if configResult == "" {
		t.Fatal("expected config JSON")
	}

	// validate_config
	valResult, err := executeSetupTool(builder, "validate_config", map[string]any{})
	if err != nil {
		t.Fatalf("validate_config: %v", err)
	}
	if valResult == "" {
		t.Fatal("expected validation JSON")
	}

	// unknown tool
	_, err = executeSetupTool(builder, "unknown_tool", map[string]any{})
	if err == nil {
		t.Fatal("expected error for unknown tool")
	}
}

// TestConversation_ConcurrentSendMessage verifies there is no data race when
// multiple goroutines call SendMessage on the same conversation_id concurrently.
// Run with: go test -race ./internal/setup/
func TestConversation_ConcurrentSendMessage(t *testing.T) {
	mock := &mockLLM{textResponse: "ok"}
	mgr := NewConversationManager(mock, slog.Default())

	convID, _, err := mgr.Start(context.Background(), "acme")
	if err != nil {
		t.Fatalf("start: %v", err)
	}

	const goroutines = 10
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for i := range goroutines {
		_ = i
		go func() {
			defer wg.Done()
			_, _, err := mgr.SendMessage(context.Background(), convID, "hello")
			if err != nil {
				t.Errorf("SendMessage: %v", err)
			}
		}()
	}
	wg.Wait()
}
