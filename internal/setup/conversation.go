package setup

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
)

// LLMClient abstracts the LLM backend for testability.
type LLMClient interface {
	Complete(ctx context.Context, system string, messages []Message, tools []SetupTool) (*LLMResponse, error)
}

// Message represents a single message in the conversation history.
type Message struct {
	Role        string       `json:"role"` // user, assistant, tool_result
	Content     string       `json:"content,omitempty"`
	ToolCalls   []ToolCall   `json:"tool_calls,omitempty"`
	ToolResults []ToolResult `json:"tool_results,omitempty"`
}

// ToolCall represents the LLM requesting a tool invocation.
type ToolCall struct {
	ID    string         `json:"id"`
	Name  string         `json:"name"`
	Input map[string]any `json:"input"`
}

// ToolResult represents the outcome of a tool invocation.
type ToolResult struct {
	ToolUseID string `json:"tool_use_id"`
	Content   string `json:"content"`
	IsError   bool   `json:"is_error"`
}

// LLMResponse is the response from the LLM backend.
type LLMResponse struct {
	Text      string     `json:"text"`
	ToolCalls []ToolCall `json:"tool_calls"`
}

// Conversation holds the state for a single setup conversation.
type Conversation struct {
	mu        sync.Mutex
	ID        string
	Tenant    string
	language  string // Immutable presentation preference; never part of generated config.
	Builder   *ConfigBuilder
	Messages  []Message
	CreatedAt time.Time
}

// ConversationManager manages active setup conversations.
type ConversationManager struct {
	mu            sync.Mutex
	conversations map[string]*Conversation
	llm           LLMClient
	logger        *slog.Logger
}

// NewConversationManager creates a new conversation manager.
func NewConversationManager(llm LLMClient, logger *slog.Logger) *ConversationManager {
	return &ConversationManager{
		conversations: make(map[string]*Conversation),
		llm:           llm,
		logger:        logger,
	}
}

// Start creates a new conversation and returns a greeting from the LLM.
// Its optional language affects presentation only; omitted language keeps English.
func (m *ConversationManager) Start(ctx context.Context, tenant string, languages ...string) (convID, greeting string, err error) {
	lang := ""
	if len(languages) > 0 {
		lang = languages[0]
	}
	if !supportedSetupLanguage(lang) {
		return "", "", fmt.Errorf("lang must be en, ru, es, or ar")
	}
	convID = "conv_" + uuid.New().String()
	conv := &Conversation{
		ID:        convID,
		Tenant:    tenant,
		language:  lang,
		Builder:   NewConfigBuilder(tenant),
		Messages:  nil,
		CreatedAt: time.Now(),
	}

	// Anthropic requires at least one message. Send a synthetic greeting prompt.
	initMsgs := []Message{{Role: "user", Content: "Hello, I'd like to set up my AI Gateway configuration."}}
	resp, err := m.llm.Complete(ctx, setupSystemPrompt(lang), initMsgs, SetupTools())
	if err != nil {
		return "", "", fmt.Errorf("llm greeting: %w", err)
	}

	greeting = resp.Text
	conv.Messages = append(conv.Messages, Message{Role: "assistant", Content: greeting})

	m.mu.Lock()
	m.conversations[convID] = conv
	m.mu.Unlock()

	return convID, greeting, nil
}

// SendMessage sends a user message and processes the LLM response, including any tool calls.
func (m *ConversationManager) SendMessage(ctx context.Context, convID, userMessage string) (response string, config BuilderSnapshot, err error) {
	m.mu.Lock()
	conv, ok := m.conversations[convID]
	m.mu.Unlock()
	if !ok {
		return "", BuilderSnapshot{}, fmt.Errorf("conversation %q not found", convID)
	}

	// Hold the per-conversation lock for the duration of the request so that
	// concurrent HTTP requests for the same conversation_id cannot race on Messages.
	conv.mu.Lock()
	defer conv.mu.Unlock()

	conv.Messages = append(conv.Messages, Message{Role: "user", Content: userMessage})

	const maxIterations = 5
	for range maxIterations {
		resp, llmErr := m.llm.Complete(ctx, setupSystemPrompt(conv.language), conv.Messages, SetupTools())
		if llmErr != nil {
			return "", BuilderSnapshot{}, fmt.Errorf("llm complete: %w", llmErr)
		}

		if len(resp.ToolCalls) == 0 {
			conv.Messages = append(conv.Messages, Message{Role: "assistant", Content: resp.Text})
			return resp.Text, conv.Builder.GetConfig(), nil
		}

		// Process tool calls.
		assistantMsg := Message{Role: "assistant", Content: resp.Text, ToolCalls: resp.ToolCalls}
		conv.Messages = append(conv.Messages, assistantMsg)

		var results []ToolResult
		for _, tc := range resp.ToolCalls {
			result, toolErr := executeSetupTool(conv.Builder, tc.Name, tc.Input)
			isErr := toolErr != nil
			content := result
			if isErr {
				content = toolErr.Error()
			}
			results = append(results, ToolResult{
				ToolUseID: tc.ID,
				Content:   content,
				IsError:   isErr,
			})
		}

		conv.Messages = append(conv.Messages, Message{Role: "tool_result", ToolResults: results})
	}

	// If we exhausted iterations, return the last assistant text we have.
	return setupDisplayText(conv.language, "I've completed the configuration changes."), conv.Builder.GetConfig(), nil
}

// GetConfig returns the current config snapshot for a conversation.
func (m *ConversationManager) GetConfig(convID string) (BuilderSnapshot, error) {
	m.mu.Lock()
	conv, ok := m.conversations[convID]
	m.mu.Unlock()
	if !ok {
		return BuilderSnapshot{}, fmt.Errorf("conversation %q not found", convID)
	}
	return conv.Builder.GetConfig(), nil
}

// GetTenant returns the immutable tenant bound to a conversation. HTTP
// handlers use it to authorize every conversation-ID lookup before exposing
// or mutating setup state.
func (m *ConversationManager) GetTenant(convID string) (string, error) {
	m.mu.Lock()
	conv, ok := m.conversations[convID]
	m.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("conversation %q not found", convID)
	}
	return conv.Tenant, nil
}

// GetBuilder returns the config builder for a conversation.
func (m *ConversationManager) GetBuilder(convID string) (*ConfigBuilder, error) {
	m.mu.Lock()
	conv, ok := m.conversations[convID]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("conversation %q not found", convID)
	}
	return conv.Builder, nil
}

// executeSetupTool runs a single tool call against the builder.
func executeSetupTool(builder *ConfigBuilder, name string, input map[string]any) (string, error) {
	// Marshal input to JSON then unmarshal into typed struct for clean coercion.
	raw, err := json.Marshal(input)
	if err != nil {
		return "", fmt.Errorf("marshal input: %w", err)
	}

	switch name {
	case "add_tool":
		var t ToolDef
		if err := json.Unmarshal(raw, &t); err != nil {
			return "", fmt.Errorf("parse add_tool input: %w", err)
		}
		if err := builder.AddTool(t); err != nil {
			return "", err
		}
		return fmt.Sprintf("Added tool %q", t.Name), nil

	case "add_scope":
		var s ScopeDef
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", fmt.Errorf("parse add_scope input: %w", err)
		}
		if err := builder.AddScope(s); err != nil {
			return "", err
		}
		return fmt.Sprintf("Added scope %q", s.Pattern), nil

	case "add_role":
		var r RoleDef
		if err := json.Unmarshal(raw, &r); err != nil {
			return "", fmt.Errorf("parse add_role input: %w", err)
		}
		if err := builder.AddRole(r); err != nil {
			return "", err
		}
		return fmt.Sprintf("Added role %q", r.Name), nil

	case "add_topic":
		var t TopicDef
		if err := json.Unmarshal(raw, &t); err != nil {
			return "", fmt.Errorf("parse add_topic input: %w", err)
		}
		if err := builder.AddTopic(t); err != nil {
			return "", err
		}
		return fmt.Sprintf("Added topic %q", t.ID), nil

	case "set_identity":
		var i IdentityDef
		if err := json.Unmarshal(raw, &i); err != nil {
			return "", fmt.Errorf("parse set_identity input: %w", err)
		}
		if err := builder.SetIdentity(i); err != nil {
			return "", err
		}
		return fmt.Sprintf("Set identity method to %q", i.Method), nil

	case "add_api_key":
		var k APIKeyDef
		if err := json.Unmarshal(raw, &k); err != nil {
			return "", fmt.Errorf("parse add_api_key input: %w", err)
		}
		if err := builder.AddAPIKey(k); err != nil {
			return "", err
		}
		return fmt.Sprintf("Added API key %q", k.ID), nil

	case "get_current_config":
		snap := builder.GetConfig()
		data, err := json.Marshal(snap)
		if err != nil {
			return "", fmt.Errorf("marshal config: %w", err)
		}
		return string(data), nil

	case "validate_config":
		errs := builder.Validate()
		data, err := json.Marshal(errs)
		if err != nil {
			return "", fmt.Errorf("marshal validation: %w", err)
		}
		return string(data), nil

	default:
		return "", fmt.Errorf("unknown tool %q", name)
	}
}

// The locale is presentation-only. Tool names, schemas, configuration identifiers
// and values retain the original authority and are never post-translated.
func supportedSetupLanguage(lang string) bool {
	switch lang {
	case "", "en", "ru", "es", "ar":
		return true
	}
	return false
}

func setupSystemPrompt(lang string) string {
	var language string
	switch lang {
	case "ru":
		language = "natural, professional Russian"
	case "es":
		language = "natural, professional neutral international Spanish"
	case "ar":
		language = "clear, professional Modern Standard Arabic, not a regional dialect"
	default:
		return SystemPrompt
	}
	return SystemPrompt + "\n\nWrite human-readable conversation text in " + language + ". Preserve tool names, JSON keys, configuration identifiers, enum values, scopes, role IDs, commands, code and opaque values exactly. Output language does not change any configuration or authorization rules above."
}

func setupDisplayText(lang, text string) string {
	copy := map[string]map[string]string{
		"ru": {
			"invalid request body":                      "Некорректное тело запроса.",
			"tenant is required":                        "Укажите организацию.",
			"tenant forbidden":                          "Нет доступа к этой организации.",
			"failed to start conversation":              "Не удалось начать диалог настройки. Повторите попытку.",
			"I've completed the configuration changes.": "Изменения конфигурации подготовлены.",
		},
		"es": {
			"invalid request body":                      "El cuerpo de la solicitud no es válido.",
			"tenant is required":                        "Debes indicar la organización.",
			"tenant forbidden":                          "No tienes acceso a esta organización.",
			"failed to start conversation":              "No se pudo iniciar la conversación de configuración. Vuelve a intentarlo.",
			"I've completed the configuration changes.": "He preparado los cambios de configuración.",
		},
		"ar": {
			"invalid request body":                      "محتوى الطلب غير صالح.",
			"tenant is required":                        "يجب تحديد المؤسسة.",
			"tenant forbidden":                          "ليس لديك إذن للوصول إلى هذه المؤسسة.",
			"failed to start conversation":              "تعذّر بدء محادثة الإعداد. حاول مجددًا.",
			"I've completed the configuration changes.": "أعددت تغييرات التهيئة.",
		},
	}
	if translated := copy[lang][text]; translated != "" {
		return translated
	}
	return text
}
