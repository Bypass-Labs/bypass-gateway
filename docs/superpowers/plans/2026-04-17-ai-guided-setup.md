# AI-Guided Setup Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a conversational AI setup experience that generates gateway configuration (catalog, roles, tenant) through natural dialogue with Claude Sonnet using tool calling.

**Architecture:** A `ConfigBuilder` accumulates configuration via tool calls from Claude. A `ConversationManager` manages multi-turn state and the Anthropic tool-use loop. HTTP handlers expose the API. A split-panel frontend (chat + live config preview) serves in both demo and production. Generated YAML is validated by loading through the existing `catalog.Load()` and `policy.New()` functions.

**Tech Stack:** Go 1.23, Anthropic Messages API (Claude Sonnet) with tool calling, existing `realUpstream` from demo, vanilla HTML/CSS/JS frontend with `go:embed`.

**Spec:** `docs/superpowers/specs/2026-04-17-ai-guided-setup-design.md`

---

## Phase 1: Setup Engine

### Task 1: ConfigBuilder — Core Types and Mutation

**Files:**
- Create: `internal/setup/builder.go`
- Create: `internal/setup/builder_test.go`

- [ ] **Step 1: Write failing tests**

```go
// internal/setup/builder_test.go
package setup

import (
    "testing"
)

func TestBuilder_AddTool(t *testing.T) {
    b := NewConfigBuilder("acme")
    err := b.AddTool(ToolDef{
        Name:          "ticket.read",
        Description:   "Read a support ticket",
        SideEffect:    "read",
        Risk:          "medium",
        TouchesScopes: []string{"tickets:*"},
    })
    if err != nil {
        t.Fatalf("add tool: %v", err)
    }
    snap := b.GetConfig()
    if len(snap.Tools) != 1 {
        t.Fatalf("expected 1 tool, got %d", len(snap.Tools))
    }
    if snap.Tools[0].Name != "ticket.read" {
        t.Fatalf("expected ticket.read, got %s", snap.Tools[0].Name)
    }
}

func TestBuilder_AddTool_Duplicate(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddTool(ToolDef{Name: "ticket.read", Description: "Read ticket", SideEffect: "read", Risk: "low"})
    err := b.AddTool(ToolDef{Name: "ticket.read", Description: "Duplicate", SideEffect: "read", Risk: "low"})
    if err == nil {
        t.Fatal("expected error for duplicate tool name")
    }
}

func TestBuilder_AddScope(t *testing.T) {
    b := NewConfigBuilder("acme")
    err := b.AddScope(ScopeDef{Pattern: "tickets:*", Classification: "internal", PII: false})
    if err != nil {
        t.Fatalf("add scope: %v", err)
    }
    snap := b.GetConfig()
    if len(snap.Scopes) != 1 {
        t.Fatalf("expected 1 scope, got %d", len(snap.Scopes))
    }
}

func TestBuilder_AddRole(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddTool(ToolDef{Name: "ticket.read", Description: "Read ticket", SideEffect: "read", Risk: "low"})
    _ = b.AddScope(ScopeDef{Pattern: "tickets:*", Classification: "internal"})
    err := b.AddRole(RoleDef{
        Name:           "support_agent",
        ToolsAllow:     []string{"ticket.read"},
        ScopesAllow:    []string{"tickets:*"},
        TokensPerDay:   10000,
        RequestsPerMin: 60,
        PIIPolicy:      "redact",
    })
    if err != nil {
        t.Fatalf("add role: %v", err)
    }
    snap := b.GetConfig()
    if len(snap.Roles) != 1 {
        t.Fatalf("expected 1 role, got %d", len(snap.Roles))
    }
}

func TestBuilder_SetIdentity(t *testing.T) {
    b := NewConfigBuilder("acme")
    err := b.SetIdentity(IdentityDef{
        Method:   "oidc",
        Issuers:  []string{"https://login.acme.com/"},
        Audience: "aifw://acme",
    })
    if err != nil {
        t.Fatalf("set identity: %v", err)
    }
    snap := b.GetConfig()
    if snap.Identity.Method != "oidc" {
        t.Fatalf("expected oidc, got %s", snap.Identity.Method)
    }
}

func TestBuilder_ThreadSafe(t *testing.T) {
    b := NewConfigBuilder("acme")
    done := make(chan struct{})
    for i := 0; i < 10; i++ {
        go func(n int) {
            defer func() { done <- struct{}{} }()
            _ = b.AddTool(ToolDef{
                Name: fmt.Sprintf("tool.%d", n),
                Description: "test", SideEffect: "read", Risk: "low",
            })
            _ = b.GetConfig()
        }(i)
    }
    for i := 0; i < 10; i++ {
        <-done
    }
    snap := b.GetConfig()
    if len(snap.Tools) != 10 {
        t.Fatalf("expected 10 tools, got %d", len(snap.Tools))
    }
}
```

- [ ] **Step 2: Run tests — should fail (package doesn't exist)**

```bash
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"
cd /home/walter/walter/ai-firewall/.worktrees/compliance
go test ./internal/setup/... -v -count=1
```

- [ ] **Step 3: Implement builder.go**

Types: `ToolDef`, `ScopeDef`, `TopicDef`, `RoleDef`, `IdentityDef`, `APIKeyDef`, `SetupMetadata`, `BuilderSnapshot`, `ConfigBuilder`.

Methods: `NewConfigBuilder(tenant)`, `AddTool`, `AddScope`, `AddTopic`, `AddRole`, `SetIdentity`, `AddAPIKey`, `GetConfig() BuilderSnapshot`.

All mutation methods take a lock, check for duplicates, append to slices. `GetConfig()` returns a deep copy.

- [ ] **Step 4: Run tests, verify pass**

- [ ] **Step 5: Commit**

```bash
git add internal/setup/builder.go internal/setup/builder_test.go
git commit -m "feat(setup): add ConfigBuilder with tool/scope/role/identity management"
```

---

### Task 2: Validator

**Files:**
- Create: `internal/setup/validator.go`
- Create: `internal/setup/validator_test.go`

- [ ] **Step 1: Write failing tests**

```go
// internal/setup/validator_test.go
package setup

import "testing"

func TestValidator_ValidConfig(t *testing.T) {
    b := buildValidConfig()
    errs := b.Validate()
    if len(errs) != 0 {
        t.Fatalf("expected no errors, got %v", errs)
    }
}

func TestValidator_RoleReferencesUnknownTool(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddScope(ScopeDef{Pattern: "tickets:*", Classification: "internal"})
    _ = b.AddRole(RoleDef{
        Name:       "agent",
        ToolsAllow: []string{"nonexistent.tool"},
    })
    errs := b.Validate()
    if len(errs) == 0 {
        t.Fatal("expected validation error for unknown tool")
    }
    found := false
    for _, e := range errs {
        if e.Field == "roles[agent].tools_allow" {
            found = true
        }
    }
    if !found {
        t.Fatalf("expected error about roles[agent].tools_allow, got %v", errs)
    }
}

func TestValidator_RoleReferencesUnknownScope(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddTool(ToolDef{Name: "ticket.read", Description: "Read", SideEffect: "read", Risk: "low"})
    _ = b.AddRole(RoleDef{
        Name:        "agent",
        ToolsAllow:  []string{"ticket.read"},
        ScopesAllow: []string{"nonexistent:*"},
    })
    errs := b.Validate()
    if len(errs) == 0 {
        t.Fatal("expected validation error for unknown scope")
    }
}

func TestValidator_NoRoles(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddTool(ToolDef{Name: "ticket.read", Description: "Read", SideEffect: "read", Risk: "low"})
    errs := b.Validate()
    hasRoleErr := false
    for _, e := range errs {
        if e.Field == "roles" {
            hasRoleErr = true
        }
    }
    if !hasRoleErr {
        t.Fatal("expected error about no roles defined")
    }
}

func TestValidator_NoTools(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddRole(RoleDef{Name: "agent"})
    errs := b.Validate()
    hasToolErr := false
    for _, e := range errs {
        if e.Field == "tools" {
            hasToolErr = true
        }
    }
    if !hasToolErr {
        t.Fatal("expected error about no tools defined")
    }
}

func TestValidator_DuplicateRoleNames(t *testing.T) {
    b := NewConfigBuilder("acme")
    _ = b.AddTool(ToolDef{Name: "t", Description: "t", SideEffect: "read", Risk: "low"})
    _ = b.AddRole(RoleDef{Name: "agent", ToolsAllow: []string{"t"}})
    err := b.AddRole(RoleDef{Name: "agent", ToolsAllow: []string{"t"}})
    if err == nil {
        t.Fatal("expected error for duplicate role name")
    }
}

func TestValidator_NoIdentity(t *testing.T) {
    b := buildValidConfig()
    // Valid config has identity set; clear it
    b.mu.Lock()
    b.Identity = IdentityDef{}
    b.mu.Unlock()
    errs := b.Validate()
    hasIdErr := false
    for _, e := range errs {
        if e.Field == "identity" {
            hasIdErr = true
        }
    }
    if !hasIdErr {
        t.Fatal("expected error about missing identity")
    }
}

// buildValidConfig creates a minimal valid configuration.
func buildValidConfig() *ConfigBuilder {
    b := NewConfigBuilder("acme")
    _ = b.AddTool(ToolDef{
        Name: "ticket.read", Description: "Read ticket",
        SideEffect: "read", Risk: "low", TouchesScopes: []string{"tickets:*"},
    })
    _ = b.AddScope(ScopeDef{Pattern: "tickets:*", Classification: "internal"})
    _ = b.AddRole(RoleDef{
        Name: "support_agent", ToolsAllow: []string{"ticket.read"},
        ScopesAllow: []string{"tickets:*"}, TokensPerDay: 10000, RequestsPerMin: 60,
        PIIPolicy: "redact",
    })
    _ = b.SetIdentity(IdentityDef{Method: "oidc", Issuers: []string{"https://login.acme.com/"}})
    return b
}
```

- [ ] **Step 2: Implement validator.go**

```go
type ValidationError struct {
    Field   string `json:"field"`
    Message string `json:"message"`
}

func (b *ConfigBuilder) Validate() []ValidationError
```

Checks: (1) at least one tool, (2) at least one role, (3) identity method set, (4) role tool references exist, (5) role scope references exist, (6) role topic references exist, (7) no duplicate names (already enforced by Add methods but double-check), (8) tool-scope cross-check (tool touches denied scope).

- [ ] **Step 3: Run tests, verify pass**

- [ ] **Step 4: Commit**

```bash
git add internal/setup/validator.go internal/setup/validator_test.go
git commit -m "feat(setup): add config validation with cross-reference checks"
```

---

### Task 3: Renderer — Summary Text + YAML Output

**Files:**
- Create: `internal/setup/renderer.go`
- Create: `internal/setup/renderer_test.go`

- [ ] **Step 1: Write failing tests**

```go
// internal/setup/renderer_test.go
package setup

import (
    "bytes"
    "context"
    "strings"
    "testing"

    "github.com/aifw/aifw/internal/catalog"
)

func TestRenderSummary(t *testing.T) {
    b := buildValidConfig()
    summary := b.RenderSummary()
    if !strings.Contains(summary, "ticket.read") {
        t.Fatal("summary should contain tool name")
    }
    if !strings.Contains(summary, "support_agent") {
        t.Fatal("summary should contain role name")
    }
    if !strings.Contains(summary, "tickets:*") {
        t.Fatal("summary should contain scope pattern")
    }
}

func TestRenderCatalogYAML_Valid(t *testing.T) {
    b := buildValidConfig()
    yamlBytes, err := b.RenderCatalogYAML()
    if err != nil {
        t.Fatalf("render catalog: %v", err)
    }
    // The strongest test: can the existing catalog.Load() parse it?
    _, err = catalog.Load(context.Background(), bytes.NewReader(yamlBytes))
    if err != nil {
        t.Fatalf("catalog.Load rejected generated YAML: %v", err)
    }
}

func TestRenderRolesYAML_NotEmpty(t *testing.T) {
    b := buildValidConfig()
    yamlBytes, err := b.RenderRolesYAML()
    if err != nil {
        t.Fatalf("render roles: %v", err)
    }
    if len(yamlBytes) == 0 {
        t.Fatal("roles YAML is empty")
    }
    if !strings.Contains(string(yamlBytes), "support_agent") {
        t.Fatal("roles YAML should contain role name")
    }
}

func TestRenderTenantYAML_NotEmpty(t *testing.T) {
    b := buildValidConfig()
    yamlBytes, err := b.RenderTenantYAML()
    if err != nil {
        t.Fatalf("render tenant: %v", err)
    }
    if len(yamlBytes) == 0 {
        t.Fatal("tenant YAML is empty")
    }
    if !strings.Contains(string(yamlBytes), "acme") {
        t.Fatal("tenant YAML should contain tenant name")
    }
}
```

- [ ] **Step 2: Implement renderer.go**

Three methods on `*ConfigBuilder`:
- `RenderSummary() string` — human-readable text
- `RenderCatalogYAML() ([]byte, error)` — produces YAML matching `catalog.Load()` expected format
- `RenderRolesYAML() ([]byte, error)` — produces YAML matching `policy.LoadRoleSet()` expected format
- `RenderTenantYAML() ([]byte, error)` — produces tenant YAML

CRITICAL: The catalog YAML must include required fields that `catalog.Load()` expects. Read `internal/catalog/catalog.go` to see the `Catalog` struct's YAML tags: `catalog_version`, `tenant`, `updated_at`, `updated_by`, `models` (at least one), `tools`, `data_scopes`, `topics`, `identity_attributes`.

The roles YAML must include: `tenant`, `roles[]` with `role`, `permissions.models.allow`, `permissions.tools.allow/deny`, `permissions.data_scopes.allow/deny`, `permissions.topics.deny`, `permissions.budgets`, `permissions.pii_policy`, `permissions.mode`.

- [ ] **Step 3: Run tests — the catalog.Load() round-trip test is the critical one**

- [ ] **Step 4: Commit**

```bash
git add internal/setup/renderer.go internal/setup/renderer_test.go
git commit -m "feat(setup): add summary text and YAML rendering with catalog.Load() round-trip validation"
```

---

### Task 4: Tool Definitions + System Prompt

**Files:**
- Create: `internal/setup/tools.go`
- Create: `internal/setup/prompt.go`

- [ ] **Step 1: Implement tools.go**

Define the Anthropic tool schemas for setup. These use the same types as `cmd/aifw-demo/upstream_real.go` but since we're in `internal/setup/`, define local copies of the Anthropic types (or use a shared type — check if there's a common package).

Actually, the Anthropic types (`anthropicTool`, etc.) are defined in `cmd/aifw-demo/upstream_real.go` which is in `package main`. They're not importable. The setup package needs its own tool definition types that the handler will convert.

```go
// internal/setup/tools.go
package setup

// SetupTool defines a tool the AI can call during setup conversations.
type SetupTool struct {
    Name        string                 `json:"name"`
    Description string                 `json:"description"`
    InputSchema map[string]any         `json:"input_schema"`
}

func SetupTools() []SetupTool
```

Returns the 8 tools: `add_tool`, `add_scope`, `add_role`, `add_topic`, `set_identity`, `add_api_key`, `get_current_config`, `validate_config`.

Each tool has a JSON Schema `input_schema` with `type: "object"`, `properties`, and `required`.

- [ ] **Step 2: Implement prompt.go**

```go
// internal/setup/prompt.go
package setup

const SystemPrompt = `You are an AI Gateway setup consultant...`
```

The full system prompt as defined in the spec.

- [ ] **Step 3: Write a simple test that tools load and have valid schemas**

```go
func TestSetupTools_AllHaveSchemas(t *testing.T) {
    tools := SetupTools()
    if len(tools) < 8 {
        t.Fatalf("expected at least 8 tools, got %d", len(tools))
    }
    for _, tool := range tools {
        if tool.Name == "" {
            t.Error("tool with empty name")
        }
        if tool.InputSchema == nil {
            t.Errorf("tool %s has nil schema", tool.Name)
        }
    }
}
```

- [ ] **Step 4: Commit**

```bash
git add internal/setup/tools.go internal/setup/prompt.go
git commit -m "feat(setup): add setup tool definitions and system prompt"
```

---

### Task 5: Conversation Manager

**Files:**
- Create: `internal/setup/conversation.go`
- Create: `internal/setup/conversation_test.go`

- [ ] **Step 1: Write failing tests with mock Claude**

```go
// internal/setup/conversation_test.go
package setup

import (
    "context"
    "testing"
)

func TestConversation_Start(t *testing.T) {
    mock := &mockLLM{responses: []string{"Hello! I'm here to help set up your AI Gateway. What does your company do?"}}
    mgr := NewConversationManager(mock, nil)
    conv, greeting, err := mgr.Start(context.Background(), "acme")
    if err != nil {
        t.Fatalf("start: %v", err)
    }
    if conv == "" {
        t.Fatal("empty conversation ID")
    }
    if greeting == "" {
        t.Fatal("empty greeting")
    }
}

func TestConversation_SendMessage(t *testing.T) {
    mock := &mockLLM{responses: []string{
        "Welcome! Tell me about your company.",
        "Great, so you have a support team. What tools do they use?",
    }}
    mgr := NewConversationManager(mock, nil)
    convID, _, _ := mgr.Start(context.Background(), "acme")
    resp, snap, err := mgr.SendMessage(context.Background(), convID, "We have a support team of 15 people")
    if err != nil {
        t.Fatalf("send: %v", err)
    }
    if resp == "" {
        t.Fatal("empty response")
    }
    // snap is the current config snapshot
    _ = snap
}

func TestConversation_ToolCallBuildsConfig(t *testing.T) {
    // Mock returns a tool_use response that adds a tool
    mock := &mockLLMWithTools{
        toolCalls: []mockToolCall{
            {Name: "add_tool", Input: map[string]any{
                "name": "ticket.read", "description": "Read a ticket",
                "side_effect": "read", "risk": "medium",
                "touches_scopes": []any{"tickets:*"},
            }},
        },
        finalText: "I've added the ticket reading tool. What else can your support team do?",
    }
    mgr := NewConversationManager(mock, nil)
    convID, _, _ := mgr.Start(context.Background(), "acme")
    _, snap, _ := mgr.SendMessage(context.Background(), convID, "They look up support tickets")
    if len(snap.Tools) != 1 {
        t.Fatalf("expected 1 tool after tool call, got %d", len(snap.Tools))
    }
    if snap.Tools[0].Name != "ticket.read" {
        t.Fatalf("expected ticket.read, got %s", snap.Tools[0].Name)
    }
}

func TestConversation_InvalidID(t *testing.T) {
    mgr := NewConversationManager(&mockLLM{}, nil)
    _, _, err := mgr.SendMessage(context.Background(), "nonexistent", "hello")
    if err == nil {
        t.Fatal("expected error for invalid conversation ID")
    }
}
```

The implementing agent must create mock types (`mockLLM`, `mockLLMWithTools`) that implement an `LLMClient` interface.

- [ ] **Step 2: Implement conversation.go**

```go
// LLMClient is the interface the conversation manager uses to call the LLM.
// In production this wraps realUpstream; in tests it's a mock.
type LLMClient interface {
    CompleteWithSetupTools(ctx context.Context, system string, messages []Message, tools []SetupTool) (*LLMResponse, error)
}

type Message struct {
    Role       string         `json:"role"`
    Content    string         `json:"content,omitempty"`
    ToolCalls  []ToolCall     `json:"tool_calls,omitempty"`
    ToolResults []ToolResult  `json:"tool_results,omitempty"`
}

type ToolCall struct {
    ID    string         `json:"id"`
    Name  string         `json:"name"`
    Input map[string]any `json:"input"`
}

type ToolResult struct {
    ToolUseID string `json:"tool_use_id"`
    Content   string `json:"content"`
    IsError   bool   `json:"is_error"`
}

type LLMResponse struct {
    Text      string     `json:"text"`
    ToolCalls []ToolCall `json:"tool_calls"`
    Done      bool       `json:"done"` // true if no more tool calls
}

type ConversationManager struct {
    mu            sync.Mutex
    conversations map[string]*Conversation
    llm           LLMClient
    logger        *slog.Logger
}

type Conversation struct {
    ID        string
    Tenant    string
    Builder   *ConfigBuilder
    Messages  []Message
    CreatedAt time.Time
}

func NewConversationManager(llm LLMClient, logger *slog.Logger) *ConversationManager

func (m *ConversationManager) Start(ctx context.Context, tenant string) (convID string, greeting string, err error)

func (m *ConversationManager) SendMessage(ctx context.Context, convID, userMessage string) (response string, config BuilderSnapshot, err error)

func (m *ConversationManager) GetConfig(convID string) (BuilderSnapshot, error)
```

`SendMessage` flow:
1. Look up conversation by ID
2. Append user message
3. Call `llm.CompleteWithSetupTools` with system prompt + conversation history + setup tools
4. If response has tool calls:
   - Execute each: parse tool name, call corresponding `builder.Add*()` method
   - Build tool results
   - Append assistant response + tool results to history
   - Call LLM again with updated history
   - Repeat until no tool calls or max 5 iterations
5. Return final text response + current config snapshot

- [ ] **Step 3: Run tests, verify pass**

- [ ] **Step 4: Commit**

```bash
git add internal/setup/conversation.go internal/setup/conversation_test.go
git commit -m "feat(setup): add conversation manager with tool-call-driven config building"
```

---

## Phase 2: HTTP Handlers + Frontend

### Task 6: Setup API Handlers

**Files:**
- Create: `internal/setup/handler.go`
- Create: `internal/setup/handler_test.go`

- [ ] **Step 1: Write handler tests**

Test each endpoint with httptest:
1. `TestHandler_Start` — POST `/api/setup/start` returns conversation_id + greeting
2. `TestHandler_Message` — POST `/api/setup/message` returns response + config snapshot
3. `TestHandler_Config` — GET `/api/setup/config/:id` returns current config
4. `TestHandler_Validate` — POST `/api/setup/validate/:id` returns validation result
5. `TestHandler_Export` — POST `/api/setup/export/:id` returns YAML files

- [ ] **Step 2: Implement handler.go**

```go
type Handler struct {
    mgr    *ConversationManager
    logger *slog.Logger
}

func NewHandler(mgr *ConversationManager, logger *slog.Logger) *Handler

func (h *Handler) RegisterRoutes(mux *http.ServeMux)
```

Endpoints:
- `POST /api/setup/start` — `{"tenant":"acme"}` → `{"conversation_id":"...", "greeting":"..."}`
- `POST /api/setup/message` — `{"conversation_id":"...", "message":"..."}` → `{"response":"...", "config": {...}}`
- `GET /api/setup/config/:id` — returns `BuilderSnapshot` JSON
- `POST /api/setup/validate/:id` — returns `{"valid": bool, "errors": [...]}`
- `POST /api/setup/export/:id` — returns `{"catalog_yaml":"...", "roles_yaml":"...", "tenant_yaml":"..."}`
- `POST /api/setup/apply/:id` — applies config (implementation depends on context — demo reloads policy, production writes to store)

The apply endpoint takes an `ApplyFunc` callback injected at handler creation time.

- [ ] **Step 3: Run tests, verify pass**

- [ ] **Step 4: Commit**

```bash
git add internal/setup/handler.go internal/setup/handler_test.go
git commit -m "feat(setup): add HTTP handlers for setup conversation API"
```

---

### Task 7: Setup Frontend

**Files:**
- Create: `web/setup/index.html`
- Create: `web/setup/setup.js`
- Create: `web/setup/setup.css`
- Create: `web/setup/embed.go`

- [ ] **Step 1: Build the HTML shell — split panel layout**

Left panel (60%): chat conversation. Right panel (40%): live config tree.

Match the existing dark SaaS design from `cmd/aifw-demo/webdemo/admin.css` and `web/dashboard/dashboard.css`.

- [ ] **Step 2: Implement setup.js**

Chat functionality:
- Start conversation via `POST /api/setup/start`
- Send messages via `POST /api/setup/message`
- Display AI responses with typing indicator
- Quick-start suggestion chips

Config preview:
- Tree view updated after each message from the `config` field in the response
- Expandable sections: Tools, Scopes, Roles, Topics, Identity

Action bar:
- Validate button → `POST /api/setup/validate/:id`
- Export YAML button → `POST /api/setup/export/:id` → download
- Apply button → `POST /api/setup/apply/:id` with confirmation

- [ ] **Step 3: Implement setup.css**

Dark theme matching existing dashboard aesthetic.

- [ ] **Step 4: Create embed.go**

```go
package setup

import "embed"

//go:embed index.html setup.js setup.css
var StaticFS embed.FS
```

Wait — `embed.go` should be in `web/setup/`, not `internal/setup/`. The pattern from the dashboard is `web/dashboard/embed.go`.

```go
// web/setup/embed.go
package setup

import "embed"

//go:embed index.html setup.js setup.css
var StaticFS embed.FS
```

- [ ] **Step 5: Commit**

```bash
git add web/setup/
git commit -m "feat(setup): add frontend with chat panel and live config preview"
```

---

## Phase 3: Integration

### Task 8: LLM Client Adapter for realUpstream

**Files:**
- Create: `cmd/aifw-demo/setup_llm.go`

The `ConversationManager` needs an `LLMClient` interface. The demo has `realUpstream` with `complete()` and `completeWithTools()`. We need an adapter that bridges them.

- [ ] **Step 1: Implement the adapter**

```go
// cmd/aifw-demo/setup_llm.go
package main

import (
    "context"
    "encoding/json"

    "github.com/aifw/aifw/internal/setup"
)

// setupLLMAdapter adapts realUpstream to the setup.LLMClient interface.
type setupLLMAdapter struct {
    up       *realUpstream
    remoteIP string
}

func (a *setupLLMAdapter) CompleteWithSetupTools(ctx context.Context, system string, messages []setup.Message, tools []setup.SetupTool) (*setup.LLMResponse, error) {
    // Convert setup.Message → anthropicMessage
    // Convert setup.SetupTool → anthropicTool
    // Call the Anthropic API directly (similar to realUpstream.completeWithTools but without authz/exec callbacks — we handle tool execution in the ConversationManager)
    // Parse response and return setup.LLMResponse
}
```

This adapter does ONE Anthropic API call per invocation (no loop — the loop is in ConversationManager). It converts between the setup package types and the Anthropic wire types.

- [ ] **Step 2: Commit**

```bash
git add cmd/aifw-demo/setup_llm.go
git commit -m "feat(setup): add LLM client adapter bridging realUpstream to setup.LLMClient"
```

---

### Task 9: Wire Setup into Demo

**Files:**
- Modify: `cmd/aifw-demo/wiring.go` — add setup components to demoRuntime
- Modify: `cmd/aifw-demo/server.go` — mount setup routes, serve frontend
- Modify: `cmd/aifw-demo/webdemo/index.html` — add Setup tab

- [ ] **Step 1: Add setup fields to demoRuntime**

```go
// In demoRuntime struct:
setupMgr     *setup.ConversationManager
setupHandler *setup.Handler
```

- [ ] **Step 2: Initialize in buildDemoRuntime**

When `realUp != nil` (Anthropic key available):
1. Create `setupLLMAdapter{up: realUp, remoteIP: "demo"}`
2. Create `setup.NewConversationManager(adapter, logger)`
3. Create `setup.NewHandler(mgr, logger)` with an `ApplyFunc` that:
   - Takes the generated YAML
   - Loads it via `catalog.Load()` and `policy.LoadRoleSet()`
   - Builds new `policy.Engine`
   - Swaps into `roleMgr` and reloads OPA

- [ ] **Step 3: Mount routes in server.go**

- Register setup handler routes on the mux
- Serve `web/setup/` static files at `/setup/` via `go:embed`

- [ ] **Step 4: Add Setup tab to index.html**

Add "Setup" link in the header nav, same pattern as the Dashboard link.

- [ ] **Step 5: Run go vet, verify existing tests still pass**

```bash
go vet ./...
go test ./cmd/aifw-demo/... -count=1
```

- [ ] **Step 6: Commit**

```bash
git add cmd/aifw-demo/wiring.go cmd/aifw-demo/server.go cmd/aifw-demo/webdemo/index.html
git commit -m "feat(demo): wire AI-guided setup with Setup tab"
```

---

### Task 10: Wire Setup into Production Daemon

**Files:**
- Modify: `cmd/aifw/wire.go`

- [ ] **Step 1: Add setup wiring**

When database and Anthropic key are configured:
1. Create LLM client adapter (similar to demo but using the daemon's upstream config)
2. Create `ConversationManager`
3. Create `Handler` with `ApplyFunc` that writes config to pgstore
4. Register routes

This is a lighter integration — the production daemon's apply writes to pgstore instead of swapping in-memory.

- [ ] **Step 2: Run go vet**

- [ ] **Step 3: Commit**

```bash
git add cmd/aifw/wire.go
git commit -m "feat: wire AI-guided setup into production daemon"
```

---

## Phase 4: Verification

### Task 11: Full Test Suite

- [ ] **Step 1: Run full test suite with race detector**

```bash
go test -race -count=1 ./...
```

- [ ] **Step 2: Run all 4 lint scripts**

- [ ] **Step 3: Run go vet**

- [ ] **Step 4: Check coverage on new packages**

```bash
go test -coverprofile=/tmp/setup_cover.out ./internal/setup/...
go tool cover -func=/tmp/setup_cover.out | grep total
```

Target: `internal/setup` ≥ 75%

- [ ] **Step 5: Fix any issues, commit**

---

### Task 12: Demo End-to-End Verification

- [ ] **Step 1: Boot demo**

```bash
make demo-up
```

- [ ] **Step 2: Verify Setup tab loads**

Open browser → Setup tab → verify split-panel layout, chat input visible.

- [ ] **Step 3: Test a conversation**

Type "We're a healthcare company with doctors and nurses. Doctors can see patient records, nurses can only see schedules."

Verify:
- AI responds conversationally
- Config preview shows tools/roles appearing in real-time
- No YAML or JSON visible in the chat

- [ ] **Step 4: Export and validate**

Click Export → verify YAML files download. The catalog YAML should load via `catalog.Load()`.

- [ ] **Step 5: Apply and verify**

Click Apply → verify new roles appear in Admin tab. Switch to Chat → verify new roles affect access control.

- [ ] **Step 6: Final commit if fixes needed**
