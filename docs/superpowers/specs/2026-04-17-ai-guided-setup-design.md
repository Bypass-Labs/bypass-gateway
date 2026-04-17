# AI-Guided Setup / Onboarding — Design Spec

*Date: 2026-04-17*
*Status: Draft*

---

## Overview

Ship a conversational AI setup experience that generates the gateway configuration (catalog, roles, tenant) through natural dialogue. The client talks to an AI consultant who asks smart questions and builds the configuration invisibly. The client sees a human-readable summary, approves, and the config goes live. Ships in both the production daemon and the sales demo.

## UX Requirement — NON-NEGOTIABLE

This is the product's front door. It must feel like talking to a knowledgeable consultant, not filling out a form or clicking through a wizard. The client talks naturally, the AI asks smart follow-ups, and the technical translation happens invisibly. No jargon, no YAML shown during the conversation, no "step 3 of 12" progress bars. The output (config files) only appears at the review/export stage, and even then with a human-readable summary alongside it.

## Decisions Log

| Decision | Choice | Rationale |
|---|---|---|
| Ships where | Production daemon + demo | Same pattern as compliance reporting |
| LLM backend | Claude Sonnet (existing upstream) | Already wired in the demo; good at tool use |
| Config building | Tool calling (Claude builds config via function calls) | Natural fit — AI decides when to add tools/roles; user never sees the calls |
| Conversation state | In-memory per session | No persistence needed; restart conversation if session dies |
| Validation | Reuse existing catalog/policy loaders | Strongest guarantee — if the existing engine accepts it, it's valid |
| Frontend | Chat + live config preview panel | Shows progress without exposing technical details |

---

## Architecture

```
┌──────────────────────────────────────────────────┐
│                  Setup UI                         │
│           web/setup/ (go:embed)                   │
│   Chat (left 60%) │ Config Preview (right 40%)    │
└────────┬──────────────────────────────┬──────────┘
         │ HTTP                         │
┌────────▼──────────────────────────────▼──────────┐
│              Setup API Layer                      │
│           internal/setup/handler.go               │
│  /api/setup/start, /message, /config,             │
│  /validate, /export, /apply                       │
└────────┬──────────────────────────────┬──────────┘
         │                              │
┌────────▼────────┐  ┌─────────────────▼──────────┐
│  Conversation    │  │     ConfigBuilder           │
│  Manager         │  │                             │
│                  │  │  Tools, Scopes, Topics,     │
│  Multi-turn      │  │  Roles, Identity, APIKeys   │
│  state tracking  │  │                             │
│  Phase detection │  │  Validate()                 │
│                  │  │  RenderSummary()            │
│                  │  │  RenderYAML()               │
└────────┬────────┘  └─────────────────────────────┘
         │
┌────────▼────────┐
│  Claude Sonnet   │
│  (tool calling)  │
│                  │
│  System prompt + │
│  setup tools     │
└─────────────────┘
```

---

## Setup Engine (`internal/setup/`)

### ConfigBuilder (`builder.go`)

Accumulates configuration from conversation via tool calls.

```go
type ConfigBuilder struct {
    mu       sync.Mutex
    Tenant   string
    Tools    []ToolDef
    Scopes   []ScopeDef
    Topics   []TopicDef
    Roles    []RoleDef
    Identity IdentityDef
    APIKeys  []APIKeyDef
    Metadata SetupMetadata
}

type ToolDef struct {
    Name          string   `json:"name" yaml:"name"`
    Description   string   `json:"description" yaml:"description"`
    SideEffect    string   `json:"side_effect" yaml:"side_effect"`       // read | write
    Risk          string   `json:"risk" yaml:"risk"`                     // low | medium | high | critical
    TouchesScopes []string `json:"touches_scopes" yaml:"touches_scopes"`
}

type ScopeDef struct {
    Pattern        string `json:"pattern" yaml:"pattern"`
    Classification string `json:"classification" yaml:"classification"` // public | internal | confidential | restricted
    PII            bool   `json:"pii" yaml:"pii"`
}

type TopicDef struct {
    ID          string `json:"id" yaml:"id"`
    Description string `json:"description" yaml:"description"`
}

type RoleDef struct {
    Name           string   `json:"name" yaml:"name"`
    ToolsAllow     []string `json:"tools_allow" yaml:"tools_allow"`
    ToolsDeny      []string `json:"tools_deny" yaml:"tools_deny"`
    ScopesAllow    []string `json:"scopes_allow" yaml:"scopes_allow"`
    ScopesDeny     []string `json:"scopes_deny" yaml:"scopes_deny"`
    TopicsDeny     []string `json:"topics_deny" yaml:"topics_deny"`
    TokensPerDay   int      `json:"tokens_per_day" yaml:"tokens_per_day"`
    RequestsPerMin int      `json:"requests_per_min" yaml:"requests_per_min"`
    PIIPolicy      string   `json:"pii_policy" yaml:"pii_policy"` // block | redact | log
}

type IdentityDef struct {
    Method   string   `json:"method" yaml:"method"` // oidc | api_key | header
    Issuers  []string `json:"issuers,omitempty" yaml:"issuers,omitempty"`
    Audience string   `json:"audience,omitempty" yaml:"audience,omitempty"`
    JWKSURLs []string `json:"jwks_urls,omitempty" yaml:"jwks_urls,omitempty"`
}

type APIKeyDef struct {
    ID    string   `json:"id" yaml:"id"`
    Sub   string   `json:"sub" yaml:"sub"`
    Roles []string `json:"roles" yaml:"roles"`
}

type SetupMetadata struct {
    CompanyName  string   `json:"company_name"`
    Industry     string   `json:"industry"`
    Compliance   []string `json:"compliance"` // soc2, hipaa, gdpr, etc.
    CreatedAt    time.Time `json:"created_at"`
}
```

Methods:
- `AddTool(t ToolDef) error` — validates name uniqueness, adds to list
- `AddScope(s ScopeDef) error` — validates pattern format, adds to list
- `AddTopic(t TopicDef) error` — validates ID uniqueness, adds to list
- `AddRole(r RoleDef) error` — validates name uniqueness, adds to list
- `SetIdentity(i IdentityDef) error` — sets identity config
- `AddAPIKey(k APIKeyDef) error` — adds API key
- `GetConfig() BuilderSnapshot` — returns current state (read-only copy)
- `Validate() []ValidationError` — cross-reference checks
- `RenderSummary() string` — human-readable text summary
- `RenderCatalogYAML() ([]byte, error)` — produces catalog.yaml
- `RenderRolesYAML() ([]byte, error)` — produces roles.yaml
- `RenderTenantYAML() ([]byte, error)` — produces tenant.yaml

### Validator (`validator.go`)

```go
type ValidationError struct {
    Field   string `json:"field"`
    Message string `json:"message"`
}

func (b *ConfigBuilder) Validate() []ValidationError
```

Checks:
1. Every tool referenced in a role exists in builder.Tools
2. Every scope referenced in a role exists in builder.Scopes
3. Every topic referenced in a role exists in builder.Topics
4. Tools that touch a scope denied by a role are flagged
5. No duplicate names (tools, scopes, roles, topics)
6. At least one role defined
7. At least one tool defined
8. Identity method is set

### Renderer (`renderer.go`)

**RenderSummary()** produces text like:

```
Configuration Summary for Acme Corp

Tools (5):
  - ticket.read — Read a support ticket (read-only, medium risk)
  - ticket.create — Create a new ticket (write, medium risk)
  - kb.search — Search the knowledge base (read-only, low risk)
  - db.query — Run a database query (read-only, high risk)
  - deploy.production — Deploy to production (write, critical risk)

Data Scopes (3):
  - tickets:* (internal)
  - kb:public (public)
  - db:* (confidential)

Roles (2):
  Support Agent:
    Allowed: ticket.read, ticket.create, kb.search
    Denied: db.query, deploy.production
    Budget: 10,000 tokens/day, 60 requests/min

  Senior Developer:
    Allowed: kb.search, db.query
    Denied: deploy.production
    Budget: 50,000 tokens/day, 120 requests/min

Identity: OIDC via https://login.acme.com/
```

**RenderCatalogYAML() / RenderRolesYAML() / RenderTenantYAML()** produce YAML that the existing `catalog.Load()`, `policy.New()`, and tenant loading code accept.

### Setup Tools for Claude (`tools.go`)

These are the Anthropic tool definitions passed to Claude during the conversation:

```go
var setupTools = []anthropicTool{
    {
        Name: "add_tool",
        Description: "Add a tool (function) that the AI can call. Call this when the user describes a capability their AI uses.",
        InputSchema: {name, description, side_effect, risk, touches_scopes[]},
    },
    {
        Name: "add_scope",
        Description: "Add a data scope (namespace) that tools access. Call this when the user describes data categories.",
        InputSchema: {pattern, classification, pii},
    },
    {
        Name: "add_role",
        Description: "Add a role with permissions. Call this when the user describes a team or user group.",
        InputSchema: {name, tools_allow[], tools_deny[], scopes_allow[], scopes_deny[], topics_deny[], tokens_per_day, requests_per_min, pii_policy},
    },
    {
        Name: "add_topic",
        Description: "Add a restricted topic. Call this when the user mentions subjects that should be off-limits.",
        InputSchema: {id, description},
    },
    {
        Name: "set_identity",
        Description: "Set the authentication method. Call this when the user describes how their users log in.",
        InputSchema: {method, issuers[], audience, jwks_urls[]},
    },
    {
        Name: "add_api_key",
        Description: "Add a static API key for service accounts.",
        InputSchema: {id, sub, roles[]},
    },
    {
        Name: "get_current_config",
        Description: "Get the current configuration you've built so far. Use this to review before presenting to the user.",
        InputSchema: {},
    },
    {
        Name: "validate_config",
        Description: "Validate the configuration for consistency. Call before finalizing.",
        InputSchema: {},
    },
}
```

### System Prompt (`prompt.go`)

```go
const setupSystemPrompt = `You are an AI Gateway setup consultant. Your job is to help 
the client configure their AI security gateway through natural conversation.

You have tools to build the configuration. Use them as the conversation progresses — 
the client will never see your tool calls, only your conversational responses.

RULES:
1. Ask ONE question at a time. Never overwhelm with multiple questions.
2. Use the client's language. Say "support team" not "role". Say "ticket system" not "tool".
3. When the client describes something their AI does, call add_tool() to register it.
4. When the client describes data categories, call add_scope() to register them.
5. When the client describes a team or group, call add_role() with their permissions.
6. NEVER show YAML, JSON, or code in your responses. Speak in plain English.
7. After discussing tools and roles, summarize what you've understood and ask to confirm.
8. Default to DENY. If the client doesn't mention a permission, it's denied.
9. For compliance mentions (SOC 2, HIPAA, GDPR), add appropriate topic restrictions.
10. Before finalizing, call validate_config() to check for issues.

CONVERSATION FLOW:
- Start by asking what the company does and which teams use AI
- For each team: what tools they use, what data they access, what they shouldn't access
- Then ask about authentication (SSO, API keys)
- Finally, summarize and confirm

Be concise, warm, and professional. Think of yourself as a security consultant 
who makes things easy.`
```

### Conversation Manager (`conversation.go`)

```go
type Conversation struct {
    ID        string
    Builder   *ConfigBuilder
    Messages  []anthropicMessage
    CreatedAt time.Time
}

type ConversationManager struct {
    mu            sync.Mutex
    conversations map[string]*Conversation
    upstream      *realUpstream  // Claude Sonnet client
    logger        *slog.Logger
}

func NewConversationManager(upstream *realUpstream, logger *slog.Logger) *ConversationManager

func (m *ConversationManager) Start(tenant string) (*Conversation, error)

func (m *ConversationManager) SendMessage(convID, userMessage string) (string, error)
```

`SendMessage` flow:
1. Append user message to conversation history
2. Call Claude with system prompt + conversation history + setup tools
3. Process any tool_use blocks: call the corresponding ConfigBuilder method
4. Send tool results back to Claude
5. Repeat until Claude responds with text (no more tool calls)
6. Append assistant response to history
7. Return the assistant's text response

---

## API Endpoints

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/setup/start` | `{tenant}` → start conversation, return `{conversation_id, greeting}` |
| POST | `/api/setup/message` | `{conversation_id, message}` → return `{response, config_snapshot}` |
| GET | `/api/setup/config/:id` | Get current config summary for a conversation |
| POST | `/api/setup/validate/:id` | Run validation, return `{valid, errors[]}` |
| POST | `/api/setup/export/:id` | Generate YAML files, return as JSON `{catalog_yaml, roles_yaml, tenant_yaml}` |
| POST | `/api/setup/apply/:id` | Apply config to running gateway |

---

## Frontend (`web/setup/`)

### Layout

Split panel:
- **Left (60%):** Chat conversation (same style as admin AI assistant)
- **Right (40%):** Live config preview tree

### Chat panel

- Message input at bottom
- User messages on right, AI responses on left
- Typing indicator while AI is thinking
- Suggested quick-start prompts: "We're a fintech company...", "We have a customer support team...", "Set up a basic developer role..."

### Config preview panel

Tree view that updates in real-time:

```
Configuration
├── Tools (3) ✓
│   ├── ticket.read
│   ├── ticket.create
│   └── kb.search
├── Data Scopes (2) ✓
│   ├── tickets:*
│   └── kb:public
├── Roles (1) ✓
│   └── support_agent
├── Topics (0)
├── Identity ○ (not configured)
└── API Keys (0)
```

- Green check = has items
- Gray circle = empty/not configured
- Expandable nodes showing details

### Action bar (bottom of right panel)

- "Validate" button → shows validation result
- "Export YAML" button → downloads files
- "Apply to Gateway" button → applies live (confirmation dialog)
- "Start Over" button → resets conversation

---

## Demo Integration

### Setup tab in demo

New tab alongside Chat, Admin, Dashboard. When opened:
- Shows a pre-seeded example conversation that built part of the Acme config
- "Start Fresh" button clears and begins a new conversation
- "Apply to Gateway" button reloads the demo's policy engine with the new config

### Sales demo flow

1. Sales engineer opens Setup tab
2. Types: "We're a healthcare company with nurses, doctors, and admin staff. Nurses use a chatbot to look up patient schedules. Doctors can access full medical records. Admin staff handles billing."
3. AI asks follow-ups, builds config in real-time (visible in right panel)
4. In 2-3 minutes, a complete config exists
5. Click "Apply to Gateway" — the new roles appear in the Admin tab
6. Switch to Chat tab, pick a "nurse" employee, try to access medical records → blocked
7. Pick a "doctor" employee, same request → allowed

---

## Testing Strategy

### Unit tests

- ConfigBuilder: add/remove tools/scopes/roles, thread safety, snapshot
- Validator: catches all 8 validation rules
- Renderer: summary text format, YAML output is valid
- YAML round-trip: generated YAML loads via `catalog.Load()` and `policy.New()`

### Integration tests

- Tool calling: mock Claude response with tool_use blocks → verify ConfigBuilder state updates
- Conversation flow: multi-turn mock conversation → verify complete config at the end
- Apply flow: generate config → load into policy engine → verify a request is correctly allowed/denied

### Handler tests

- Each endpoint returns correct HTTP status and response shape
- Invalid conversation ID → 404
- Message to completed conversation → works (can always add more)

---

## Files to Create/Modify

### New Files

| File | Purpose |
|---|---|
| `internal/setup/builder.go` | ConfigBuilder — accumulates config from conversation |
| `internal/setup/builder_test.go` | Builder unit tests |
| `internal/setup/validator.go` | Config validation |
| `internal/setup/validator_test.go` | Validator tests |
| `internal/setup/renderer.go` | Summary text + YAML rendering |
| `internal/setup/renderer_test.go` | Renderer tests including YAML round-trip |
| `internal/setup/conversation.go` | Conversation state + Claude interaction |
| `internal/setup/conversation_test.go` | Conversation tests with mock Claude |
| `internal/setup/handler.go` | HTTP handlers |
| `internal/setup/handler_test.go` | Handler tests |
| `internal/setup/tools.go` | Anthropic tool definitions for setup |
| `internal/setup/prompt.go` | System prompt |
| `web/setup/index.html` | Setup UI HTML |
| `web/setup/setup.js` | Setup UI JavaScript |
| `web/setup/setup.css` | Setup UI CSS |
| `web/setup/embed.go` | go:embed for static files |

### Modified Files

| File | Change |
|---|---|
| `cmd/aifw-demo/server.go` | Mount setup routes, add Setup tab |
| `cmd/aifw-demo/wiring.go` | Initialize ConversationManager |
| `cmd/aifw-demo/webdemo/index.html` | Add "Setup" tab link |
| `cmd/aifw/wire.go` | Initialize setup handler in production daemon |

---

## Non-Goals for v1

- Auto-discovery from OpenAPI specs / MCP manifests (v2)
- Conversation persistence across sessions (v2)
- Multi-user collaborative setup (v2)
- Template library ("start from fintech/healthcare/retail template") (v2)
- Import existing config and modify via conversation (v2)
- Voice input (v2)
- Undo/redo individual tool calls (v2)
