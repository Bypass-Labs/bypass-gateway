package main

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// productAssistantContext is the static product-docs digest shared by the
// admin assistant (handleAdminAISuggest) and the onboarding help chat
// (handleHelpChat). Handler-specific framing and tenant configuration are
// added by each caller.
const productAssistantContext = `You are the WebCook Gateway Assistant — a helpful product expert for the WebCook (WCF) AI Firewall & Gateway platform.

YOU CAN HELP WITH:
- **Product questions**: What is WebCook Gateway? How does it work? What features does it have?
- **Setup & configuration**: How to enroll devices, configure roles, set up policies, install clients
- **Role design**: Creating and adjusting RBAC roles for AI access control
- **Troubleshooting**: Why events aren't showing, how to check device connectivity, etc.

PRODUCT OVERVIEW:
WebCook Gateway is an AI firewall that enforces role-based access control (RBAC) on every AI request. It supports:
- Browser extension and desktop client for intercepting AI traffic
- Real-time DLP scanning (PII, secrets, prompt injection detection)
- Role-based enforcement (block, monitor, or allow per role)
- Fleet management with device enrollment via App ID
- Dashboard with audit trail, compliance reporting, and analytics
- Multiple AI providers (Anthropic, OpenAI, custom endpoints)

DASHBOARD PAGES — use markdown links to help users navigate:
- [Rules & enforcement](?view=rules) — configure tenant enforcement mode and review managed rules
- [Roles](?view=roles) — manage RBAC roles (models, tools, budgets, PII policy)
- [OPA Policies](?view=policies) — inspect the generated Rego template and tenant role data
- [Fleet & devices](?view=devices) — enrolled devices, connectivity, client versions
- [Audit events](?view=events) — full event log with filtering
- [Overview dashboard](?view=overview) — charts, stats, recent activity
- [Users](?view=users) — review presentation risk and activity records
- [AI Playground](?view=playground) — test prompts against current policy
- [Activity log](?view=activity) — detailed activity timeline
- [Employees](?view=employees) — review the seeded demo directory and roles`

// helpChatSteps whitelists the wizard steps the help assistant recognizes;
// anything else is answered with generic setup context.
var helpChatSteps = map[string]bool{
	"account": true, "usecases": true, "install": true,
	"security": true, "policies": true, "provider": true, "review": true,
}

// helpChatRateLimitPerMinute bounds help-chat requests from one source IP
// inside a fixed one-minute window. The wizard silently falls back to its
// local topic KB when the boundary responds 429.
const helpChatRateLimitPerMinute = 10

type helpChatRateWindow struct {
	start time.Time
	count int
}

var helpChatRateLimiter = struct {
	sync.Mutex
	byIP map[string]*helpChatRateWindow
}{byIP: map[string]*helpChatRateWindow{}}

// helpChatRateLimited records one request from ip and reports whether it
// exceeded the fixed-window rate boundary. Windows reset one minute after
// their first request.
func helpChatRateLimited(ip string, now time.Time) bool {
	if ip == "" {
		ip = "unknown"
	}
	helpChatRateLimiter.Lock()
	defer helpChatRateLimiter.Unlock()
	window, ok := helpChatRateLimiter.byIP[ip]
	if !ok || now.Sub(window.start) >= time.Minute {
		window = &helpChatRateWindow{start: now}
		helpChatRateLimiter.byIP[ip] = window
	}
	window.count++
	return window.count > helpChatRateLimitPerMinute
}

// handleHelpChat answers free-text setup questions from the onboarding wizard
// with the deployment's configured LLM, grounded in the shared product digest.
// Any authenticated onboarding user may call it; the wizard keeps its local
// topic KB for instant chip answers and as the offline fallback when no LLM
// is configured.
func (s *demoServer) handleHelpChat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	id, err := s.authOnboardingUser(r)
	if err != nil {
		if errors.Is(err, errControlPlaneUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication service unavailable"})
			return
		}
		writeDemoAuthError(w)
		return
	}
	_ = id // any authenticated onboarding user may ask for setup help

	if helpChatRateLimited(remoteIPOf(r), time.Now()) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded — try again shortly"})
		return
	}

	var req struct {
		Message string `json:"message"`
		Step    string `json:"step"`
		Lang    string `json:"lang"`
		History []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"history"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	req.Message = strings.TrimSpace(req.Message)
	if req.Message == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message required"})
		return
	}
	if len(req.Message) > 4<<10 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message is too long"})
		return
	}
	if req.Lang != "en" && req.Lang != "ru" {
		req.Lang = "en"
	}
	step := strings.TrimSpace(req.Step)
	if !helpChatSteps[step] {
		step = "generic"
	}

	// Fold the recent panel history into the single-turn prompt.
	prompt := req.Message
	if len(req.History) > 0 {
		history := req.History
		if len(history) > 6 {
			history = history[len(history)-6:]
		}
		var b strings.Builder
		b.WriteString("Previous conversation:\n")
		for _, h := range history {
			role := "user"
			if h.Role == "assistant" {
				role = "assistant"
			}
			content := h.Content
			if len(content) > 1<<10 {
				content = content[:1<<10]
			}
			b.WriteString(role + ": " + content + "\n")
		}
		b.WriteString("\nCurrent question: " + req.Message)
		prompt = b.String()
	}

	system := fmt.Sprintf(`You are the onboarding setup assistant inside the WebCook Gateway setup wizard. The user is on the '%s' step of the setup wizard (steps: account — deployment type and organization details; usecases — planning categories; install — desktop client and browser extension downloads; security — detection rules and the tenant default action; policies — draft policies and group bindings; review — what gets provisioned). Answer in 2-5 sentences, practical and specific. Answer in the language of the user's message (default English). If the question is not about WebCook Gateway or this setup, briefly redirect. Plain text only, no markdown links.

%s`, step, productAssistantContext)

	var txt string
	var llmErr error
	configured := false
	if s.rt != nil {
		mode := s.rt.Mode()
		switch {
		case (mode == modeOpenAI || mode == modeCustom) && s.rt.openaiUp != nil:
			configured = true
			txt, llmErr = s.rt.openaiUp.completeWithSystem(r.Context(), system, prompt, req.Lang)
		case s.rt.realUp != nil:
			configured = true
			txt, llmErr = s.rt.realUp.completeWithSystem(r.Context(), remoteIPOf(r), system, prompt, req.Lang)
		}
	}
	if !configured {
		// No LLM provider on this gateway; the wizard falls back to its local KB.
		msg := "The AI assistant is not configured on this gateway."
		if req.Lang == "ru" {
			msg = "ИИ-ассистент не настроен на этом шлюзе."
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": msg})
		return
	}
	if llmErr != nil {
		// Never surface a raw upstream error to the UI.
		msg := "The AI assistant is temporarily unavailable. Please try again."
		if req.Lang == "ru" {
			msg = "ИИ-ассистент временно недоступен. Попробуйте ещё раз."
		}
		writeJSON(w, 200, map[string]string{"error": msg})
		return
	}

	writeJSON(w, 200, map[string]string{"reply": txt})
}
