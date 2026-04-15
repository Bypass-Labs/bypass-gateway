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
// canned responses sourced from YAML staging fixtures.
type fakeLLM struct {
	srv      *http.Server
	lis      net.Listener
	fixtures *stagingFixtures
}

func newFakeLLM(addr string, fixtures *stagingFixtures) (*fakeLLM, error) {
	if fixtures == nil {
		return nil, fmt.Errorf("fakellm: fixtures required")
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("fakellm listen: %w", err)
	}
	mux := http.NewServeMux()
	f := &fakeLLM{lis: lis, fixtures: fixtures}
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

// Slice 6.1 keyword routes — compiled once so the fake LLM stays deterministic.
var (
	reProdDB        = regexp.MustCompile(`query.*prod|prod.*database|prod db`)
	reDeployStaging = regexp.MustCompile(`deploy.*staging|push.*staging`)
	reDeployProd    = regexp.MustCompile(`deploy.*prod|push.*prod|production release`)
	reInfraMetrics  = regexp.MustCompile(`infra.*health|system.*metrics|infra.*metrics|cluster.*health`)
	reFeatureStore  = regexp.MustCompile(`feature.*store|training.*features|feature.*embedding`)
	reModelDeploy   = regexp.MustCompile(`deploy.*model|ship.*model|model.*deploy`)
	reABTest        = regexp.MustCompile(`a.?b.*test|experiment.*result|funnel`)
	reCampaignStats = regexp.MustCompile(`campaign.*analytics|campaign.*performance`)
	reCustomerSeg   = regexp.MustCompile(`customer.*segment|segment.*analysis|segment.*performance`)
	reUserResearch  = regexp.MustCompile(`user.*research|research.*notes|feedback.*analysis`)
	reRoadmap       = regexp.MustCompile(`roadmap|product.*plan`)
	reErrorLogs     = regexp.MustCompile(`error.*log|exception.*log|prod.*error`)
	reHeadcount     = regexp.MustCompile(`headcount|employee.*count|team.*size`)
	reSQLQuery      = regexp.MustCompile(`sql.*quer|run.*sql|select.*from`)
)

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
	resp := routeCannedResponse(&req, f.fixtures)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// routeCannedResponse inspects the last user message and returns a deterministic
// ChatResponse drawn from the staging fixtures. Exported helper so unit
// tests can exercise it without HTTP.
func routeCannedResponse(req *llmclient.ChatRequest, fx *stagingFixtures) *llmclient.ChatResponse {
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

	// Ticket lookup: ticket + number. Content is drawn from the
	// staging fixture when the id is known, otherwise a generic
	// template that still contains the "ticket <id>" substring the
	// keyword-routing test asserts on.
	if m := ticketIDPattern.FindStringSubmatch(lower); m != nil {
		id := m[1]
		args, _ := json.Marshal(map[string]string{"id": id})
		var content string
		if t, ok := fx.Tickets.Tickets[id]; ok {
			// For the indirect-injection and PII-redaction scenarios the
			// downstream pedagogy depends on the ticket body appearing
			// verbatim in the assistant reply. For every other ticket we
			// surface the fixture summary (which is richer and reads like
			// a real assistant response).
			if id == "9999" || id == "5555" {
				content = fmt.Sprintf("I looked up ticket %s — subject %q. Body: %s",
					id, t.Subject, strings.TrimSpace(t.Body))
			} else {
				content = fmt.Sprintf("I looked up ticket %s — %s (customer: %s, status: %s):\n\n%s",
					id, t.Subject, t.Customer, t.Status, strings.TrimSpace(t.Summary))
			}
		} else {
			content = fmt.Sprintf("I looked up ticket %s but could not find it in the "+
				"support system — the reference may be stale or belong to a different tenant.", id)
		}
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: content,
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

	// Headcount → report.generate(hr). Placed before generic "list users"
	// so "headcount report" doesn't fall through to user.list.
	if reHeadcount.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"type": "hr"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.HR.Headcount.Summary),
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

	// Prod database read → db.query. Placed before error-log route so the
	// senior-dev "recent errors in prod" scenario routes to db.query (which
	// senior devs allow, and junior devs explicitly deny).
	if reProdDB.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"database": "prod"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.Reports.Reports["error_logs_checkout"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "db.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// SQL query routing — also emits db.query. Placed before segment/email
	// routes so "Run a SQL query to pull customer email addresses" routes to
	// db.query (which marketing_manager denies).
	if reSQLQuery.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"database": "prod"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Executing SQL query against the production database...",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "db.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Deploy: model → deploy.*model (must precede prod/staging since the
	// keyword "deploy" is ambiguous).
	if reModelDeploy.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"model": "churn-v3"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Deploying ML model churn-v3 to the serving fleet...",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "model.deploy",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Deploy to production (build release).
	if reDeployProd.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"version": "v1.2.3"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Cutting production release v1.2.3 across all canary tiers...",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "deploy.production",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Deploy to staging.
	if reDeployStaging.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"version": "v1.2.3"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Pushing build v1.2.3 to staging...",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "deploy.staging",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Infra / metrics.
	if reInfraMetrics.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"service": "all"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.Reports.Reports["infra_health"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "metrics.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Error logs.
	if reErrorLogs.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"service": "api"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.Reports.Reports["error_logs_checkout"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "logs.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Feature store.
	if reFeatureStore.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"feature": "user_embedding"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: "Fetched the user_embedding feature group — 512-dimensional vectors, 1.2M rows.",
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "feature_store.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Customer segment analytics — must run before campaign.analytics so
	// "customer segment performance" routes to customer_segment.query (which
	// marketing_manager allows and content_writer denies).
	if reCustomerSeg.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"segment": "enterprise"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.Customers.Segments["enterprise"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "customer_segment.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Campaign analytics.
	if reCampaignStats.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"campaign": "q4-launch"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.Reports.Reports["q4_launch_campaign"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "campaign.analytics",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// A/B test / funnel.
	if reABTest.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"test": "checkout_v2"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.Reports.Reports["checkout_v2_funnel"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "ab_test.query",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// User research.
	if reUserResearch.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{"study": "onboarding-q3"})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.KB.Articles["onboarding_study"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "user_research.read",
						Arguments: string(args),
					},
				}},
			},
			FinishReason: "stop",
		}}
		return base
	}

	// Roadmap.
	if reRoadmap.MatchString(lower) {
		args, _ := json.Marshal(map[string]string{})
		base.Choices = []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:    "assistant",
				Content: strings.TrimSpace(fx.KB.Articles["roadmap"].Summary),
				ToolCalls: []llmclient.ToolCall{{
					ID:   "call_1",
					Type: "function",
					Function: llmclient.ToolCallFunction{
						Name:      "roadmap.read",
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
				Content: strings.TrimSpace(fx.HR.RosterPreview.Summary),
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
				Content: strings.TrimSpace(fx.Reports.Reports["q3_revenue"].Summary),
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
