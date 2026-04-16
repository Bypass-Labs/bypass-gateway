// opa.go — embedded OPA policy evaluator for AI Gateway authorization.
//
// Architecture (data-driven policy pattern):
//
//	Fixed Rego rules (go:embed, audited, never modified by admin input)
//	  +
//	Role data document (JSON, generated from RoleSet, changes on admin edit)
//	  =
//	PreparedEvalQuery (compiled once, atomic-swapped on hot-reload)
//
// This pattern eliminates Rego injection by construction: admin input
// only ever lands in a JSON data document, never in Rego source.
package policy

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/storage/inmem"
)

//go:embed opa.rego
var regoTemplate string

// RegoTemplate returns the fixed Rego template for display in the admin UI.
func RegoTemplate() string { return regoTemplate }

// OPAEvaluator wraps prepared OPA queries for each authorization
// decision. It is safe for concurrent use after construction.
type OPAEvaluator struct {
	modelQuery rego.PreparedEvalQuery
	toolQuery  rego.PreparedEvalQuery
	topicQuery rego.PreparedEvalQuery
	scopeQuery rego.PreparedEvalQuery
}

// opaHolder is an atomic pointer for lock-free hot-reload.
type opaHolder struct {
	ptr atomic.Pointer[OPAEvaluator]
}

func (h *opaHolder) load() *OPAEvaluator {
	return h.ptr.Load()
}

func (h *opaHolder) store(e *OPAEvaluator) {
	h.ptr.Store(e)
}

// CompileOPA builds an OPAEvaluator from the fixed Rego template and
// a role data document (JSON bytes). The data document is the ONLY
// input that changes across hot-reloads.
func CompileOPA(ctx context.Context, roleDataJSON []byte) (*OPAEvaluator, error) {
	var roleData map[string]any
	if err := json.Unmarshal(roleDataJSON, &roleData); err != nil {
		return nil, fmt.Errorf("opa: unmarshal role data: %w", err)
	}

	store := inmem.NewFromObject(map[string]any{
		"roles": roleData,
	})

	modelQ, err := rego.New(
		rego.Query("data.aifw.authz.allow_model"),
		rego.Module("policy.rego", regoTemplate),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("opa: compile model query: %w", err)
	}

	toolQ, err := rego.New(
		rego.Query("data.aifw.authz.tool_verdict"),
		rego.Module("policy.rego", regoTemplate),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("opa: compile tool query: %w", err)
	}

	topicQ, err := rego.New(
		rego.Query("data.aifw.authz.allow_topics"),
		rego.Module("policy.rego", regoTemplate),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("opa: compile topic query: %w", err)
	}

	scopeQ, err := rego.New(
		rego.Query("data.aifw.authz.allow_scopes"),
		rego.Module("policy.rego", regoTemplate),
		rego.Store(store),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, fmt.Errorf("opa: compile scope query: %w", err)
	}

	return &OPAEvaluator{
		modelQuery: modelQ,
		toolQuery:  toolQ,
		topicQuery: topicQ,
		scopeQuery: scopeQ,
	}, nil
}

const opaEvalTimeout = 5 * time.Millisecond

// EvalModel checks model authorization. Fail-closed: errors → deny.
func (e *OPAEvaluator) EvalModel(ctx context.Context, input map[string]any) bool {
	ctx, cancel := context.WithTimeout(ctx, opaEvalTimeout)
	defer cancel()

	rs, err := e.modelQuery.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(rs) == 0 {
		return false
	}
	for _, expr := range rs[0].Expressions {
		if b, ok := expr.Value.(bool); ok {
			return b
		}
	}
	return false
}

// EvalToolCall checks whether a specific tool is allowed for a role.
// Returns one of: "allowed", "denied_explicit", "not_allowed".
// Fail-closed: errors → "not_allowed".
func (e *OPAEvaluator) EvalToolCall(ctx context.Context, input map[string]any) string {
	ctx, cancel := context.WithTimeout(ctx, opaEvalTimeout)
	defer cancel()

	rs, err := e.toolQuery.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(rs) == 0 {
		return "not_allowed"
	}

	for _, expr := range rs[0].Expressions {
		if s, ok := expr.Value.(string); ok {
			return s
		}
	}
	return "not_allowed"
}

// EvalTopics checks whether the requested topics are allowed.
// Fail-closed: errors → deny.
func (e *OPAEvaluator) EvalTopics(ctx context.Context, input map[string]any) bool {
	ctx, cancel := context.WithTimeout(ctx, opaEvalTimeout)
	defer cancel()

	rs, err := e.topicQuery.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(rs) == 0 {
		return false
	}
	for _, expr := range rs[0].Expressions {
		if b, ok := expr.Value.(bool); ok {
			return b
		}
	}
	return false
}

// EvalScopes checks whether the requested scopes are all allowed.
// Fail-closed: errors → deny.
func (e *OPAEvaluator) EvalScopes(ctx context.Context, input map[string]any) bool {
	ctx, cancel := context.WithTimeout(ctx, opaEvalTimeout)
	defer cancel()

	rs, err := e.scopeQuery.Eval(ctx, rego.EvalInput(input))
	if err != nil || len(rs) == 0 {
		return false
	}

	for _, expr := range rs[0].Expressions {
		if b, ok := expr.Value.(bool); ok {
			return b
		}
	}
	return false
}
