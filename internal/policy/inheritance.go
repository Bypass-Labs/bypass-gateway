package policy

// Deny-by-default is STRUCTURAL. A role with empty allow lists denies
// everything. Allow lists are never seeded from parents unless the parent
// explicitly declares them. If you find yourself writing code that grants
// anything when both allow and deny are empty for a given resource kind —
// stop, it is a bug. See TestEvaluate_AllEmptyRole_DeniesEverything.

import (
	"fmt"

	"github.com/aifw/aifw/internal/tenant"
)

const maxInheritanceDepth = 16

// flattenOrder returns a topologically-sorted (parents before children)
// ordering of role names. It detects cycles (ErrInheritanceCycle), missing
// extends targets (ErrInheritanceMissing), and depth > 16
// (ErrInheritanceTooDeep).
func flattenOrder(byName map[string]*Role) ([]string, error) {
	const (
		white = 0
		gray  = 1
		black = 2
	)
	color := make(map[string]int, len(byName))
	order := make([]string, 0, len(byName))
	var visit func(name string, path []string) error
	visit = func(name string, path []string) error {
		r, ok := byName[name]
		if !ok {
			return fmt.Errorf("%w: %q (from %v)", ErrInheritanceMissing, name, path)
		}
		switch color[name] {
		case black:
			return nil
		case gray:
			return fmt.Errorf("%w: path %v → %q", ErrInheritanceCycle, path, name)
		}
		color[name] = gray
		for _, parent := range r.Extends {
			if err := visit(parent, append(path, name)); err != nil {
				return err
			}
		}
		color[name] = black
		order = append(order, name)
		return nil
	}
	for name := range byName {
		if color[name] == black {
			continue
		}
		if err := visit(name, nil); err != nil {
			return nil, err
		}
	}
	// Depth cap: compute longest parent chain in topo order and fail if any
	// role exceeds the cap. Runs in O(V+E).
	depth := make(map[string]int, len(order))
	for _, name := range order {
		r := byName[name]
		d := 0
		for _, parent := range r.Extends {
			if pd, ok := depth[parent]; ok && pd+1 > d {
				d = pd + 1
			}
		}
		if d > maxInheritanceDepth {
			return nil, fmt.Errorf("%w: role %q depth %d > %d", ErrInheritanceTooDeep, name, d, maxInheritanceDepth)
		}
		depth[name] = d
	}
	return order, nil
}

// mergeParentsInto merges the effective (post-compile) fields of the listed
// parent roles into child's compiled maps/slices. Monotone-deny semantics:
// deny unions expand, allow unions are then filtered by the cumulative deny.
// The merged result is stored back into child.
func mergeParentsInto(child *Role, parents []*Role) {
	mergeStrSet(&child.modelAllow, parents, func(r *Role) map[string]struct{} { return r.modelAllow })
	mergeStrSet(&child.modelDeny, parents, func(r *Role) map[string]struct{} { return r.modelDeny })
	mergeStrSet(&child.toolAllow, parents, func(r *Role) map[string]struct{} { return r.toolAllow })
	mergeStrSet(&child.toolDeny, parents, func(r *Role) map[string]struct{} { return r.toolDeny })
	mergeStrSet(&child.topicDeny, parents, func(r *Role) map[string]struct{} { return r.topicDeny })
	// Filter allow by cumulative deny (monotone deny).
	for n := range child.modelDeny {
		delete(child.modelAllow, n)
	}
	for n := range child.toolDeny {
		delete(child.toolAllow, n)
	}
	// Scope lists: concatenate (order-insensitive; matching is any-of).
	for _, p := range parents {
		child.scopeAllow = append(child.scopeAllow, p.scopeAllow...)
		child.scopeDeny = append(child.scopeDeny, p.scopeDeny...)
	}
	// Budgets: minimum over non-zero.
	for _, p := range parents {
		child.budgets = budgetMin(child.budgets, p.budgets)
	}
	// PII: strictest (block > redact > log). Mode: strictest (block >
	// monitor > shadow). Sensitive sticky.
	for _, p := range parents {
		child.effectivePII = piiMax(child.effectivePII, p.effectivePII)
		child.effectiveMode = modeMax(child.effectiveMode, p.effectiveMode)
		if p.Sensitive {
			child.Sensitive = true
		}
	}
}

func mergeStrSet(dst *map[string]struct{}, parents []*Role, pick func(*Role) map[string]struct{}) {
	if *dst == nil {
		*dst = make(map[string]struct{})
	}
	for _, p := range parents {
		for k := range pick(p) {
			(*dst)[k] = struct{}{}
		}
	}
}

func budgetMin(a, b Budgets) Budgets {
	out := a
	if b.TokensPerDay > 0 && (out.TokensPerDay == 0 || b.TokensPerDay < out.TokensPerDay) {
		out.TokensPerDay = b.TokensPerDay
	}
	if b.RequestsPerMinute > 0 && (out.RequestsPerMinute == 0 || b.RequestsPerMinute < out.RequestsPerMinute) {
		out.RequestsPerMinute = b.RequestsPerMinute
	}
	return out
}

func piiRank(p tenant.PIIPolicy) int {
	switch p {
	case tenant.PIIBlock:
		return 3
	case tenant.PIIRedact:
		return 2
	case tenant.PIILog:
		return 1
	}
	return 0
}

func piiMax(a, b tenant.PIIPolicy) tenant.PIIPolicy {
	if piiRank(a) >= piiRank(b) {
		return a
	}
	return b
}

func modeRank(m tenant.Mode) int {
	switch m {
	case tenant.ModeBlock:
		return 3
	case tenant.ModeMonitor:
		return 2
	case tenant.ModeShadow:
		return 1
	}
	return 0
}

func modeMax(a, b tenant.Mode) tenant.Mode {
	if modeRank(a) >= modeRank(b) {
		return a
	}
	return b
}
