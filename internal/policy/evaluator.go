package policy

import (
	"context"
	"fmt"
	"strings"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/policy/abac"
	"github.com/aifw/aifw/internal/tenant"
)

// Engine is the immutable, concurrent-safe policy engine.
type Engine struct {
	cat     *catalog.Catalog
	roleSet *RoleSet
	roles   map[string]*Role // fully compiled, flattened

	policyVer  string
	catalogVer string
}

// New binds a RoleSet to a Catalog and returns a compiled Engine. All
// scope patterns, ABAC predicates, and derived-deny sets are computed here
// so that Evaluate is allocation-minimal.
func New(ctx context.Context, cat *catalog.Catalog, rs *RoleSet) (*Engine, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cat == nil || rs == nil {
		return nil, fmt.Errorf("%w: nil catalog or roleset", ErrInvalidArgument)
	}
	zero := [32]byte{}
	if rs.catalogHash != zero && rs.catalogHash != cat.HashFull() {
		return nil, ErrCatalogMismatch
	}

	// 1. Validate each role's raw references against the catalog.
	for i := range rs.roles {
		r := &rs.roles[i]
		if err := validateRoleAgainstCatalog(r, cat); err != nil {
			return nil, err
		}
	}

	// 2. Topological order for inheritance.
	order, err := flattenOrder(rs.byName)
	if err != nil {
		return nil, err
	}

	// 3. Compile in topo order: self fields + parent merge + compile ABAC +
	//    compile scope patterns + derived deny.
	compiled := make(map[string]*Role, len(rs.roles))
	for _, name := range order {
		src := rs.byName[name]
		r := &Role{
			Name:      src.Name,
			Extends:   append([]string(nil), src.Extends...),
			Sensitive: src.Sensitive,
			When:      src.When,
			Perms:     src.Perms,
		}
		// Start from self's raw lists.
		r.modelAllow = toSet(src.Perms.Models.Allow)
		r.modelDeny = toSet(src.Perms.Models.Deny)
		r.toolAllow = toSet(src.Perms.Tools.Allow)
		r.toolDeny = toSet(src.Perms.Tools.Deny)
		r.topicDeny = toSet(src.Perms.Topics.Deny)
		r.budgets = src.Perms.Budgets
		r.effectivePII = src.Perms.PIIPolicy
		r.effectiveMode = src.Perms.Mode

		// Compile scope patterns.
		for _, pat := range src.Perms.DataScopes.Allow {
			sp, err := compileScopePattern(pat, cat)
			if err != nil {
				return nil, fmt.Errorf("%w: role %q allow %q: %v", ErrInvalidPattern, src.Name, pat, err)
			}
			r.scopeAllow = append(r.scopeAllow, sp)
		}
		for _, pat := range src.Perms.DataScopes.Deny {
			sp, err := compileScopePattern(pat, cat)
			if err != nil {
				return nil, fmt.Errorf("%w: role %q deny %q: %v", ErrInvalidPattern, src.Name, pat, err)
			}
			r.scopeDeny = append(r.scopeDeny, sp)
		}

		// Parents (already compiled in topo order).
		parents := make([]*Role, 0, len(src.Extends))
		for _, p := range src.Extends {
			parents = append(parents, compiled[p])
		}
		mergeParentsInto(r, parents)

		// ABAC: parent's when && self's when.
		pred, err := abac.Parse(src.When, catalogOracle{cat: cat})
		if err != nil {
			return nil, wrapABAC(err, src.Name)
		}
		r.whenPred = pred
		// Conjunction with parents.
		for _, p := range parents {
			if p.whenPred != nil {
				if r.whenPred == nil {
					r.whenPred = p.whenPred
				} else {
					r.whenPred = &abac.Node{Kind: abac.KindAnd, Lhs: p.whenPred, Rhs: r.whenPred}
				}
			}
		}
		// If self's effectiveMode/PII weren't set, inherit strictest from parents.
		// (Already handled inside mergeParentsInto's strictest merge.)

		// Derived deny from scope deny ∩ catalog touches_scopes.
		r.derivedDeny = computeDerivedToolDeny(r.scopeDeny, cat)
		// A tool explicitly denied is already denied; derived on top is safe.

		compiled[name] = r
	}

	// 4. Defaults.
	for _, r := range compiled {
		if r.effectivePII == "" {
			r.effectivePII = tenant.PIIBlock
		}
		if r.effectiveMode == "" {
			r.effectiveMode = tenant.ModeBlock
		}
	}

	return &Engine{
		cat:        cat,
		roleSet:    rs,
		roles:      compiled,
		policyVer:  rs.Version,
		catalogVer: cat.Version(),
	}, nil
}

func wrapABAC(err error, role string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: role %q: %v", ErrABACParse, role, err)
}

func toSet(xs []string) map[string]struct{} {
	if len(xs) == 0 {
		return map[string]struct{}{}
	}
	m := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		m[x] = struct{}{}
	}
	return m
}

// validateRoleAgainstCatalog checks that tool names and scope patterns
// referenced by the role are all declared in the catalog.
func validateRoleAgainstCatalog(r *Role, cat *catalog.Catalog) error {
	for _, t := range r.Perms.Tools.Allow {
		if _, ok := cat.ToolByName(t); !ok {
			return fmt.Errorf("%w: role %q allow %q", ErrToolNotInCatalog, r.Name, t)
		}
	}
	for _, t := range r.Perms.Tools.Deny {
		if _, ok := cat.ToolByName(t); !ok {
			return fmt.Errorf("%w: role %q deny %q", ErrToolNotInCatalog, r.Name, t)
		}
	}
	for _, p := range r.Perms.DataScopes.Allow {
		if _, ok := cat.ScopeByPattern(p); !ok {
			return fmt.Errorf("%w: role %q allow %q", ErrScopeNotInCatalog, r.Name, p)
		}
	}
	for _, p := range r.Perms.DataScopes.Deny {
		if _, ok := cat.ScopeByPattern(p); !ok {
			return fmt.Errorf("%w: role %q deny %q", ErrScopeNotInCatalog, r.Name, p)
		}
	}
	for _, id := range r.Perms.Topics.Deny {
		if _, ok := cat.TopicByID(id); !ok {
			return fmt.Errorf("%w: role %q topic deny %q", ErrInvalidRole, r.Name, id)
		}
	}
	for _, m := range r.Perms.Models.Allow {
		if _, ok := cat.ModelByID(m); !ok {
			return fmt.Errorf("%w: role %q model allow %q", ErrInvalidRole, r.Name, m)
		}
	}
	for _, m := range r.Perms.Models.Deny {
		if _, ok := cat.ModelByID(m); !ok {
			return fmt.Errorf("%w: role %q model deny %q", ErrInvalidRole, r.Name, m)
		}
	}
	return nil
}

// catalogOracle adapts a *catalog.Catalog to abac.AttrOracle.
type catalogOracle struct{ cat *catalog.Catalog }

func (o catalogOracle) HasAttribute(key string) bool {
	_, ok := o.cat.AttrByKey(key)
	return ok
}
func (o catalogOracle) IsOrdered(key string) bool {
	a, ok := o.cat.AttrByKey(key)
	return ok && a.Ordered
}

// identityOracle adapts *identity.Identity + *catalog.Catalog to
// abac.ValueOracle.
type identityOracle struct {
	id  *identity.Identity
	cat *catalog.Catalog
}

func (o identityOracle) Sub() string    { return o.id.Sub }
func (o identityOracle) Tenant() string { return o.id.Tenant }
func (o identityOracle) Attribute(key string) string {
	return o.id.Attributes[key]
}
func (o identityOracle) OrderedIndex(key, value string) int {
	a, ok := o.cat.AttrByKey(key)
	if !ok || !a.Ordered {
		return -1
	}
	for i, v := range a.Values {
		if v == value {
			return i
		}
	}
	return -1
}

// Versions returns the current engine versions for observability + pin.
func (e *Engine) Versions() SessionPin {
	return SessionPin{PolicyVersion: e.policyVer, CatalogVersion: e.catalogVer}
}

// effectiveRole composes active roles for a single request under the
// most-restrictive rule. Returns nil if no active role remains.
// effectiveRole resolves the composed role plus a display name and the list of
// real active role names. The display name may be a non-resolvable "synthetic:"
// label for multi-role composition, so callers that re-authorize later (the
// response phase) MUST pass the returned active names — not the display name —
// back as RoleNames.
func (e *Engine) effectiveRole(id *identity.Identity, roleNames []string, applied *[]string) (*Role, string, []string) {
	oracle := identityOracle{id: id, cat: e.cat}
	active := make([]*Role, 0, len(roleNames))
	for _, name := range roleNames {
		r, ok := e.roles[name]
		if !ok {
			*applied = append(*applied, "role_unknown:"+name)
			continue
		}
		if !abac.Eval(r.whenPred, oracle) {
			*applied = append(*applied, "role_abac_false:"+name)
			continue
		}
		active = append(active, r)
	}
	if len(active) == 0 {
		return nil, "", nil
	}
	if len(active) == 1 {
		return active[0], active[0].Name, []string{active[0].Name}
	}
	// Multi-role composition.
	synth := &Role{Name: "", derivedDeny: map[string]struct{}{}}
	// Start with intersect = first role's allow; union = first role's deny.
	synth.modelAllow = copySet(active[0].modelAllow)
	synth.toolAllow = copySet(active[0].toolAllow)
	synth.modelDeny = copySet(active[0].modelDeny)
	synth.toolDeny = copySet(active[0].toolDeny)
	synth.topicDeny = copySet(active[0].topicDeny)
	// Scope allows are INTERSECTED across roles (most-restrictive): keep one
	// group per active role rather than flattening into a single union list.
	synth.scopeAllowGroups = make([][]*ScopePattern, 0, len(active))
	synth.scopeAllowGroups = append(synth.scopeAllowGroups, active[0].scopeAllow)
	synth.scopeDeny = append([]*ScopePattern(nil), active[0].scopeDeny...)
	for k := range active[0].derivedDeny {
		synth.derivedDeny[k] = struct{}{}
	}
	synth.budgets = active[0].budgets
	synth.effectivePII = active[0].effectivePII
	synth.effectiveMode = active[0].effectiveMode
	synth.Sensitive = active[0].Sensitive
	names := []string{active[0].Name}
	for _, r := range active[1:] {
		intersectSet(synth.modelAllow, r.modelAllow)
		intersectSet(synth.toolAllow, r.toolAllow)
		for k := range r.modelDeny {
			synth.modelDeny[k] = struct{}{}
		}
		for k := range r.toolDeny {
			synth.toolDeny[k] = struct{}{}
		}
		for k := range r.topicDeny {
			synth.topicDeny[k] = struct{}{}
		}
		for k := range r.derivedDeny {
			synth.derivedDeny[k] = struct{}{}
		}
		synth.scopeAllowGroups = append(synth.scopeAllowGroups, r.scopeAllow)
		synth.scopeDeny = append(synth.scopeDeny, r.scopeDeny...)
		synth.budgets = budgetMin(synth.budgets, r.budgets)
		synth.effectivePII = piiMax(synth.effectivePII, r.effectivePII)
		synth.effectiveMode = modeMax(synth.effectiveMode, r.effectiveMode)
		if r.Sensitive {
			synth.Sensitive = true
		}
		names = append(names, r.Name)
	}
	// Final allow filter by cumulative deny.
	for k := range synth.modelDeny {
		delete(synth.modelAllow, k)
	}
	for k := range synth.toolDeny {
		delete(synth.toolAllow, k)
	}
	return synth, "synthetic:" + strings.Join(names, ","), names
}

func copySet(in map[string]struct{}) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for k := range in {
		out[k] = struct{}{}
	}
	return out
}

func intersectSet(dst, other map[string]struct{}) {
	for k := range dst {
		if _, ok := other[k]; !ok {
			delete(dst, k)
		}
	}
}

// Evaluate runs the request-phase checks in TRD §6.7 order.
func (e *Engine) Evaluate(ctx context.Context, id *identity.Identity, req *Request) (*Decision, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id == nil || req == nil {
		return nil, ErrInvalidArgument
	}
	if req.RequirePin && req.PinnedVersions.IsZero() {
		return nil, ErrPinMissing
	}
	if !req.PinnedVersions.IsZero() {
		if req.PinnedVersions.PolicyVersion != e.policyVer || req.PinnedVersions.CatalogVersion != e.catalogVer {
			return nil, ErrCatalogMismatch
		}
	}
	d := &Decision{
		Verdict:        VerdictAllow,
		PolicyVersion:  e.policyVer,
		CatalogVersion: e.catalogVer,
		VerdictSource:  "policy.v1",
	}

	role, roleName, roleList := e.effectiveRole(id, req.RoleNames, &d.AppliedRules)
	if role == nil {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonRoleNoActive)
		return d, nil
	}
	d.Role = roleName
	d.Roles = roleList
	d.Budgets = role.budgets
	d.Mode = role.effectiveMode
	d.PIIPolicy = role.effectivePII

	// Step 4: model.
	if req.Model != "" {
		if _, denied := role.modelDeny[req.Model]; denied {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonModelDenied)
			d.AppliedRules = append(d.AppliedRules, "model_denied:"+req.Model)
			return d, nil
		}
		if _, allowed := role.modelAllow[req.Model]; !allowed {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonModelDenied)
			d.AppliedRules = append(d.AppliedRules, "model_no_allow:"+req.Model)
			return d, nil
		}
	}

	// Step 5: tool filter.
	if cap(d.AllowedTools) < len(req.Tools) {
		d.AllowedTools = make([]string, 0, len(req.Tools))
	}
	if cap(d.StrippedTools) < len(req.Tools) {
		d.StrippedTools = make([]string, 0, len(req.Tools))
	}
	for i := range req.Tools {
		name := req.Tools[i].Name
		if _, ok := e.cat.ToolByName(name); !ok {
			d.StrippedTools = append(d.StrippedTools, name)
			d.ReasonCodes = appendReason(d.ReasonCodes, ReasonToolNotInCatalog)
			continue
		}
		if _, denied := role.toolDeny[name]; denied {
			d.StrippedTools = append(d.StrippedTools, name)
			d.ReasonCodes = appendReason(d.ReasonCodes, ReasonToolDeniedExplicit)
			continue
		}
		if _, derived := role.derivedDeny[name]; derived {
			d.StrippedTools = append(d.StrippedTools, name)
			d.ReasonCodes = appendReason(d.ReasonCodes, ReasonToolDeniedDerived)
			continue
		}
		if _, allowed := role.toolAllow[name]; !allowed {
			d.StrippedTools = append(d.StrippedTools, name)
			d.ReasonCodes = appendReason(d.ReasonCodes, ReasonToolNotAllowed)
			continue
		}
		d.AllowedTools = append(d.AllowedTools, name)
	}
	if req.ToolsRequired && len(d.AllowedTools) == 0 && len(req.Tools) > 0 {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonToolsRequiredEmpty)
		return d, nil
	}

	// Step 6: topics.
	for _, t := range req.Topics {
		if _, denied := role.topicDeny[t]; denied {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonTopicDenied)
			d.AppliedRules = append(d.AppliedRules, "topic_denied:"+t)
			return d, nil
		}
	}

	// Step 7: scope access.
	for _, sa := range req.ScopeAccesses {
		for _, res := range sa.Scopes {
			segs, err := tokenizeResource(res)
			if err != nil {
				d.Verdict = VerdictBlock
				d.ReasonCodes = append(d.ReasonCodes, ReasonScopeInvalidResource)
				return d, nil
			}
			if !checkScopeAccess(segs, id, role, e.cat, d) {
				return d, nil
			}
		}
	}

	// Mode hints (trailing, not outcome-changing).
	if d.Verdict == VerdictAllow {
		d.ReasonCodes = append(d.ReasonCodes, ReasonAllow)
		switch d.Mode {
		case tenant.ModeShadow:
			d.ReasonCodes = append(d.ReasonCodes, ReasonModeShadow)
		case tenant.ModeMonitor:
			d.ReasonCodes = append(d.ReasonCodes, ReasonModeMonitor)
		}
	}
	return d, nil
}

// checkScopeAccess returns true if the given tokenized resource is allowed,
// mutating d.Verdict/ReasonCodes on denial and returning false in that case.
func checkScopeAccess(segs []string, id *identity.Identity, role *Role, cat *catalog.Catalog, d *Decision) bool {
	// Cross-tenant guard: if any "tenant:X" segment appears, X must equal
	// id.Tenant.
	for i := 0; i+1 < len(segs); i++ {
		if segs[i] == "tenant" {
			if segs[i+1] != id.Tenant {
				d.Verdict = VerdictBlock
				d.ReasonCodes = append(d.ReasonCodes, ReasonScopeCrossTenant)
				return false
			}
		}
	}
	// Deny wins.
	for _, dp := range role.scopeDeny {
		if dp.Match(segs, id, cat) {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonScopeDeniedExplicit)
			return false
		}
	}
	// Require an allow match. For synthetic multi-role composites, the
	// resource must match at least one allow pattern in EVERY group (AND
	// across roles, OR within a role) — the most-restrictive rule. Single
	// (non-composite) roles use the flat scopeAllow list unchanged.
	if role.scopeAllowGroups != nil {
		for _, group := range role.scopeAllowGroups {
			matched := false
			for _, ap := range group {
				if ap.Match(segs, id, cat) {
					matched = true
					break
				}
			}
			if !matched {
				d.Verdict = VerdictBlock
				d.ReasonCodes = append(d.ReasonCodes, ReasonScopeNoAllowMatch)
				return false
			}
		}
		return true
	}
	for _, ap := range role.scopeAllow {
		if ap.Match(segs, id, cat) {
			return true
		}
	}
	d.Verdict = VerdictBlock
	d.ReasonCodes = append(d.ReasonCodes, ReasonScopeNoAllowMatch)
	return false
}

// appendReason adds a reason code only if it is not already present. Keeps
// the stripped-tool reason list deduped when the same deny fires multiple
// times.
func appendReason(xs []ReasonCode, r ReasonCode) []ReasonCode {
	for _, x := range xs {
		if x == r {
			return xs
		}
	}
	return append(xs, r)
}
