package policy

import (
	"context"
	"strings"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/identity"
)

// AuthorizeToolCall is the response-phase entry point (TRD §6.4 step 2).
// Pure, stateless, safe under unlimited concurrency. A denied call is a
// successful return with Verdict=Block — errors are reserved for ctx
// cancellation, nil inputs, and pin mismatches.
func (e *Engine) AuthorizeToolCall(ctx context.Context, req *ToolCallRequest) (*ToolAuthDecision, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req == nil || req.Identity == nil {
		return nil, ErrInvalidArgument
	}
	if !req.Pinned.IsZero() {
		if req.Pinned.PolicyVersion != e.policyVer || req.Pinned.CatalogVersion != e.catalogVer {
			return nil, ErrCatalogMismatch
		}
	}

	d := &ToolAuthDecision{
		Verdict:        VerdictAllow,
		PolicyVersion:  e.policyVer,
		CatalogVersion: e.catalogVer,
		VerdictSource:  "policy.v1",
	}
	var applied []string
	role, roleName, _ := e.effectiveRole(req.Identity, req.RoleNames, &applied)
	if role == nil {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonRoleNoActive)
		return d, nil
	}
	d.Role = roleName

	// 1. Tool in catalog?
	toolDecl, ok := e.cat.ToolByName(req.Tool)
	if !ok {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonToolNotInCatalog)
		return d, nil
	}
	// 2. Explicit tool deny.
	if _, denied := role.toolDeny[req.Tool]; denied {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonToolDeniedExplicit)
		return d, nil
	}
	// 3. Derived deny.
	if _, derived := role.derivedDeny[req.Tool]; derived {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonToolDeniedDerived)
		return d, nil
	}
	// 4. Allow.
	if _, allowed := role.toolAllow[req.Tool]; !allowed {
		d.Verdict = VerdictBlock
		d.ReasonCodes = append(d.ReasonCodes, ReasonToolNotAllowed)
		return d, nil
	}
	// 5. Enum argument check.
	for _, argDecl := range toolDecl.Arguments {
		if argDecl.Type != catalog.ArgEnum {
			continue
		}
		v, provided := req.Args[argDecl.Name]
		if !provided {
			continue
		}
		matched := false
		for _, allowed := range argDecl.Values {
			if v == allowed {
				matched = true
				break
			}
		}
		if !matched {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonEnumArgRejected)
			return d, nil
		}
	}
	// 6. Per-touches-scopes: interpolate, tokenize, authorize. Patterns
	//    with wildcard segments cannot be materialized into a concrete
	//    resource string — they're recorded as matched-by-pattern (checking
	//    that the role's scopeAllow covers the pattern) via
	//    patternCoveredByRole.
	for _, touched := range toolDecl.TouchesScopes {
		if strings.Contains(touched, "*") {
			// Wildcard touches-scope: check it structurally against the
			// role's scopeAllow (pattern-on-pattern coverage).
			if !roleCoversCatalogPattern(role, touched) {
				d.Verdict = VerdictBlock
				d.ReasonCodes = append(d.ReasonCodes, ReasonScopeNoAllowMatch)
				d.MissingScopes = append(d.MissingScopes, touched)
				return d, nil
			}
			d.MatchedScopes = append(d.MatchedScopes, touched)
			continue
		}
		resolved, ok := interpolateCatalogPattern(touched, req.Identity.Sub, req.Identity.Tenant, req.Identity.Attributes)
		if !ok {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonScopeEmptyInterp)
			d.MissingScopes = append(d.MissingScopes, touched)
			return d, nil
		}
		segs, err := tokenizeResource(resolved)
		if err != nil {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonScopeInvalidResource)
			return d, nil
		}
		if !authorizeScopeAccess(segs, req.Identity, role, e.cat, touched, d) {
			return d, nil
		}
	}
	// 7. Per-resource checks from caller-extracted arguments.
	for _, res := range req.Resources {
		segs, err := tokenizeResource(res)
		if err != nil {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonScopeInvalidResource)
			return d, nil
		}
		for i := 0; i+1 < len(segs); i++ {
			if segs[i] == "tenant" && segs[i+1] != req.Identity.Tenant {
				d.Verdict = VerdictBlock
				d.ReasonCodes = append(d.ReasonCodes, ReasonScopeCrossTenant)
				return d, nil
			}
		}
		if !authorizeScopeAccess(segs, req.Identity, role, e.cat, res, d) {
			return d, nil
		}
	}
	if d.Verdict == VerdictAllow {
		d.ReasonCodes = append(d.ReasonCodes, ReasonAllow)
	}
	return d, nil
}

// authorizeScopeAccess validates a tokenized request against the role's
// scope allow/deny. On denial, mutates d.Verdict/ReasonCodes/MissingScopes
// and returns false.
func authorizeScopeAccess(segs []string, id *identity.Identity, role *Role, cat *catalog.Catalog, label string, d *ToolAuthDecision) bool {
	for _, dp := range role.scopeDeny {
		if dp.Match(segs, id, cat) {
			d.Verdict = VerdictBlock
			d.ReasonCodes = append(d.ReasonCodes, ReasonScopeDeniedExplicit)
			return false
		}
	}
	// Synthetic multi-role composites must match an allow pattern in EVERY
	// group (AND across roles, OR within a role) — most-restrictive. Single
	// (non-composite) roles use the flat scopeAllow list unchanged.
	if role.scopeAllowGroups != nil {
		var matchedRaws []string
		for _, group := range role.scopeAllowGroups {
			matched := false
			for _, ap := range group {
				if ap.Match(segs, id, cat) {
					matchedRaws = append(matchedRaws, ap.Raw)
					matched = true
					break
				}
			}
			if !matched {
				d.Verdict = VerdictBlock
				d.ReasonCodes = append(d.ReasonCodes, ReasonScopeNoAllowMatch)
				d.MissingScopes = append(d.MissingScopes, label)
				return false
			}
		}
		d.MatchedScopes = append(d.MatchedScopes, matchedRaws...)
		return true
	}
	for _, ap := range role.scopeAllow {
		if ap.Match(segs, id, cat) {
			d.MatchedScopes = append(d.MatchedScopes, ap.Raw)
			return true
		}
	}
	d.Verdict = VerdictBlock
	d.ReasonCodes = append(d.ReasonCodes, ReasonScopeNoAllowMatch)
	d.MissingScopes = append(d.MissingScopes, label)
	return false
}

// roleCoversCatalogPattern returns true iff the role's scopeAllow contains
// at least one pattern that, under the wildcard-interpolation coverage
// view, covers the given catalog pattern AND no scopeDeny does.
func roleCoversCatalogPattern(role *Role, catPat string) bool {
	abs := patternSegsForCoverage(catPat)
	for _, dp := range role.scopeDeny {
		if patternCoversPattern(dp, abs) {
			return false
		}
	}
	// Synthetic multi-role composites: every group must cover the pattern
	// (AND across roles) — most-restrictive. Single roles use scopeAllow.
	if role.scopeAllowGroups != nil {
		for _, group := range role.scopeAllowGroups {
			covered := false
			for _, ap := range group {
				if patternCoversPattern(ap, abs) {
					covered = true
					break
				}
			}
			if !covered {
				return false
			}
		}
		return true
	}
	for _, ap := range role.scopeAllow {
		if patternCoversPattern(ap, abs) {
			return true
		}
	}
	return false
}

// interpolateCatalogPattern materializes a non-wildcard catalog pattern into
// a concrete resource string by resolving ${sub}/${tenant}/${attributes.X}.
// Returns ("", false) if any interpolation is empty or would smuggle meta
// characters.
func interpolateCatalogPattern(raw, sub, tenantName string, attrs map[string]string) (string, bool) {
	if raw == "" {
		return "", false
	}
	var out strings.Builder
	out.Grow(len(raw))
	i := 0
	for i < len(raw) {
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			end := strings.IndexByte(raw[i:], '}')
			if end < 0 {
				return "", false
			}
			body := raw[i+2 : i+end]
			var v string
			switch body {
			case "sub":
				v = sub
			case "tenant":
				v = tenantName
			default:
				const pfx = "attributes."
				if !strings.HasPrefix(body, pfx) {
					return "", false
				}
				v = attrs[body[len(pfx):]]
			}
			if v == "" {
				return "", false
			}
			if !isValidInterpValue(v) {
				return "", false
			}
			out.WriteString(v)
			i += end + 1
			continue
		}
		out.WriteByte(raw[i])
		i++
	}
	return out.String(), true
}
