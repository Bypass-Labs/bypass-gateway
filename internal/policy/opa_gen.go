// opa_gen.go — generates the OPA data document from the current RoleSet.
//
// The generated JSON is a map of role name → {models_allow, tools_allow,
// tools_deny, scopes_allow, scopes_deny, topics_deny}. This is the ONLY
// data that changes when an admin edits a role. The Rego rules are fixed.
package policy

import (
	"encoding/json"

	"github.com/aifw/aifw/internal/catalog"
)

// opaRoleData is the JSON shape for a single role in the OPA data
// document. OPA sees this as data.roles["role_name"].
type opaRoleData struct {
	ModelsAllow []string `json:"models_allow"`
	ToolsAllow  []string `json:"tools_allow"`
	ToolsDeny   []string `json:"tools_deny"`
	ScopesAllow []string `json:"scopes_allow"`
	ScopesDeny  []string `json:"scopes_deny"`
	TopicsDeny  []string `json:"topics_deny"`
}

// GenerateOPAData converts a slice of Roles into the JSON data document
// that OPA consumes. The result is a JSON object keyed by role name.
//
// Callers pass RAW roles whose compiled derivedDeny field is not populated
// (only compiled Engine roles carry it), so the derived tool-deny set is
// recomputed here from each role's scope-deny patterns against cat — using
// the same computeDerivedToolDeny helper the Engine uses. This keeps the
// generated OPA data's tools_deny in sync with the Go engine's effective
// deny set.
func GenerateOPAData(roles []Role, cat *catalog.Catalog) ([]byte, error) {
	m := make(map[string]*opaRoleData, len(roles))
	for i := range roles {
		r := &roles[i]
		rd := &opaRoleData{
			ModelsAllow: nonNil(r.Perms.Models.Allow),
			ToolsAllow:  nonNil(r.Perms.Tools.Allow),
			ToolsDeny:   nonNil(r.Perms.Tools.Deny),
			ScopesAllow: nonNil(r.Perms.DataScopes.Allow),
			ScopesDeny:  nonNil(r.Perms.DataScopes.Deny),
			TopicsDeny:  nonNil(r.Perms.Topics.Deny),
		}
		// Compile this role's scope-deny patterns and derive the implied
		// tool-deny set, mirroring Engine.New, so OPA sees the full
		// effective deny set.
		derived, err := derivedToolDenyForRole(r, cat)
		if err != nil {
			return nil, err
		}
		for tool := range derived {
			rd.ToolsDeny = append(rd.ToolsDeny, tool)
		}
		m[r.Name] = rd
	}
	return json.Marshal(m)
}

// derivedToolDenyForRole compiles the role's raw scope-deny patterns and
// returns the implied tool-deny set. cat may be nil (e.g. in tests not
// exercising derived deny), in which case no derived deny is produced.
func derivedToolDenyForRole(r *Role, cat *catalog.Catalog) (map[string]struct{}, error) {
	if cat == nil || len(r.Perms.DataScopes.Deny) == 0 {
		return nil, nil
	}
	scopeDeny := make([]*ScopePattern, 0, len(r.Perms.DataScopes.Deny))
	for _, pat := range r.Perms.DataScopes.Deny {
		sp, err := compileScopePattern(pat, cat)
		if err != nil {
			return nil, err
		}
		scopeDeny = append(scopeDeny, sp)
	}
	return computeDerivedToolDeny(scopeDeny, cat), nil
}

// GenerateOPADataFromRoleSet is a convenience wrapper.
func GenerateOPADataFromRoleSet(rs *RoleSet, cat *catalog.Catalog) ([]byte, error) {
	return GenerateOPAData(rs.roles, cat)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
