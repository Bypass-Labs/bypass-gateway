// opa_gen.go — generates the OPA data document from the current RoleSet.
//
// The generated JSON is a map of role name → {models_allow, tools_allow,
// tools_deny, scopes_allow, scopes_deny, topics_deny}. This is the ONLY
// data that changes when an admin edits a role. The Rego rules are fixed.
package policy

import "encoding/json"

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
func GenerateOPAData(roles []Role) ([]byte, error) {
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
		// Include derived deny tools in the deny list so OPA sees the
		// full effective deny set.
		for tool := range r.derivedDeny {
			rd.ToolsDeny = append(rd.ToolsDeny, tool)
		}
		m[r.Name] = rd
	}
	return json.Marshal(m)
}

// GenerateOPADataFromRoleSet is a convenience wrapper.
func GenerateOPADataFromRoleSet(rs *RoleSet) ([]byte, error) {
	return GenerateOPAData(rs.roles)
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
