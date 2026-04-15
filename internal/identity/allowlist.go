package identity

// RoleAllowlist is a static set of roles a tenant will accept.
type RoleAllowlist []string

// FilterRoles strips any claimed roles that are not in allowed. It does
// NOT error out — a token with unknown roles is still valid, just with
// those roles removed. The caller is expected to fire a RoleDeltaDetected
// event when stripped is non-empty so ops can see unexpected role growth.
func FilterRoles(claimed, allowed []string) (filtered, stripped []string) {
	if len(claimed) == 0 {
		return nil, nil
	}
	allow := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		allow[a] = struct{}{}
	}
	for _, r := range claimed {
		if _, ok := allow[r]; ok {
			filtered = append(filtered, r)
		} else {
			stripped = append(stripped, r)
		}
	}
	return filtered, stripped
}
