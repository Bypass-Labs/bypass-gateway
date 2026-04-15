package policy

// ResolveRole returns a copy of the compiled role with the given name.
// Pointer fields inside Role are read-only shared maps/slices; the struct
// itself is a shallow copy so callers cannot mutate compiled state via the
// returned handle. Returns (Role{}, false) if unknown.
func (e *Engine) ResolveRole(name string) (Role, bool) {
	r, ok := e.roles[name]
	if !ok {
		return Role{}, false
	}
	return *r, true
}
