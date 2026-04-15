package catalog

// ToolByName returns the tool with the given name, or (nil, false) if none.
// O(1).
func (c *Catalog) ToolByName(n string) (*Tool, bool) {
	t, ok := c.toolByName[n]
	return t, ok
}

// ScopeByPattern returns the data scope with the given pattern literal.
// Lookup is string-equal (no wildcard semantics).
func (c *Catalog) ScopeByPattern(p string) (*DataScope, bool) {
	s, ok := c.scopeByPat[p]
	return s, ok
}

// TopicByID returns the topic with the given id.
func (c *Catalog) TopicByID(id string) (*Topic, bool) {
	t, ok := c.topicByID[id]
	return t, ok
}

// ModelByID returns the model with the given id.
func (c *Catalog) ModelByID(id string) (*Model, bool) {
	m, ok := c.modelByID[id]
	return m, ok
}

// AttrByKey returns the identity attribute declaration with the given key.
func (c *Catalog) AttrByKey(k string) (*IdentityAttribute, bool) {
	a, ok := c.attrByKey[k]
	return a, ok
}
