// Package policy implements the RBAC engine described in TRD §6.1–6.9.
//
// Public surface:
//
//   - LoadRoleSet parses a role YAML into an immutable *RoleSet (strict;
//     unknown fields rejected).
//   - New binds a *RoleSet to a *catalog.Catalog and returns an immutable,
//     concurrent-safe *Engine.
//   - Engine.Evaluate runs the request-phase checks (§6.7).
//   - Engine.AuthorizeToolCall runs the response-phase checks (§6.4 step 2).
//
// Deny-by-default is structural: a role with empty allow lists denies
// everything. Derived-deny (tools whose catalog touches_scopes intersect a
// role's scope deny) is computed at New and enforced at every evaluation.
// Multi-role composition is most-restrictive: union denies, intersect
// allows.
//
// The package is allowed to import internal/catalog, internal/identity,
// internal/tenant, and internal/policy/abac, but MUST NOT import
// internal/proxy, internal/audit, or internal/detection.
package policy
