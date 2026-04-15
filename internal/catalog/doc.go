// Package catalog implements the capability catalog described in TRD
// §6.10.1. It is a dependency leaf: it imports only the Go standard library
// and gopkg.in/yaml.v3. It MUST NOT import internal/policy, internal/identity,
// or internal/tenant — see scripts/lint-catalog-leaf.sh.
//
// A Catalog is an immutable, validated snapshot of the tenant's declared
// models, tools, data scopes, topics, and identity attributes. Load parses a
// strict YAML document (unknown fields rejected), runs lexical and
// string-equal cross-reference validation, builds O(1) lookup maps, and
// stamps a sha256-short content hash as the catalog Version.
//
// Semantic questions about patterns (does "tickets:*" cover "tickets:7"?)
// are NOT answered here — those live in internal/policy. Catalog owns only
// lexical validity and literal cross-ref integrity.
package catalog
