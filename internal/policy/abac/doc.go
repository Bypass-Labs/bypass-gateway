// Package abac implements a tiny recursive-descent parser and pure tree-walk
// evaluator for role `when:` predicates. Grammar is fixed at six operators,
// two literal forms (attrRef, stringLit), and depth-bound-16. Missing
// attributes yield the empty string, and every comparison involving the
// empty string returns false (deny-by-default on missing attributes).
package abac
