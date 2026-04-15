package abac

// ValueOracle supplies runtime identity attribute values and ordering
// lookups.
type ValueOracle interface {
	Sub() string
	Tenant() string
	Attribute(key string) string
	OrderedIndex(key, value string) int // <0 if missing
}

// Eval evaluates a parsed ABAC node against a runtime oracle. A nil node is
// always-true (empty when-clause).
//
// Semantics:
//   - Missing attribute → empty string.
//   - Any comparison involving "" is false (deny-by-default on missing).
//   - `&&` and `||` short-circuit.
func Eval(n *Node, v ValueOracle) bool {
	if n == nil {
		return true
	}
	switch n.Kind {
	case KindAnd:
		if !Eval(n.Lhs, v) {
			return false
		}
		return Eval(n.Rhs, v)
	case KindOr:
		if Eval(n.Lhs, v) {
			return true
		}
		return Eval(n.Rhs, v)
	case KindNot:
		return !Eval(n.Child, v)
	case KindCmp:
		return evalCmp(n, v)
	}
	return false
}

func termValue(n *Node, v ValueOracle) string {
	if n.Term == TermStr {
		return n.StrLit
	}
	switch n.AttrKey {
	case "__sub__":
		return v.Sub()
	case "__tenant__":
		return v.Tenant()
	}
	return v.Attribute(n.AttrKey)
}

func evalCmp(n *Node, v ValueOracle) bool {
	l := termValue(n.Lhs, v)
	r := termValue(n.Rhs, v)
	if l == "" || r == "" {
		return false
	}
	switch n.Op {
	case "==":
		return l == r
	case "!=":
		return l != r
	}
	// Ordered: both sides looked up via the lhs attribute's ordered Values.
	// (Parser enforces lhs must be an ordered attr for ordered ops.)
	if n.Lhs.Term != TermAttr {
		return false
	}
	key := n.Lhs.AttrKey
	li := v.OrderedIndex(key, l)
	ri := v.OrderedIndex(key, r)
	if li < 0 || ri < 0 {
		return false
	}
	switch n.Op {
	case "<":
		return li < ri
	case "<=":
		return li <= ri
	case ">":
		return li > ri
	case ">=":
		return li >= ri
	}
	return false
}
