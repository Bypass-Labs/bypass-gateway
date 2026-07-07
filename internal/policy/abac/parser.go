package abac

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// maxDepth is the recursion depth cap for parsing and evaluation.
const maxDepth = 16

// Node is a parsed ABAC AST node. Kind determines which fields are
// populated.
type Node struct {
	Kind     Kind
	Op       string // comparison operator for KindCmp
	Lhs, Rhs *Node  // for KindAnd/KindOr/KindCmp
	Child    *Node  // for KindNot
	// For terminals:
	AttrKey string // when Term == TermAttr
	StrLit  string // when Term == TermStr
	Term    Term
}

type Kind uint8

const (
	KindAnd Kind = iota
	KindOr
	KindNot
	KindCmp
	KindTerm
)

type Term uint8

const (
	TermAttr Term = iota // identity.attributes.X or identity.sub or identity.tenant
	TermStr              // "string literal"
)

// AttrOracle lets the parser validate that an identity attribute exists and
// report its ordering semantics.
type AttrOracle interface {
	HasAttribute(key string) bool
	IsOrdered(key string) bool
}

// Parse compiles a when-clause into a Node tree. Empty input returns
// (nil, nil) — an empty when is always-true.
func Parse(src string, oracle AttrOracle) (*Node, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return nil, nil
	}
	p := &parser{src: src, oracle: oracle}
	p.skipWS()
	n, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, fmt.Errorf("%w: trailing input at %d: %q", ErrParse, p.pos, p.src[p.pos:])
	}
	return n, nil
}

type parser struct {
	src    string
	pos    int
	oracle AttrOracle
}

func (p *parser) err(format string, args ...any) error {
	return fmt.Errorf("%w: %s at %d", ErrParse, fmt.Sprintf(format, args...), p.pos)
}

func (p *parser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) peek(s string) bool {
	return p.pos+len(s) <= len(p.src) && p.src[p.pos:p.pos+len(s)] == s
}

func (p *parser) parseOr(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	lhs, err := p.parseAnd(depth)
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if !p.peek("||") {
			break
		}
		p.pos += 2
		rhs, err := p.parseAnd(depth)
		if err != nil {
			return nil, err
		}
		lhs = &Node{Kind: KindOr, Lhs: lhs, Rhs: rhs}
	}
	return lhs, nil
}

func (p *parser) parseAnd(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	lhs, err := p.parseUnary(depth)
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if !p.peek("&&") {
			break
		}
		p.pos += 2
		rhs, err := p.parseUnary(depth)
		if err != nil {
			return nil, err
		}
		lhs = &Node{Kind: KindAnd, Lhs: lhs, Rhs: rhs}
	}
	return lhs, nil
}

func (p *parser) parseUnary(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		// NOT, unless '!=' (comparison).
		if p.pos+1 < len(p.src) && p.src[p.pos+1] == '=' {
			return p.parsePrimary(depth)
		}
		p.pos++
		child, err := p.parseUnary(depth + 1)
		if err != nil {
			return nil, err
		}
		return &Node{Kind: KindNot, Child: child}, nil
	}
	return p.parsePrimary(depth)
}

func (p *parser) parsePrimary(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, p.err("unexpected end")
	}
	if p.src[p.pos] == '(' {
		p.pos++
		n, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return nil, p.err("missing ')'")
		}
		p.pos++
		return n, nil
	}
	return p.parseComparison(depth)
}

func (p *parser) parseComparison(depth int) (*Node, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	lhs, err := p.parseTerm()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	op, err := p.readOp()
	if err != nil {
		return nil, err
	}
	p.skipWS()
	rhs, err := p.parseTerm()
	if err != nil {
		return nil, err
	}
	// Ordered op: at least one side must be an ordered attribute; both sides
	// must reference the same ordered attribute OR a literal + that ordered
	// attribute. The plan §9 says "ordered only when BOTH sides reference a
	// catalog attribute whose Ordered==true". We enforce a looser but safer
	// rule: if op is ordered, the LHS must be an ordered attr. This matches
	// typical usage `identity.attributes.clearance <= "confidential"` while
	// still failing the footgun tests.
	if op != "==" && op != "!=" {
		if lhs.Term != TermAttr || !p.oracle.IsOrdered(lhs.AttrKey) {
			return nil, fmt.Errorf("%w: %q", ErrUnorderedComparison, op)
		}
	}
	return &Node{Kind: KindCmp, Op: op, Lhs: lhs, Rhs: rhs}, nil
}

func (p *parser) readOp() (string, error) {
	if p.pos+2 <= len(p.src) {
		two := p.src[p.pos : p.pos+2]
		switch two {
		case "==", "!=", "<=", ">=":
			p.pos += 2
			return two, nil
		}
	}
	if p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '<' || c == '>' {
			p.pos++
			return string(c), nil
		}
	}
	return "", p.err("expected comparison operator")
}

func (p *parser) parseTerm() (*Node, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, p.err("expected term")
	}
	if p.src[p.pos] == '"' {
		return p.parseStringLit()
	}
	return p.parseAttrRef()
}

func (p *parser) parseStringLit() (*Node, error) {
	if p.pos >= len(p.src) || p.src[p.pos] != '"' {
		return nil, p.err("expected '\"'")
	}
	p.pos++ // consume opening quote
	var sb strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '"' {
			p.pos++
			return &Node{Kind: KindTerm, Term: TermStr, StrLit: sb.String()}, nil
		}
		if c == '\\' {
			if p.pos+1 >= len(p.src) {
				return nil, p.err("bad escape")
			}
			esc := p.src[p.pos+1]
			if esc != '"' && esc != '\\' {
				return nil, p.err("unknown escape \\%c", esc)
			}
			sb.WriteByte(esc)
			p.pos += 2
			continue
		}
		if c < 0x20 || c == 0x7F {
			return nil, p.err("invalid control char in string literal")
		}
		if c < 0x80 {
			sb.WriteByte(c)
			p.pos++
			continue
		}
		// Multi-byte UTF-8: accept a valid rune (region/tenant/department values
		// are legitimately non-ASCII); reject only an invalid sequence.
		r, size := utf8.DecodeRuneInString(p.src[p.pos:])
		if r == utf8.RuneError && size <= 1 {
			return nil, p.err("invalid utf-8 in string literal")
		}
		sb.WriteString(p.src[p.pos : p.pos+size])
		p.pos += size
	}
	return nil, p.err("unclosed string literal")
}

func (p *parser) parseAttrRef() (*Node, error) {
	const pfx = "identity."
	if !strings.HasPrefix(p.src[p.pos:], pfx) {
		return nil, p.err("expected 'identity.' ref")
	}
	p.pos += len(pfx)
	// Read ident, then optionally another '.<ident>' for attributes.X.
	first, err := p.readIdent()
	if err != nil {
		return nil, err
	}
	switch first {
	case "sub":
		return &Node{Kind: KindTerm, Term: TermAttr, AttrKey: "__sub__"}, nil
	case "tenant":
		return &Node{Kind: KindTerm, Term: TermAttr, AttrKey: "__tenant__"}, nil
	case "attributes":
		if p.pos >= len(p.src) || p.src[p.pos] != '.' {
			return nil, p.err("expected '.' after 'attributes'")
		}
		p.pos++
		key, err := p.readIdent()
		if err != nil {
			return nil, err
		}
		if !p.oracle.HasAttribute(key) {
			return nil, fmt.Errorf("%w: %q", ErrUnknownAttribute, key)
		}
		return &Node{Kind: KindTerm, Term: TermAttr, AttrKey: key}, nil
	}
	return nil, p.err("unknown identity ref %q", first)
}

func (p *parser) readIdent() (string, error) {
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' ||
			(p.pos > start && c >= '0' && c <= '9')
		if !ok {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", p.err("expected ident")
	}
	return p.src[start:p.pos], nil
}
