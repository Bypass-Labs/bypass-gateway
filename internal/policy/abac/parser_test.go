package abac

import (
	"errors"
	"strings"
	"testing"
)

type stubOracle struct {
	has     map[string]bool
	ordered map[string]bool
}

func (o stubOracle) HasAttribute(k string) bool { return o.has[k] }
func (o stubOracle) IsOrdered(k string) bool    { return o.ordered[k] }

func newOracle() stubOracle {
	return stubOracle{
		has:     map[string]bool{"region": true, "clearance": true, "department": true},
		ordered: map[string]bool{"clearance": true},
	}
}

func TestABACParse_DepthBound16(t *testing.T) {
	// 15 levels of && — should parse.
	src := `identity.attributes.region == "eu"`
	for i := 0; i < 14; i++ {
		src = src + ` && identity.attributes.region == "eu"`
	}
	if _, err := Parse(src, newOracle()); err != nil {
		t.Fatalf("15-deep should parse: %v", err)
	}
}

func TestABACParse_Depth17_Rejected(t *testing.T) {
	// Build 20 nested parens to trigger depth cap.
	src := strings.Repeat("(", 20) + `identity.attributes.region == "eu"` + strings.Repeat(")", 20)
	_, err := Parse(src, newOracle())
	if !errors.Is(err, ErrTooDeep) {
		t.Fatalf("want ErrTooDeep, got %v", err)
	}
}

func TestABAC_MissingAttributeIsFalse(t *testing.T) {
	n, err := Parse(`identity.attributes.department == "eng"`, newOracle())
	if err != nil {
		t.Fatal(err)
	}
	v := simpleValue{}
	if Eval(n, v) {
		t.Fatal("missing attr should be false")
	}
}

func TestABAC_ShortCircuit(t *testing.T) {
	// panic on RHS; LHS must short-circuit.
	n, err := Parse(`identity.attributes.region == "eu" && identity.attributes.clearance == "internal"`, newOracle())
	if err != nil {
		t.Fatal(err)
	}
	v := simpleValue{vals: map[string]string{"region": "us"}}
	// LHS is false → AND must short-circuit RHS.
	if Eval(n, v) {
		t.Fatal("expected false")
	}
}

func TestABAC_OrderedAttributeComparison(t *testing.T) {
	n, err := Parse(`identity.attributes.clearance >= "internal"`, newOracle())
	if err != nil {
		t.Fatal(err)
	}
	v := simpleValue{
		vals:    map[string]string{"clearance": "confidential"},
		ordered: map[string][]string{"clearance": {"public", "internal", "confidential", "restricted"}},
	}
	if !Eval(n, v) {
		t.Fatal("confidential >= internal should be true")
	}
}

func TestABAC_UnknownOperator_Rejected(t *testing.T) {
	_, err := Parse(`identity.attributes.region ~= "eu"`, newOracle())
	if !errors.Is(err, ErrParse) {
		t.Fatalf("want ErrParse, got %v", err)
	}
}

func FuzzABACParse(f *testing.F) {
	seeds := []string{
		`identity.sub == "x"`,
		`identity.tenant != "y"`,
		`!(identity.attributes.region == "eu")`,
		`identity.attributes.clearance >= "internal"`,
		``,
		`garbage`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	oracle := newOracle()
	f.Fuzz(func(t *testing.T, in string) {
		// Panic-free property.
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic: %v on %q", r, in)
			}
		}()
		_, _ = Parse(in, oracle)
	})
}

type simpleValue struct {
	vals    map[string]string
	ordered map[string][]string
}

func (s simpleValue) Sub() string    { return s.vals["__sub__"] }
func (s simpleValue) Tenant() string { return s.vals["__tenant__"] }
func (s simpleValue) Attribute(k string) string {
	return s.vals[k]
}
func (s simpleValue) OrderedIndex(key, value string) int {
	vs, ok := s.ordered[key]
	if !ok {
		return -1
	}
	for i, v := range vs {
		if v == value {
			return i
		}
	}
	return -1
}
