package identity

import (
	"reflect"
	"testing"
)

func TestAllowlist_StripsUnknownRoles_DoesNotRejectToken(t *testing.T) {
	got, stripped := FilterRoles([]string{"admin", "user", "foo"}, []string{"admin", "user"})
	if !reflect.DeepEqual(got, []string{"admin", "user"}) {
		t.Errorf("filtered: %v", got)
	}
	if !reflect.DeepEqual(stripped, []string{"foo"}) {
		t.Errorf("stripped: %v", stripped)
	}
}

func TestAllowlist_EmptyClaimedNoOp(t *testing.T) {
	got, stripped := FilterRoles(nil, []string{"admin"})
	if got != nil || stripped != nil {
		t.Errorf("want nil,nil got %v,%v", got, stripped)
	}
}

func TestAllowlist_FiresRoleDeltaEvent_OnNewSensitiveRole(t *testing.T) {
	f := newFixture(t, false)
	c := f.baseClaims()
	c["roles"] = []interface{}{"admin", "user", "godmode"}
	if _, err := f.resolve(t, c); err != nil {
		t.Fatal(err)
	}
	if f.events.roleDeltaN.Load() != 1 {
		t.Errorf("want 1 role-delta event, got %d", f.events.roleDeltaN.Load())
	}
	stripped, _ := f.events.lastStripped.Load().([]string)
	if !reflect.DeepEqual(stripped, []string{"godmode"}) {
		t.Errorf("stripped: %v", stripped)
	}
}
