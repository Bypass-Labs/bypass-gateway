package main

import (
	"errors"
	"reflect"
	"testing"
)

func TestActivateStartupRoutingInstallsMissingTrustBeforeRouting(t *testing.T) {
	trusted := false
	var calls []string
	err := activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string) bool { return trusted },
		func(string) error {
			calls = append(calls, "install-trust")
			trusted = true
			return nil
		},
		func(string, string, string) error {
			calls = append(calls, "set-routing")
			return nil
		},
	)
	if err != nil || !reflect.DeepEqual(calls, []string{"install-trust", "set-routing"}) {
		t.Fatalf("startup activation calls=%v err=%v", calls, err)
	}
}

func TestActivateStartupRoutingDoesNotRouteWhenTrustRepairFails(t *testing.T) {
	var calls []string
	err := activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string) bool { return false },
		func(string) error {
			calls = append(calls, "install-trust")
			return errors.New("administrator approval canceled")
		},
		func(string, string, string) error {
			calls = append(calls, "set-routing")
			return nil
		},
	)
	if err == nil || !reflect.DeepEqual(calls, []string{"install-trust"}) {
		t.Fatalf("unsafe startup activation calls=%v err=%v", calls, err)
	}
}

func TestActivateStartupRoutingRechecksTrustBeforeRouting(t *testing.T) {
	var calls []string
	err := activateStartupRouting("127.0.0.1:18400", "127.0.0.1:18401", "ca.pem",
		func(string) bool { return false },
		func(string) error {
			calls = append(calls, "install-trust")
			return nil
		},
		func(string, string, string) error {
			calls = append(calls, "set-routing")
			return nil
		},
	)
	if err == nil || !reflect.DeepEqual(calls, []string{"install-trust"}) {
		t.Fatalf("unverified trust activated routing: calls=%v err=%v", calls, err)
	}
}
