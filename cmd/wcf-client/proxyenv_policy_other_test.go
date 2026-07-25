//go:build !darwin

package main

import "testing"

func TestNonDarwinPolicyRefreshDoesNotBindNativeRoutingReconciler(t *testing.T) {
	enforcer := NewPolicyEnforcer(nil)
	dashboard := &Dashboard{}

	dashboard.bindSystemProxyPolicyReconciler(enforcer)

	enforcer.routingReconcilerMu.RLock()
	reconciler := enforcer.routingReconciler
	enforcer.routingReconcilerMu.RUnlock()
	if reconciler != nil {
		t.Fatal("non-Darwin policy refresh bound the Darwin-only native routing reconciler")
	}
}
