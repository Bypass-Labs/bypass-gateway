package main

import (
	"errors"
	"testing"
)

func TestOrgRegistryCreateRejectsDuplicateAdminEmail(t *testing.T) {
	registry := NewOrgRegistry()
	first := &OrgRecord{TenantID: "first", AppID: "app-first", AdminEmail: "Admin@Example.com"}
	second := &OrgRecord{TenantID: "second", AppID: "app-second", AdminEmail: "admin@example.com"}
	if err := registry.Create(first); err != nil {
		t.Fatal(err)
	}
	if err := registry.Create(second); !errors.Is(err, ErrOrgAlreadyExists) {
		t.Fatalf("duplicate email error = %v, want ErrOrgAlreadyExists", err)
	}
	got, ok := registry.GetByEmail(" ADMIN@example.COM ")
	if !ok || got.TenantID != "first" {
		t.Fatalf("email lookup = (%+v, %v), want first org", got, ok)
	}
}
