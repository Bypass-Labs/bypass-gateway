package main

import (
	"errors"
	"testing"
)

func TestOrgRegistryCreateRejectsDuplicateAdminEmail(t *testing.T) {
	registry := NewOrgRegistry()
	first := &OrgRecord{TenantID: "first", AppID: "app-first", AdminEmail: "Admin@Example.com", AdminAuthSource: authSourceBuiltin}
	second := &OrgRecord{TenantID: "second", AppID: "app-second", AdminEmail: "admin@example.com", AdminAuthSource: authSourceBuiltin}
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

func TestOrgRegistryCreateRequiresAdministratorAuthenticationSource(t *testing.T) {
	registry := NewOrgRegistry()
	for name, source := range map[string]string{"missing": "", "unknown": "password", "legacy": authSourceLegacy} {
		t.Run(name, func(t *testing.T) {
			err := registry.Create(&OrgRecord{
				TenantID: "tenant-" + name, AppID: "app-" + name,
				AdminEmail: "admin-" + name + "@example.com", AdminAuthSource: source,
			})
			if err == nil {
				t.Fatal("invalid administrator authentication source was accepted")
			}
		})
	}
}
