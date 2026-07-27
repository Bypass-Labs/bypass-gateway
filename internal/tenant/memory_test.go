package tenant

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestMemory_ByIssuerReturnsAllMatches(t *testing.T) {
	a := validTenant()
	a.ID = "a"
	a.Audience = "aifw://a"
	b := validTenant()
	b.ID = "b"
	b.Audience = "aifw://b"
	// same issuer on both tenants; memory store must surface both.
	s, err := NewMemoryStore([]*Tenant{a, b})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ByIssuer(context.Background(), "https://idp.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("want 2, got %d", len(got))
	}
}

func TestMemory_ByIssuerEmpty(t *testing.T) {
	s, err := NewMemoryStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.ByIssuer(context.Background(), "https://nobody")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("want empty, got %v", got)
	}
}

func TestMemory_DuplicateIDRejected(t *testing.T) {
	a := validTenant()
	b := validTenant()
	_, err := NewMemoryStore([]*Tenant{a, b})
	if !errors.Is(err, ErrDuplicateTenant) {
		t.Errorf("want ErrDuplicateTenant, got %v", err)
	}
}

func TestMemory_GetAndList(t *testing.T) {
	a := validTenant()
	s, err := NewMemoryStore([]*Tenant{a})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(context.Background(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "acme" {
		t.Errorf("bad id")
	}
	_, err = s.Get(context.Background(), "nope")
	if !errors.Is(err, ErrTenantNotFound) {
		t.Errorf("want ErrTenantNotFound, got %v", err)
	}
	list, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Errorf("want 1, got %d", len(list))
	}
}

func TestMemory_ValidationBubbledUp(t *testing.T) {
	a := validTenant()
	a.Audience = "bad"
	_, err := NewMemoryStore([]*Tenant{a})
	if err == nil || !strings.Contains(err.Error(), "audience") {
		t.Errorf("expected audience error, got %v", err)
	}
}

func TestMemory_ContextCancelled(t *testing.T) {
	s, _ := NewMemoryStore(nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.Get(ctx, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("get: want canceled, got %v", err)
	}
	if _, err := s.List(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("list: want canceled, got %v", err)
	}
	if _, err := s.ByIssuer(ctx, "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("byiss: want canceled, got %v", err)
	}
}

func TestMemory_RemoveEvictsTenantAndIssuerIndexes(t *testing.T) {
	a := validTenant()
	s, err := NewMemoryStore([]*Tenant{a})
	if err != nil {
		t.Fatal(err)
	}
	removed, err := s.Remove(context.Background(), a.ID)
	if err != nil || !removed {
		t.Fatalf("remove = %t, %v", removed, err)
	}
	if _, err := s.Get(context.Background(), a.ID); !errors.Is(err, ErrTenantNotFound) {
		t.Fatalf("removed tenant lookup error = %v", err)
	}
	if matches, err := s.ByIssuer(context.Background(), a.Issuers[0]); err != nil || len(matches) != 0 {
		t.Fatalf("removed issuer matches = %+v, %v", matches, err)
	}
	if removed, err := s.Remove(context.Background(), a.ID); err != nil || removed {
		t.Fatalf("second remove = %t, %v", removed, err)
	}
}

func TestMemory_InsertIfAbsentPreservesMatchedDuplicateAcrossReplacementInterleaving(t *testing.T) {
	original := validTenant()
	s, err := NewMemoryStore([]*Tenant{original})
	if err != nil {
		t.Fatal(err)
	}

	duplicate := validTenant()
	existing, created, err := s.InsertIfAbsent(duplicate)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("duplicate insert unexpectedly created a new tenant")
	}

	replacement := validTenant()
	replacement.Issuers = []string{"https://idp-replacement.example.com"}
	replacement.JWKSURLs = []string{"https://idp-replacement.example.com/jwks"}
	if err := s.Upsert(replacement); err != nil {
		t.Fatal(err)
	}

	if existing != original {
		t.Fatalf("captured duplicate = %p, want original %p", existing, original)
	}
	if !reflect.DeepEqual(existing, duplicate) {
		t.Fatalf("captured duplicate = %+v, want %+v", existing, duplicate)
	}
	current, err := s.Get(context.Background(), original.ID)
	if err != nil {
		t.Fatal(err)
	}
	if current != replacement {
		t.Fatalf("current tenant = %p, want replacement %p", current, replacement)
	}
}
