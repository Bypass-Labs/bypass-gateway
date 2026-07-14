package main

import (
	"strings"
	"testing"
	"time"
)

func TestBudgetStoreInputValidation(t *testing.T) {
	if _, err := newPostgresBudgetStore(nil, nil); err == nil {
		t.Fatal("nil database was accepted")
	}
	if err := validateBudgetCounterKey(""); err == nil {
		t.Fatal("empty key was accepted")
	}
	if err := validateBudgetCounterKey(strings.Repeat("x", maxBudgetCounterKeyBytes+1)); err == nil {
		t.Fatal("oversized key was accepted")
	}
	if err := validateBudgetCounterKey("budget:tokens:acme:abc:2026-07-14"); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
}

func TestBudgetPruneCadenceIsBounded(t *testing.T) {
	store := &postgresBudgetStore{}
	for i := uint64(1); i < budgetPruneEvery; i++ {
		if store.pruneDue() {
			t.Fatalf("prune triggered early at mutation %d", i)
		}
	}
	if !store.pruneDue() {
		t.Fatalf("prune did not trigger at mutation %d", budgetPruneEvery)
	}
	if budgetPruneBatch < int(budgetPruneEvery) {
		t.Fatalf("prune batch=%d must keep pace with mutation cadence=%d", budgetPruneBatch, budgetPruneEvery)
	}
}

func TestDurationMicrosecondsPreservesSubMicrosecondDirection(t *testing.T) {
	for _, tc := range []struct {
		value time.Duration
		want  int64
	}{
		{value: 0, want: 0},
		{value: time.Nanosecond, want: 1},
		{value: -time.Nanosecond, want: -1},
		{value: 3 * time.Microsecond, want: 3},
	} {
		if got := durationMicroseconds(tc.value); got != tc.want {
			t.Errorf("durationMicroseconds(%s)=%d want=%d", tc.value, got, tc.want)
		}
	}
}
