package main

import (
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/google/uuid"
)

func testPolicyMutation(revision int64, key, action string) policyMutation {
	hash := sha256.Sum256([]byte(key + action))
	actor := sha256.Sum256([]byte("actor"))
	return policyMutation{
		ExpectedRevision: revision, IdempotencyKey: key, RequestHash: hash,
		Action: action, SourceScreen: "applications", Target: "application:chatgpt",
		ActorHMAC: actor[:], Summary: "Changed ChatGPT application access.",
		Details: map[string]any{"application_id": "chatgpt"}, CorrelationID: uuid.NewString(),
	}
}

func TestPolicyLifecycleMemoryVersioningConcurrencyAndIdempotency(t *testing.T) {
	store := NewPolicyLifecycleStore()
	initial, err := store.Snapshot(t.Context(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if initial.Revision != 1 || initial.Document.ApplicationMode != applicationpolicy.ModeMonitor {
		t.Fatalf("initial = %+v", initial)
	}

	mutation := testPolicyMutation(initial.Revision, "request-0001", "policy.application_change")
	next, _, err := store.Mutate(t.Context(), "tenant-a", mutation, func(document *tenantPolicyDocument) error {
		document.ApplicationIntents["chatgpt"] = applicationpolicy.IntentBlock
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if next.Revision != 2 || next.Document.ApplicationIntents["chatgpt"] != applicationpolicy.IntentBlock {
		t.Fatalf("next = %+v", next)
	}

	replayed, _, err := store.Mutate(t.Context(), "tenant-a", mutation, func(*tenantPolicyDocument) error {
		t.Fatal("idempotent replay called mutation")
		return nil
	})
	if err != nil || replayed.Revision != next.Revision || replayed.Version != next.Version {
		t.Fatalf("replay = %+v, err=%v", replayed, err)
	}

	changedRequest := mutation
	changedRequest.RequestHash = sha256.Sum256([]byte("changed"))
	if _, _, err := store.Mutate(t.Context(), "tenant-a", changedRequest, func(*tenantPolicyDocument) error { return nil }); !errors.Is(err, errPolicyIdempotencyConflict) {
		t.Fatalf("idempotency error = %v", err)
	}

	stale := testPolicyMutation(initial.Revision, "request-0002", "policy.application_mode")
	if _, _, err := store.Mutate(t.Context(), "tenant-a", stale, func(document *tenantPolicyDocument) error {
		document.ApplicationMode = applicationpolicy.ModeDenylist
		return nil
	}); !errors.Is(err, errPolicyRevisionConflict) {
		t.Fatalf("stale error = %v", err)
	}

	other, err := store.Snapshot(t.Context(), "tenant-b")
	if err != nil || len(other.Document.ApplicationIntents) != 0 {
		t.Fatalf("other tenant = %+v, err=%v", other, err)
	}
}

func TestPolicyLifecycleRejectsInvalidActiveRule(t *testing.T) {
	store := NewPolicyLifecycleStore()
	initial, _ := store.Snapshot(t.Context(), "tenant-a")
	mutation := testPolicyMutation(initial.Revision, "request-0003", "policy.rule_create")
	_, _, err := store.Mutate(t.Context(), "tenant-a", mutation, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, tenantRule{
			ID: "rule_1", Version: 1, Name: "Unsafe", Source: ruleSourceManual,
			Status: ruleStatusActive, ConfiguredAction: ruleActionBlock, Severity: "high",
			CreatedAt: initial.UpdatedAt, UpdatedAt: initial.UpdatedAt,
		})
		return nil
	})
	if !errors.Is(err, errInvalidPolicyMutation) {
		t.Fatalf("error = %v", err)
	}
}

func TestPolicyRuleConditionsAreCanonicalLowercase(t *testing.T) {
	conditions, err := normalizeRuleConditions(ruleConditions{
		Applications: []string{"ChatGPT", "  CLAUDE  AI  "},
		Roles:        []string{"Finance", "finance"},
		DataTypes:    []string{"SSN"},
		Keywords:     []string{"Quarterly Report"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(conditions.Applications, ","); got != "chatgpt,claude ai" {
		t.Fatalf("applications = %q", got)
	}
	if got := strings.Join(conditions.Roles, ","); got != "finance" {
		t.Fatalf("roles = %q", got)
	}
	if got := strings.Join(conditions.DataTypes, ","); got != "ssn" {
		t.Fatalf("data types = %q", got)
	}
	if got := strings.Join(conditions.Keywords, ","); got != "quarterly report" {
		t.Fatalf("keywords = %q", got)
	}
}

func TestPolicyLifecycleApplicationReferencesIncludeRuleConditionsAndExceptions(t *testing.T) {
	store := NewPolicyLifecycleStore()
	initial, err := store.Snapshot(t.Context(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mutation := testPolicyMutation(initial.Revision, "request-rule-app-references", "policy.rule_create")
	_, _, err = store.Mutate(t.Context(), "tenant-a", mutation, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, tenantRule{
			ID: "rule_app_references", Version: 1, Name: "Scoped application rule",
			Source: ruleSourceManual, Status: ruleStatusDraft, ConfiguredAction: ruleActionMonitor,
			Severity: "medium", Conditions: ruleConditions{Applications: []string{"condition-app"}},
			Exceptions: ruleConditions{Applications: []string{"exception-app"}},
			CreatedAt:  now, UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		applicationID string
		want          bool
	}{
		{applicationID: "condition-app", want: true},
		{applicationID: "exception-app", want: true},
		{applicationID: "unreferenced-app", want: false},
	} {
		referenced, refErr := store.ApplicationReferenced(t.Context(), "tenant-a", tc.applicationID)
		if refErr != nil || referenced != tc.want {
			t.Fatalf("ApplicationReferenced(%q) = (%t, %v), want %t", tc.applicationID, referenced, refErr, tc.want)
		}
	}
}
