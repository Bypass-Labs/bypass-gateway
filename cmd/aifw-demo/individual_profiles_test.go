package main

import (
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

func onboardingActorForTest() []byte {
	digest := sha256.Sum256([]byte("individual-profile-test-actor"))
	return digest[:]
}

func TestIndividualProfileSkipIsDurableAndIdempotentInMemory(t *testing.T) {
	store := NewIndividualProfileStore()
	first, created, err := store.Skip(t.Context(), " User@Example.COM ", authSourceNative, onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	if !created || first.State != individualProfileActive || first.AuthSource != authSourceNative {
		t.Fatalf("first skip = (%+v, %v), want new active native profile", first, created)
	}
	if err := validateStoredIndividualProfile(first); err != nil {
		t.Fatalf("created profile is invalid: %v", err)
	}

	second, created, err := store.Skip(t.Context(), "user@example.com", authSourceNative, onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	if created || second != first {
		t.Fatalf("second skip = (%+v, %v), want unchanged %+v", second, created, first)
	}
	if events := store.Events(); len(events) != 1 || events[0].Kind != "skipped" || events[0].Target != first.TenantID {
		t.Fatalf("events = %+v, want one non-sensitive skipped event", events)
	}

	reloaded, err := store.Get(t.Context(), "user@example.com", authSourceNative)
	if err != nil || reloaded != first {
		t.Fatalf("Get = (%+v, %v), want %+v", reloaded, err, first)
	}
}

func TestIndividualProfilesSeparateAuthenticationProviders(t *testing.T) {
	store := NewIndividualProfileStore()
	native, _, err := store.Skip(t.Context(), "same@example.com", authSourceNative, onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	firebase, _, err := store.Skip(t.Context(), "same@example.com", authSourceFirebase, onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	if native.TenantID == firebase.TenantID {
		t.Fatalf("provider-separated identities shared tenant %q", native.TenantID)
	}
	if events := store.Events(); len(events) != 2 {
		t.Fatalf("events = %+v, want one skip per identity provider", events)
	}
}

func TestIndividualProfileJoinDistinguishesNowLaterAndFailure(t *testing.T) {
	actor := onboardingActorForTest()

	nowStore := NewIndividualProfileStore()
	nowResult, err := nowStore.JoinByAppID(t.Context(), "now@example.com", authSourceFirebase,
		"acme", "app-acme", 0, "join-now-1", actor)
	if err != nil {
		t.Fatal(err)
	}
	if !nowResult.Changed || nowResult.Kind != onboardingJoinedNow ||
		nowResult.Profile.State != individualProfileJoined || nowResult.Profile.JoinedTenantID != "acme" ||
		nowResult.Membership.Role != organizationRoleMember || nowResult.Membership.Source != organizationJoinAppID {
		t.Fatalf("joined now = %+v", nowResult)
	}
	if events := nowStore.Events(); len(events) != 1 || events[0].Kind != onboardingJoinedNow || events[0].Target != "acme" {
		t.Fatalf("joined-now events = %+v", events)
	}
	replayed, err := nowStore.JoinByAppID(t.Context(), "now@example.com", authSourceFirebase,
		"acme", "app-acme", 0, "join-now-1", actor)
	if err != nil || !replayed.Replayed || replayed.Profile.TenantID != nowResult.Profile.TenantID || len(nowStore.Events()) != 1 {
		t.Fatalf("replayed join = (%+v, %v), events=%+v", replayed, err, nowStore.Events())
	}

	laterStore := NewIndividualProfileStore()
	active, _, err := laterStore.Skip(t.Context(), "later@example.com", authSourceNative, actor)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := laterStore.JoinByAppID(t.Context(), "later@example.com", authSourceNative,
		"globex", "app-globex", active.Revision, "join-later-1", actor)
	if err != nil {
		t.Fatal(err)
	}
	if !joined.Changed || joined.Kind != onboardingJoinedLater || joined.Profile.State != individualProfileJoined ||
		joined.Profile.TenantID != active.TenantID || joined.Profile.Revision != active.Revision+1 {
		t.Fatalf("joined later = (%+v), active=%+v", joined, active)
	}
	if _, _, err := laterStore.Skip(t.Context(), "later@example.com", authSourceNative, actor); !errors.Is(err, ErrIndividualProfileJoined) {
		t.Fatalf("skip after join error = %v, want ErrIndividualProfileJoined", err)
	}
	if err := laterStore.RecordJoinFailure(t.Context(), "later@example.com", authSourceNative, "invitation_expired", actor); err != nil {
		t.Fatal(err)
	}
	events := laterStore.Events()
	if len(events) != 3 || events[0].Kind != "skipped" || events[1].Kind != onboardingJoinedLater ||
		events[2].Kind != "failed_enrollment" || events[2].ErrorCode != "invitation_expired" || events[2].Target != "organization_join" {
		t.Fatalf("later events = %+v", events)
	}
}

func TestOrganizationInvitationIsBoundOneTimeAndLeastPrivilege(t *testing.T) {
	store := NewIndividualProfileStore()
	actor := onboardingActorForTest()
	token, preview, err := store.CreateInvitation(t.Context(), "acme", "invitee@example.com",
		organizationRoleViewer, time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || preview.TenantID != "acme" || preview.Role != organizationRoleViewer {
		t.Fatalf("invitation = (%q, %+v)", token, preview)
	}
	if _, err := store.PreviewInvitation(t.Context(), "other@example.com", token); !errors.Is(err, ErrInvitationIdentityMismatch) {
		t.Fatalf("preview for another identity error = %v", err)
	}
	if got, err := store.PreviewInvitation(t.Context(), " INVITEE@example.com ", token); err != nil || got != preview {
		t.Fatalf("preview = (%+v, %v), want %+v", got, err, preview)
	}

	joined, err := store.JoinByInvitation(t.Context(), "invitee@example.com", authSourceNative,
		token, 0, "invite-join-1", actor)
	if err != nil {
		t.Fatal(err)
	}
	if joined.Kind != onboardingJoinedNow || joined.Membership.TenantID != "acme" ||
		joined.Membership.Role != organizationRoleViewer || joined.Membership.Source != organizationJoinInvitation {
		t.Fatalf("invitation join = %+v", joined)
	}
	membership, err := store.Membership(t.Context(), "invitee@example.com", authSourceNative)
	if err != nil || membership != joined.Membership {
		t.Fatalf("membership = (%+v, %v), want %+v", membership, err, joined.Membership)
	}
	if _, err := store.PreviewInvitation(t.Context(), "invitee@example.com", token); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("consumed invitation preview error = %v", err)
	}
	replayed, err := store.JoinByInvitation(t.Context(), "invitee@example.com", authSourceNative,
		token, 0, "invite-join-1", actor)
	if err != nil || !replayed.Replayed || replayed.Profile.TenantID != joined.Profile.TenantID {
		t.Fatalf("invitation replay = (%+v, %v)", replayed, err)
	}
	if events := store.Events(); len(events) != 2 || events[0].Action != "onboarding.invitation_create" ||
		events[1].Action != "onboarding.join" {
		t.Fatalf("invitation events = %+v", events)
	}
}

func TestOrganizationInvitationConcurrentUseHasOneWinner(t *testing.T) {
	store := NewIndividualProfileStore()
	actor := onboardingActorForTest()
	token, _, err := store.CreateInvitation(t.Context(), "acme", "race@example.com",
		organizationRoleMember, time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}

	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, source := range []string{authSourceNative, authSourceFirebase} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, joinErr := store.JoinByInvitation(t.Context(), "race@example.com", source,
				token, 0, "race-join-"+source, actor)
			results <- joinErr
		}()
	}
	wg.Wait()
	close(results)
	successes, used := 0, 0
	for joinErr := range results {
		switch {
		case joinErr == nil:
			successes++
		case errors.Is(joinErr, ErrInvitationUsed):
			used++
		default:
			t.Fatalf("unexpected concurrent join error: %v", joinErr)
		}
	}
	if successes != 1 || used != 1 {
		t.Fatalf("concurrent invitation use: successes=%d used=%d", successes, used)
	}
}

func TestIndividualProfileConcurrentSkipCreatesOneWorkspace(t *testing.T) {
	store := NewIndividualProfileStore()
	const requests = 24
	results := make(chan IndividualProfile, requests)
	created := make(chan bool, requests)
	errs := make(chan error, requests)
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			profile, wasCreated, err := store.Skip(t.Context(), "race@example.com", authSourceNative, onboardingActorForTest())
			results <- profile
			created <- wasCreated
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(created)
	close(errs)

	var tenantID string
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for profile := range results {
		if tenantID == "" {
			tenantID = profile.TenantID
		}
		if profile.TenantID != tenantID {
			t.Fatalf("concurrent skip returned %q and %q", tenantID, profile.TenantID)
		}
	}
	createdCount := 0
	for value := range created {
		if value {
			createdCount++
		}
	}
	if createdCount != 1 || len(store.Events()) != 1 {
		t.Fatalf("created=%d events=%d, want one", createdCount, len(store.Events()))
	}
}

func TestIndividualProfileRetriesGeneratedTenantCollision(t *testing.T) {
	store := NewIndividualProfileStore()
	ids := []string{
		"personal-11111111111111111111",
		"personal-11111111111111111111",
		"personal-22222222222222222222",
	}
	store.newTenantID = func() (string, error) {
		value := ids[0]
		ids = ids[1:]
		return value, nil
	}
	first, _, err := store.Skip(t.Context(), "first@example.com", authSourceNative, onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := store.Skip(t.Context(), "second@example.com", authSourceNative, onboardingActorForTest())
	if err != nil {
		t.Fatal(err)
	}
	if first.TenantID == second.TenantID || second.TenantID != "personal-22222222222222222222" {
		t.Fatalf("collision allocation = %q then %q", first.TenantID, second.TenantID)
	}
}

func TestIndividualProfileRejectsUnverifiedIdentityInputs(t *testing.T) {
	store := NewIndividualProfileStore()
	actor := onboardingActorForTest()
	for _, test := range []struct {
		name, email, source string
	}{
		{name: "bad email", email: "not-an-email", source: authSourceNative},
		{name: "bad source", email: "user@example.com", source: "google"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := store.Skip(t.Context(), test.email, test.source, actor); err == nil {
				t.Fatal("Skip succeeded, want validation error")
			}
		})
	}
	if _, _, err := store.Skip(t.Context(), "user@example.com", authSourceNative, []byte("short")); err == nil {
		t.Fatal("Skip accepted a non-HMAC actor")
	}
	if err := store.RecordJoinFailure(t.Context(), "user@example.com", authSourceNative, "contains-hyphen", actor); err == nil {
		t.Fatal("RecordJoinFailure accepted an unsafe analytics code")
	}
	if _, err := store.JoinByAppID(t.Context(), "user@example.com", authSourceNative,
		"bad tenant", "app-acme", 0, "join-bad-1", actor); err == nil {
		t.Fatal("JoinByAppID accepted an invalid organization tenant")
	}
}
