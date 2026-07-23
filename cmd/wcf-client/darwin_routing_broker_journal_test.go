//go:build darwin

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func darwinRoutingBrokerTestJournal() darwinRoutingBrokerJournal {
	return darwinRoutingBrokerJournal{
		SchemaVersion: darwinRoutingBrokerJournalSchema,
		OwnerUID:      501,
		Phase:         darwinRoutingBrokerJournalPrepared,
		SessionID:     darwinRoutingBrokerTestSession,
		PACURL:        "http://127.0.0.1:8401/proxy.pac",
		Services: []darwinRoutingBrokerServiceSnapshot{
			{
				ServiceID: "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB", ServiceName: "Ethernet",
				PriorURLPresent: true, PriorURL: "http://127.0.0.1:8401/proxy.pac",
				PriorEnablePresent: true,
			},
			{
				ServiceID: "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA", ServiceName: "Wi-Fi",
			},
		},
	}
}

func TestDarwinRoutingBrokerDiskJournalRoundTripIsPrivateAndCanonical(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	store := &darwinRoutingBrokerDiskJournalStore{
		path: filepath.Join(directory, "journal.json"), createParent: false,
	}
	journal := darwinRoutingBrokerTestJournal()
	if err := store.Store(journal); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Fatalf("journal mode = %v", info.Mode())
	}
	loaded, exists, err := store.Load()
	if err != nil || !exists {
		t.Fatalf("load exists=%t err=%v", exists, err)
	}
	if loaded.Services[0].ServiceID != "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA" ||
		loaded.Services[1].ServiceID != "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB" {
		t.Fatalf("journal was not canonicalized: %+v", loaded.Services)
	}
	if err := store.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(store.path); !os.IsNotExist(err) {
		t.Fatalf("journal remains after removal: %v", err)
	}
}

func TestDarwinRoutingBrokerDiskJournalRejectsUnknownTrailingAndSymlinkData(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	store := &darwinRoutingBrokerDiskJournalStore{
		path: filepath.Join(directory, "journal.json"), createParent: false,
	}
	journal := darwinRoutingBrokerTestJournal()
	canonicalizeDarwinRoutingBrokerServices(journal.Services)
	payload, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	unknown := append(payload[:len(payload)-1], []byte(`,"secret":"forbidden"}`)...)
	if err := os.WriteFile(store.path, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Load(); err == nil {
		t.Fatal("unknown journal field accepted")
	}
	if err := os.WriteFile(store.path, append(payload, []byte(`{}`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Load(); err == nil {
		t.Fatal("trailing journal object accepted")
	}
	if err := os.Remove(store.path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, store.path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Load(); err == nil {
		t.Fatal("symlink journal accepted")
	}
}

func TestDarwinRoutingBrokerJournalValidationRejectsForeignAndAmbiguousState(t *testing.T) {
	base := darwinRoutingBrokerTestJournal()
	canonicalizeDarwinRoutingBrokerServices(base.Services)
	mutations := map[string]func(*darwinRoutingBrokerJournal){
		"root owner": func(journal *darwinRoutingBrokerJournal) { journal.OwnerUID = 0 },
		"phase":      func(journal *darwinRoutingBrokerJournal) { journal.Phase = "unknown" },
		"foreign pac": func(journal *darwinRoutingBrokerJournal) {
			journal.Services[1].PriorURL = "https://foreign.example/pac"
		},
		"url without presence": func(journal *darwinRoutingBrokerJournal) {
			journal.Services[0].PriorURL = journal.PACURL
		},
		"enabled without key": func(journal *darwinRoutingBrokerJournal) {
			journal.Services[0].PriorEnabled = true
		},
		"duplicate name": func(journal *darwinRoutingBrokerJournal) {
			journal.Services[1].ServiceName = journal.Services[0].ServiceName
		},
		"unsorted": func(journal *darwinRoutingBrokerJournal) {
			journal.Services[0], journal.Services[1] = journal.Services[1], journal.Services[0]
		},
		"service injection": func(journal *darwinRoutingBrokerJournal) {
			journal.Services[0].ServiceName = "Wi-Fi\ncommit"
		},
	}
	for name, mutate := range mutations {
		name, mutate := name, mutate
		t.Run(name, func(t *testing.T) {
			journal := base
			journal.Services = append([]darwinRoutingBrokerServiceSnapshot(nil), base.Services...)
			mutate(&journal)
			if err := validateDarwinRoutingBrokerJournal(journal); err == nil {
				t.Fatalf("invalid journal accepted: %+v", journal)
			}
		})
	}
}

func TestDarwinRoutingBrokerJournalNeverSerializesArbitraryCommandData(t *testing.T) {
	journal := darwinRoutingBrokerTestJournal()
	canonicalizeDarwinRoutingBrokerServices(journal.Services)
	payload, err := json.Marshal(journal)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"networksetup", "scutil", "arguments", "password", "token"} {
		if strings.Contains(strings.ToLower(string(payload)), forbidden) {
			t.Fatalf("journal contains forbidden command/secret field %q: %s", forbidden, payload)
		}
	}
}
