//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const (
	darwinRoutingBrokerJournalSchema   = 1
	darwinRoutingBrokerJournalMaxBytes = 64 * 1024
	darwinRoutingBrokerStateDir        = "/Library/Application Support/WebCook/WCF Client/Routing Broker"
	darwinRoutingBrokerJournalPath     = darwinRoutingBrokerStateDir + "/pac-transaction.json"
)

type darwinRoutingBrokerJournalPhase string

const (
	darwinRoutingBrokerJournalPrepared       darwinRoutingBrokerJournalPhase = "prepared"
	darwinRoutingBrokerJournalActive         darwinRoutingBrokerJournalPhase = "active"
	darwinRoutingBrokerJournalRestorePending darwinRoutingBrokerJournalPhase = "restore_pending"
)

type darwinRoutingBrokerServiceSnapshot struct {
	ServiceID          string `json:"service_id"`
	ServiceName        string `json:"service_name"`
	PriorURLPresent    bool   `json:"prior_url_present"`
	PriorURL           string `json:"prior_url,omitempty"`
	PriorEnablePresent bool   `json:"prior_enable_present"`
	PriorEnabled       bool   `json:"prior_enabled"`
}

type darwinRoutingBrokerJournal struct {
	SchemaVersion int                                  `json:"schema_version"`
	OwnerUID      uint32                               `json:"owner_uid"`
	Phase         darwinRoutingBrokerJournalPhase      `json:"phase"`
	SessionID     string                               `json:"session_id"`
	PACURL        string                               `json:"pac_url"`
	Services      []darwinRoutingBrokerServiceSnapshot `json:"services"`
}

type darwinRoutingBrokerJournalStore interface {
	Load() (darwinRoutingBrokerJournal, bool, error)
	Store(darwinRoutingBrokerJournal) error
	Remove() error
}

type darwinRoutingBrokerDiskJournalStore struct {
	path             string
	requireRootOwner bool
	createParent     bool
}

var darwinRoutingBrokerServiceIDPattern = regexp.MustCompile(
	`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`,
)

func newDarwinRoutingBrokerDiskJournalStore() *darwinRoutingBrokerDiskJournalStore {
	return &darwinRoutingBrokerDiskJournalStore{
		path: darwinRoutingBrokerJournalPath, requireRootOwner: true, createParent: true,
	}
}

func validateDarwinRoutingBrokerJournal(journal darwinRoutingBrokerJournal) error {
	if journal.SchemaVersion != darwinRoutingBrokerJournalSchema {
		return errors.New("routing broker journal schema is unsupported")
	}
	if journal.OwnerUID == 0 {
		return errors.New("routing broker journal owner is invalid")
	}
	switch journal.Phase {
	case darwinRoutingBrokerJournalPrepared, darwinRoutingBrokerJournalActive,
		darwinRoutingBrokerJournalRestorePending:
	default:
		return errors.New("routing broker journal phase is invalid")
	}
	if err := validateDarwinRoutingBrokerSessionID(journal.SessionID); err != nil {
		return err
	}
	canonicalPAC, err := canonicalDarwinRoutingBrokerPACURL(journal.PACURL)
	if err != nil || canonicalPAC != journal.PACURL {
		return errors.New("routing broker journal PAC URL is invalid")
	}
	if len(journal.Services) == 0 || len(journal.Services) > 128 {
		return errors.New("routing broker journal service count is outside the bounded range")
	}
	seenIDs := make(map[string]struct{}, len(journal.Services))
	seenNames := make(map[string]struct{}, len(journal.Services))
	previousID := ""
	for _, service := range journal.Services {
		if !darwinRoutingBrokerServiceIDPattern.MatchString(service.ServiceID) ||
			(previousID != "" && service.ServiceID <= previousID) {
			return errors.New("routing broker journal service identifiers are invalid or unsorted")
		}
		previousID = service.ServiceID
		if service.ServiceName == "" || len(service.ServiceName) > 255 ||
			service.ServiceName != strings.TrimSpace(service.ServiceName) ||
			containsDarwinControlCharacter(service.ServiceName) || strings.HasPrefix(service.ServiceName, "*") ||
			strings.HasPrefix(service.ServiceName, "-") {
			return errors.New("routing broker journal service name is invalid")
		}
		if _, duplicate := seenIDs[service.ServiceID]; duplicate {
			return errors.New("routing broker journal has a duplicate service identifier")
		}
		if _, duplicate := seenNames[service.ServiceName]; duplicate {
			return errors.New("routing broker journal has a duplicate active service name")
		}
		seenIDs[service.ServiceID] = struct{}{}
		seenNames[service.ServiceName] = struct{}{}
		if !service.PriorURLPresent && service.PriorURL != "" {
			return errors.New("routing broker journal has an absent PAC URL with a value")
		}
		if service.PriorURLPresent {
			if service.PriorURL == "" {
				return errors.New("routing broker journal cannot restore an empty PAC URL value")
			}
			if !sameDarwinRoutingBrokerPACEndpoint(service.PriorURL, journal.PACURL) {
				return errors.New("routing broker journal contains a foreign prior PAC URL")
			}
			if service.PriorEnabled && service.PriorURL != journal.PACURL {
				return errors.New("routing broker journal cannot adopt an enabled prior PAC revision")
			}
		}
		if !service.PriorEnablePresent && service.PriorEnabled {
			return errors.New("routing broker journal has an absent PAC enable key set true")
		}
		if service.PriorEnabled && !service.PriorURLPresent {
			return errors.New("routing broker journal has an enabled PAC without a URL")
		}
	}
	return nil
}

func canonicalizeDarwinRoutingBrokerServices(services []darwinRoutingBrokerServiceSnapshot) {
	sort.Slice(services, func(left, right int) bool {
		return services[left].ServiceID < services[right].ServiceID
	})
}

func (store *darwinRoutingBrokerDiskJournalStore) Load() (darwinRoutingBrokerJournal, bool, error) {
	var journal darwinRoutingBrokerJournal
	if store == nil || store.path == "" || !filepath.IsAbs(store.path) {
		return journal, false, errors.New("routing broker journal path is invalid")
	}
	info, err := os.Lstat(store.path)
	if errors.Is(err, os.ErrNotExist) {
		return journal, false, nil
	}
	if err != nil {
		return journal, false, fmt.Errorf("inspect routing broker journal: %w", err)
	}
	if err := validateDarwinRoutingBrokerJournalFile(info, store.requireRootOwner); err != nil {
		return journal, true, err
	}
	file, err := os.Open(store.path)
	if err != nil {
		return journal, true, fmt.Errorf("open routing broker journal: %w", err)
	}
	defer file.Close()
	payload, err := io.ReadAll(io.LimitReader(file, darwinRoutingBrokerJournalMaxBytes+1))
	if err != nil {
		return journal, true, fmt.Errorf("read routing broker journal: %w", err)
	}
	if len(payload) == 0 || len(payload) > darwinRoutingBrokerJournalMaxBytes {
		return journal, true, errors.New("routing broker journal is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&journal); err != nil {
		return journal, true, fmt.Errorf("decode routing broker journal: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return journal, true, fmt.Errorf("decode routing broker journal: %w", err)
	}
	if err := validateDarwinRoutingBrokerJournal(journal); err != nil {
		return journal, true, err
	}
	return journal, true, nil
}

func (store *darwinRoutingBrokerDiskJournalStore) Store(journal darwinRoutingBrokerJournal) (retErr error) {
	if store == nil || store.path == "" || !filepath.IsAbs(store.path) {
		return errors.New("routing broker journal path is invalid")
	}
	canonicalizeDarwinRoutingBrokerServices(journal.Services)
	if err := validateDarwinRoutingBrokerJournal(journal); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return fmt.Errorf("encode routing broker journal: %w", err)
	}
	payload = append(payload, '\n')
	if len(payload) > darwinRoutingBrokerJournalMaxBytes {
		return errors.New("routing broker journal exceeds the bounded size")
	}
	directory := filepath.Dir(store.path)
	if err := store.ensureDirectory(directory); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".pac-transaction.*")
	if err != nil {
		return fmt.Errorf("create routing broker journal stage: %w", err)
	}
	temporaryPath := temporary.Name()
	temporaryClosed := false
	defer func() {
		if !temporaryClosed {
			closeErr := temporary.Close()
			if retErr == nil && closeErr != nil {
				retErr = fmt.Errorf("close routing broker journal stage: %w", closeErr)
			}
		}
		if retErr != nil {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("protect routing broker journal stage: %w", err)
	}
	if store.requireRootOwner {
		if err := temporary.Chown(0, 0); err != nil {
			return fmt.Errorf("own routing broker journal stage: %w", err)
		}
	}
	if _, err := temporary.Write(payload); err != nil {
		return fmt.Errorf("write routing broker journal stage: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync routing broker journal stage: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close routing broker journal stage: %w", err)
	}
	temporaryClosed = true
	if err := os.Rename(temporaryPath, store.path); err != nil {
		return fmt.Errorf("publish routing broker journal: %w", err)
	}
	if err := syncDarwinRoutingBrokerDirectory(directory); err != nil {
		return err
	}
	return nil
}

func (store *darwinRoutingBrokerDiskJournalStore) Remove() error {
	if store == nil || store.path == "" || !filepath.IsAbs(store.path) {
		return errors.New("routing broker journal path is invalid")
	}
	if err := os.Remove(store.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove routing broker journal: %w", err)
	}
	return syncDarwinRoutingBrokerDirectory(filepath.Dir(store.path))
}

func (store *darwinRoutingBrokerDiskJournalStore) ensureDirectory(directory string) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, os.ErrNotExist) && store.createParent {
		if err := os.Mkdir(directory, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create routing broker state directory: %w", err)
		}
		if store.requireRootOwner {
			if err := os.Chown(directory, 0, 0); err != nil {
				return fmt.Errorf("own routing broker state directory: %w", err)
			}
		}
		if err := os.Chmod(directory, 0o700); err != nil {
			return fmt.Errorf("protect routing broker state directory: %w", err)
		}
		info, err = os.Lstat(directory)
	}
	if err != nil {
		return fmt.Errorf("inspect routing broker state directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		return errors.New("routing broker state directory is not a private real directory")
	}
	if store.requireRootOwner && darwinRoutingBrokerFileUID(info) != 0 {
		return errors.New("routing broker state directory is not root-owned")
	}
	return nil
}

func validateDarwinRoutingBrokerJournalFile(info os.FileInfo, requireRoot bool) error {
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return errors.New("routing broker journal is not a private regular file")
	}
	if info.Size() <= 0 || info.Size() > darwinRoutingBrokerJournalMaxBytes {
		return errors.New("routing broker journal is empty or oversized")
	}
	if requireRoot && darwinRoutingBrokerFileUID(info) != 0 {
		return errors.New("routing broker journal is not root-owned")
	}
	return nil
}

func darwinRoutingBrokerFileUID(info os.FileInfo) uint32 {
	if info == nil {
		return ^uint32(0)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return ^uint32(0)
	}
	return stat.Uid
}

func syncDarwinRoutingBrokerDirectory(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open routing broker state directory for sync: %w", err)
	}
	defer handle.Close()
	if err := handle.Sync(); err != nil {
		return fmt.Errorf("sync routing broker state directory: %w", err)
	}
	return nil
}
