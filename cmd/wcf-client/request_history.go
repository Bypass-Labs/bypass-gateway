package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

const maxRequestHistoryBytes = 1024 * 1024

type persistedRequestHistory struct {
	Schema  int            `json:"schema"`
	Scope   string         `json:"scope"`
	Entries []RequestEntry `json:"entries"`
}

func requestHistoryScope(cfg *Config) string {
	s := cfg.Snapshot()
	// Token rotation leaves history intact; changing the person, tenant, or device
	// does not. Only the digest is persisted, never the enrollment credential.
	data, _ := json.Marshal([]string{s.Mode, s.TenantURL, s.TenantID, s.AppID, s.DeviceID, s.Email})
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (l *RequestLog) initHistory(cfg *Config) {
	cfg.mu.RLock()
	path := cfg.path
	cfg.mu.RUnlock()
	if path == "" {
		return
	} // In-memory clients and test fixtures have no store.
	l.historyConfig = cfg
	l.historyPath = filepath.Join(filepath.Dir(path), "recent-requests.json")
	l.historyScope = requestHistoryScope(cfg)
	info, err := os.Lstat(l.historyPath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRequestHistoryBytes {
		return
	}
	f, err := os.Open(l.historyPath)
	if err != nil {
		return
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return
	}
	var saved persistedRequestHistory
	if json.NewDecoder(io.LimitReader(f, maxRequestHistoryBytes+1)).Decode(&saved) != nil || saved.Schema != 1 || saved.Scope != l.historyScope || len(saved.Entries) > maxRequestLog {
		return
	}
	for _, entry := range saved.Entries {
		if entry.Action == "pending" || time.Since(entry.Timestamp) > 7*24*time.Hour || entry.Timestamp.After(time.Now().Add(time.Minute)) {
			continue
		}
		l.entries = append(l.entries, requestHistoryMetadata(entry))
	}
}

// Keep only bounded request metadata across restarts. Prompt/response bodies,
// headers, URL paths/query strings and raw detection excerpts stay in memory.
func requestHistoryMetadata(e RequestEntry) RequestEntry {
	detection := ""
	if e.Detection != "" || len(e.MatchedRules) > 0 || len(e.RuleOutcomes) > 0 {
		detection = "Recorded policy decision"
	}
	return RequestEntry{
		Detection: detection, IsConversation: generationUsageRelevant(e),
		Timestamp: e.Timestamp, Host: historyText(e.Host), Method: historyText(e.Method),
		Action: historyText(e.Action), Provider: historyText(e.Provider), StatusCode: e.StatusCode,
		DurationMs: e.DurationMs, BytesIn: e.BytesIn, Verdict: historyText(e.Verdict),
		RequestID: historyText(e.RequestID), Model: historyText(e.Model), PolicyRole: historyText(e.PolicyRole),
		PolicyVersion: historyText(e.PolicyVersion), BundleVersion: historyText(e.BundleVersion),
		InputTokens: e.InputTokens, OutputTokens: e.OutputTokens, TotalTokens: e.TotalTokens,
		TokenUsageEstimated: e.TokenUsageEstimated, HistoryMetadataOnly: true,
	}
}

func historyText(s string) string {
	if len(s) > 256 {
		return s[:256]
	}
	return s
}

func (l *RequestLog) syncHistoryScopeLocked() {
	if l.historyConfig == nil {
		return
	}
	scope := requestHistoryScope(l.historyConfig)
	if scope != l.historyScope {
		l.entries = nil
		l.historyScope = scope
	}
}

func (l *RequestLog) scheduleHistoryLocked() {
	if l.historyPath == "" || l.historyTimer != nil {
		return
	}
	l.historyTimer = time.AfterFunc(time.Second, func() {
		if err := l.flushHistory(); err != nil {
			slog.Warn("request_history_save_failed", "error", err)
		}
	})
}

func (l *RequestLog) flushHistory() error {
	l.historyWriteMu.Lock()
	defer l.historyWriteMu.Unlock()
	l.mu.Lock()
	if l.historyTimer != nil {
		l.historyTimer.Stop()
		l.historyTimer = nil
	}
	if l.historyPath == "" {
		l.mu.Unlock()
		return nil
	}
	l.syncHistoryScopeLocked()
	state := persistedRequestHistory{Schema: 1, Scope: l.historyScope, Entries: make([]RequestEntry, 0, len(l.entries))}
	for _, e := range l.entries {
		if e.Action != "pending" && time.Since(e.Timestamp) <= 7*24*time.Hour {
			state.Entries = append(state.Entries, requestHistoryMetadata(e))
		}
	}
	path := l.historyPath
	l.mu.Unlock()
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if len(data) > maxRequestHistoryBytes {
		return errors.New("recent request metadata exceeds size limit")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".recent-requests-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := secureRequestHistoryFile(f); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
