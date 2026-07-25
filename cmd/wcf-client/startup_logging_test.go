package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestEnforcementEnabledLogContainsNoEnrollmentIdentity(t *testing.T) {
	sensitive := []string{
		"https://managed-tenant.example",
		"managed-app-secret",
		"managed-tenant-id",
		"managed-auth-token",
		"managed-refresh-token",
		"managed-user@example.com",
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))

	logEnforcementEnabled(logger)

	encoded := output.String()
	for _, value := range sensitive {
		if strings.Contains(encoded, value) {
			t.Fatalf("enforcement lifecycle event disclosed enrollment identity %q", value)
		}
	}
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatalf("decode enforcement lifecycle event: %v", err)
	}
	delete(event, "time")
	if len(event) != 2 || event["level"] != "INFO" || event["msg"] != "enforcement_enabled" {
		t.Fatalf("enforcement lifecycle event contains unexpected attributes: %#v", event)
	}
}
