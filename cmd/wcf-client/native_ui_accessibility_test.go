package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestNativeSetupAndDashboardControlsAreKeyboardAndLabelAccessible(t *testing.T) {
	for name, source := range map[string]string{
		"setup":     string(setupHTML),
		"dashboard": string(dashboardHTML),
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Contains(source, `<div class="mode-opt"`) || strings.Contains(source, `<div class="mode-card"`) ||
				strings.Contains(source, `<div class="auth-back"`) {
				t.Fatal("interactive setup choice or navigation is still a pointer-only div")
			}
			labelPattern := regexp.MustCompile(`<label\b[^>]*>`)
			for _, label := range labelPattern.FindAllString(source, -1) {
				if !strings.Contains(label, ` for="`) {
					t.Errorf("form label has no programmatic association: %s", label)
				}
			}
			controlPattern := regexp.MustCompile(`<(?:input|select)\b[^>]*>`)
			for _, control := range controlPattern.FindAllString(source, -1) {
				id := attributeValue(control, "id")
				if id == "" {
					continue
				}
				if !strings.Contains(control, `aria-label="`) && !strings.Contains(source, `for="`+id+`"`) {
					t.Errorf("form control %q has no accessible name: %s", id, control)
				}
			}
		})
	}

	setup := string(setupHTML)
	for _, required := range []string{
		`<button type="button" class="mode-opt" id="modeGuest" aria-pressed="false"`,
		`<button type="button" class="mode-opt" id="modeSelfserve" aria-pressed="false"`,
		`<button type="button" class="mode-opt" id="modeOrg" aria-pressed="false"`,
		`role="group" aria-label="Setup mode"`,
		`setAttribute('aria-pressed', String(m === 'org'))`,
		`aria-current', 'step'`,
	} {
		if !strings.Contains(setup, required) {
			t.Errorf("setup accessibility contract is missing %q", required)
		}
	}

	dashboard := string(dashboardHTML)
	for _, required := range []string{
		`<button type="button" class="mode-card" onclick="selectMode('selfserve')">`,
		`<button type="button" class="mode-card" onclick="selectMode('org')">`,
		`role="group" aria-label="Client setup mode"`,
		`aria-label="Search recent requests"`,
	} {
		if !strings.Contains(dashboard, required) {
			t.Errorf("dashboard accessibility contract is missing %q", required)
		}
	}
}

func TestNativeSetupAndDashboardUseWebCookConsoleBrandContract(t *testing.T) {
	for name, source := range map[string]string{
		"setup":     string(setupHTML),
		"dashboard": string(dashboardHTML),
	} {
		t.Run(name, func(t *testing.T) {
			for _, required := range []string{
				`<link rel="icon" type="image/svg+xml" href="/webcook-shield.svg">`,
				`src="/webcook-shield.svg"`,
				`--bg: #f5f7f6`,
				`--text: #0e1420`,
				`--accent: #007a49`,
				`"Space Grotesk"`,
				`"IBM Plex Sans"`,
				`#12e993`,
				`#ff4d63`,
				`@media (prefers-reduced-motion: reduce)`,
			} {
				if !strings.Contains(source, required) {
					t.Errorf("native %s brand contract is missing %q", name, required)
				}
			}
		})
	}
}

func TestNativeEnrollmentFeedbackUsesLiveRegionsAndBusyState(t *testing.T) {
	for name, source := range map[string]string{
		"setup":     string(setupHTML),
		"dashboard": string(dashboardHTML),
	} {
		t.Run(name, func(t *testing.T) {
			for _, id := range []string{"orgMsg", "orgSetupMsg", "orgEnrollMsg"} {
				if !strings.Contains(source, `id="`+id+`"`) {
					continue
				}
				tag := elementStartTag(source, id)
				if !strings.Contains(tag, `role="status"`) || !strings.Contains(tag, `aria-live="polite"`) {
					t.Errorf("%s is not an announced status region: %s", id, tag)
				}
			}
			if !strings.Contains(source, `setAttribute('aria-busy', 'true')`) ||
				!strings.Contains(source, `removeAttribute('aria-busy')`) {
				t.Error("asynchronous native action does not expose and clear busy state")
			}
			if !strings.Contains(source, "Retry connection") {
				t.Error("recoverable enrollment failure has no explicit retry action")
			}
		})
	}

	for _, contract := range []struct {
		name, source, messageID string
		fieldIDs                []string
	}{
		{name: "setup", source: string(setupHTML), messageID: "orgMsg", fieldIDs: []string{"orgUrl", "orgId"}},
		{name: "dashboard setup", source: string(dashboardHTML), messageID: "orgSetupMsg", fieldIDs: []string{"orgTenantUrl", "orgAppId"}},
		{name: "dashboard reconnect", source: string(dashboardHTML), messageID: "orgEnrollMsg", fieldIDs: []string{"connectOrgTenantUrl", "connectOrgAppId"}},
	} {
		t.Run(contract.name+" field errors", func(t *testing.T) {
			for _, fieldID := range contract.fieldIDs {
				tag := elementStartTag(contract.source, fieldID)
				if !strings.Contains(tag, `aria-describedby="`+contract.messageID+`"`) ||
					!strings.Contains(tag, `aria-invalid="false"`) {
					t.Errorf("field %s is not linked to %s with an initial valid state: %s", fieldID, contract.messageID, tag)
				}
			}
			for _, behavior := range []string{
				`setAttribute('role', 'alert')`,
				`setAttribute('aria-live', 'assertive')`,
				`setAttribute('aria-invalid'`,
				`.focus()`,
			} {
				if !strings.Contains(contract.source, behavior) {
					t.Errorf("enrollment error behavior is missing %q", behavior)
				}
			}
		})
	}
}

func TestNativeRecentRequestsDefaultsToAllCapturedActivityAndKeepsAIFiltersAvailable(t *testing.T) {
	dashboard := string(dashboardHTML)
	aiTraffic := `<option value="ai">AI requests</option>`
	conversations := `<option value="conversations">Conversations</option>`
	allRecorded := `<option value="" selected>All captured</option>`
	if !strings.Contains(dashboard, aiTraffic) || !strings.Contains(dashboard, allRecorded) ||
		strings.Index(dashboard, aiTraffic) > strings.Index(dashboard, conversations) {
		t.Fatal("Recent Activity does not retain AI filters while defaulting to all captured traffic")
	}
	for _, required := range []string{
		`filtered.length + ' of ' + allRequests.length + ' requests'`,
		`No activity has been recorded yet.`,
		`No AI requests match the current filters.`,
		`No requests match the current filters.`,
		`Could not load recent requests.`,
		`<option value="policy">Policy decisions</option>`,
		`traffic === 'policy'`,
		`if (!resp.ok)`,
		`<b>Budget decision:</b>`,
		`.badge-pending`,
		`<option>pending</option>`,
		`var totalRecorded = typeof s.stats.recorded_requests === 'number' ? s.stats.recorded_requests : 0`,
		`document.getElementById('sRecordedReqs').textContent = totalRecorded`,
		`id="policySyncBand"`,
		`'Policy version: ' + s.policy_version`,
		`'Bundle version: ' + s.bundle_version`,
		`id="roleQuotaBand"`,
		`'Role: ' + (s.role_quota.role || 'effective policy')`,
		`No request-rate limit`,
		`No daily token limit`,
		`reserved by active requests`,
		`tokens available today`,
	} {
		if !strings.Contains(dashboard, required) {
			t.Errorf("Recent Requests visibility contract is missing %q", required)
		}
	}
}

func TestNativeDashboardActivityTimelineSupportsValuesAndDrillDown(t *testing.T) {
	dashboard := string(dashboardHTML)
	for _, required := range []string{
		`role="group" aria-label="Captured request activity by hour"`,
		`Hover for volume. Select an hour to inspect its captured requests.`,
		`<button type="button" class="' + cls + '"`,
		`aria-pressed="' + String(selected) + '"'`,
		`class="timeline-tooltip"`,
		`b.count + ' captured request'`,
		`onclick="selectTimelineBucket(this.dataset.hour)"`,
		`function requestMatchesSelectedHour(entry)`,
		`if (!requestMatchesSelectedHour(e)) return false`,
		`id="activityFilterChips" aria-live="polite"`,
		`id="clearActivityFilters"`,
		`function resetActivityFilters()`,
		`role="search" aria-label="Filter captured activity"`,
	} {
		if !strings.Contains(dashboard, required) {
			t.Errorf("interactive activity contract is missing %q", required)
		}
	}
	for _, id := range []string{
		"reqSearch", "filterTraffic", "sortBy", "filterProvider", "filterMethod", "filterStatus", "filterAction",
	} {
		if !strings.Contains(dashboard, `<label for="`+id+`">`) {
			t.Errorf("structured activity filter %q has no visible label", id)
		}
	}
}

func attributeValue(tag, name string) string {
	marker := name + `="`
	start := strings.Index(tag, marker)
	if start < 0 {
		return ""
	}
	value := tag[start+len(marker):]
	end := strings.IndexByte(value, '"')
	if end < 0 {
		return ""
	}
	return value[:end]
}

func elementStartTag(source, id string) string {
	marker := `id="` + id + `"`
	position := strings.Index(source, marker)
	if position < 0 {
		return ""
	}
	start := strings.LastIndex(source[:position], "<")
	end := strings.Index(source[position:], ">")
	if start < 0 || end < 0 {
		return ""
	}
	return source[start : position+end+1]
}
