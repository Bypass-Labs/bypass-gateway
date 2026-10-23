package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func pacSnapshotResponse(dashboard *Dashboard, query string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	dashboard.handlePAC(response, httptest.NewRequest(http.MethodGet, "/proxy.pac"+query, nil))
	return response
}

func TestPACSnapshotCandidateBodySurvivesPublicationGap(t *testing.T) {
	cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	proxy := NewProxy(cfg, nil)
	enforcer := NewPolicyEnforcer(cfg)
	initial := validDesktopPolicyBundle()
	if err := enforcer.applyPolicyBundleAt(initial, time.Unix(1, 0), "test"); err != nil {
		t.Fatal(err)
	}
	proxy.SetEnforcer(enforcer)
	t.Cleanup(proxy.ClearEnforcer)
	dashboard := &Dashboard{cfg: cfg, proxy: proxy}
	old := dashboard.systemProxyPolicySnapshot()
	oldBody := pacSnapshotResponse(dashboard, "?v="+old.PACRevision).Body.String()
	next := initial
	next.TrafficModes = map[string]string{clientTrafficOS(): "all_plus_exclusions"}
	next.TrafficExclusions = map[string][]clientTrafficExclusion{clientTrafficOS(): {
		{Type: "host", Value: "next.example"}, {Type: "path", Value: "/next-path"},
	}}
	candidate := dashboard.stagePACPolicy(systemProxyPolicyForBundle(next))
	dashboard.setPendingSystemProxyPolicy(&candidate)
	response := pacSnapshotResponse(dashboard, "?v="+candidate.PACRevision)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "next.example") ||
		!strings.Contains(response.Body.String(), "/next-path") {
		t.Fatalf("candidate PAC was not staged before activation: %d", response.Code)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(response.Body.Bytes())); got != candidate.PACRevision {
		t.Fatal("PAC revision does not identify its exact body")
	}
	dashboard.setPendingSystemProxyPolicy(nil)
	// The native transaction has returned but the enforcer still publishes old.
	if dashboard.systemProxyPolicySnapshot().PACRevision != old.PACRevision {
		t.Fatal("fixture did not preserve the publication gap")
	}
	if got := pacSnapshotResponse(dashboard, "?v="+candidate.PACRevision); got.Code != http.StatusOK || got.Body.String() != response.Body.String() {
		t.Fatal("pending cleanup replaced or lost the candidate body before publication")
	}
	if got := pacSnapshotResponse(dashboard, "?v="+old.PACRevision).Body.String(); got != oldBody {
		t.Fatal("old PAC revision served the candidate body")
	}
	if err := enforcer.applyPolicyBundleAt(next, time.Unix(2, 0), "test"); err != nil {
		t.Fatal(err)
	}
	if dashboard.systemProxyPolicySnapshot().PACRevision != candidate.PACRevision {
		t.Fatal("published policy did not preserve the staged content identity")
	}
}

func TestPACSnapshotHashCoversCompleteRoutingInputs(t *testing.T) {
	cfg := &Config{ProxyAddr: "127.0.0.1:8400", DashboardAddr: "127.0.0.1:8401"}
	dashboard := &Dashboard{cfg: cfg, proxy: NewProxy(cfg, nil)}
	base := systemProxyPolicy{TrafficMode: "all_plus_exclusions", ApplicationDomains: []string{"one.example"},
		Exclusions: []clientTrafficExclusion{{Type: "path", Value: "/initial"}}}
	original := dashboard.stagePACPolicy(base).PACRevision
	for name, mutate := range map[string]func(*systemProxyPolicy){
		"application domains": func(p *systemProxyPolicy) { p.ApplicationDomains = []string{"two.example"} },
		"URL exclusions": func(p *systemProxyPolicy) {
			p.Exclusions = []clientTrafficExclusion{{Type: "contains", Value: "next-value"}}
		},
		"host exclusions": func(p *systemProxyPolicy) {
			p.Exclusions = []clientTrafficExclusion{{Type: "host", Value: "next.example"}}
		},
		"coverage": func(p *systemProxyPolicy) { p.TrafficMode = "ai_only" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := base.clone()
			mutate(&changed)
			if dashboard.stagePACPolicy(changed).PACRevision == original {
				t.Fatal("changed PAC body reused its previous identity")
			}
		})
	}
	if dashboard.stagePACPolicy(base.clone()).PACRevision != original {
		t.Fatal("identical policy caused a superfluous PAC revision")
	}
}

func TestPACSnapshotEvictionPinsCurrentAndCandidate(t *testing.T) {
	dashboard := &Dashboard{}
	current := dashboard.stageCurrentPACPolicy(systemProxyPolicy{TrafficMode: "all"})
	var latest systemProxyPolicy
	for index := 0; index < maxPACSnapshots*3; index++ {
		latest = dashboard.stagePACPolicy(systemProxyPolicy{TrafficMode: "ai_only",
			ApplicationDomains: []string{fmt.Sprintf("candidate-%d.example", index)}})
	}
	if len(dashboard.pacSnapshots) > maxPACSnapshots {
		t.Fatal("PAC snapshot cache is not bounded")
	}
	for _, revision := range []string{current.PACRevision, latest.PACRevision} {
		if pacSnapshotResponse(dashboard, "?v="+revision).Code != http.StatusOK {
			t.Fatal("eviction removed the current or candidate PAC body")
		}
	}
}

func TestPACSnapshotRejectsUnknownAndNoncanonicalRevisions(t *testing.T) {
	dashboard := &Dashboard{}
	for _, query := range []string{"?", "?other=1", "?v=1", "?v=" + strings.Repeat("A", 64),
		"?v=" + strings.Repeat("a", 64) + "&next=1", "?v=" + strings.Repeat("%61", 64)} {
		if got := pacSnapshotResponse(dashboard, query); got.Code != http.StatusBadRequest {
			t.Fatalf("accepted malformed query %q: %d", query, got.Code)
		}
	}
	if got := pacSnapshotResponse(dashboard, "?v="+strings.Repeat("a", 64)); got.Code != http.StatusServiceUnavailable {
		t.Fatal("unknown revision served an unrelated current PAC body")
	}
}

func TestPACSnapshotEvictionPreservesActivatedBodyAfterStaleReadersAndFailedRotations(t *testing.T) {
	dashboard := &Dashboard{}
	active := dashboard.stagePACPolicy(systemProxyPolicy{TrafficMode: "all"})
	if err := dashboard.activatePACSnapshot(active, func(systemProxyPolicy) error { return nil }); err != nil {
		t.Fatal(err)
	}
	activeBody := pacSnapshotResponse(dashboard, "?v="+active.PACRevision).Body.String()
	for index := 0; index < maxPACSnapshots*3; index++ {
		// A stale status reader finishes after the OS activated the new revision.
		dashboard.stageCurrentPACPolicy(systemProxyPolicy{TrafficMode: "ai_only",
			ApplicationDomains: []string{fmt.Sprintf("stale-%d.example", index)}})
		candidate := dashboard.stagePACPolicy(systemProxyPolicy{TrafficMode: "ai_only",
			ApplicationDomains: []string{fmt.Sprintf("failed-%d.example", index)}})
		if err := dashboard.activatePACSnapshot(candidate, func(systemProxyPolicy) error {
			return errors.New("injected activation failure")
		}); err == nil {
			t.Fatal("failed native activation was accepted")
		}
		if got := pacSnapshotResponse(dashboard, "?v="+active.PACRevision); got.Code != http.StatusOK || got.Body.String() != activeBody {
			t.Fatal("stale readers or failed rotations evicted the active native PAC")
		}
		if len(dashboard.pacSnapshots) > maxPACSnapshots {
			t.Fatal("activated snapshot pin made the cache unbounded")
		}
	}
}
