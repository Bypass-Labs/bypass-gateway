package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

const maxPACSnapshots = 4

// pacRevisionQuery accepts one canonical, opaque content hash; no arbitrary
// query parameters, encodings, or redirect destinations are permitted.
func pacRevisionQuery(query string) (string, bool) {
	if query == "" {
		return "", true
	}
	if len(query) != 2+sha256.Size*2 || !strings.HasPrefix(query, "v=") {
		return "", false
	}
	revision := query[2:]
	if strings.ToLower(revision) != revision {
		return "", false
	}
	_, err := hex.DecodeString(revision)
	return revision, err == nil
}

func (d *Dashboard) stagePACPolicy(policy systemProxyPolicy) systemProxyPolicy {
	return d.stagePACPolicySnapshot(policy, false)
}

func (d *Dashboard) stageCurrentPACPolicy(policy systemProxyPolicy) systemProxyPolicy {
	return d.stagePACPolicySnapshot(policy, true)
}

// activatePACSnapshot pins the actual native revision independently of status
// readers. A reader may finish rendering an older published policy after a
// successful activation; it must not make the active body eligible for eviction.
func (d *Dashboard) activatePACSnapshot(policy systemProxyPolicy, activate func(systemProxyPolicy) error) error {
	d.pacSnapshotMu.Lock()
	if _, exists := d.pacSnapshots[policy.PACRevision]; !exists {
		d.pacSnapshotMu.Unlock()
		return errors.New("native PAC snapshot is unavailable")
	}
	d.pacCandidateRevision = policy.PACRevision
	d.pacSnapshotMu.Unlock()
	if err := activate(policy); err != nil {
		return err
	}
	d.pacSnapshotMu.Lock()
	d.pacActiveRevision = policy.PACRevision
	d.pacSnapshotMu.Unlock()
	return nil
}

func (d *Dashboard) stagePACPolicySnapshot(policy systemProxyPolicy, current bool) systemProxyPolicy {
	domains := append([]string(nil), policy.ApplicationDomains...)
	for host := range aiHosts {
		domains = append(domains, host)
	}
	proxyAddr := "127.0.0.1:8400"
	if d.cfg != nil {
		proxyAddr = d.cfg.GetProxyAddr()
	}
	var infrastructure []string
	if d.proxy != nil {
		infrastructure = d.proxy.InfrastructureDomains()
	}
	script := pacScriptForRoutingPolicy(proxyAddr, domains, infrastructure, policy.Exclusions,
		policy.FullCoverage || policy.TrafficMode == "all" || policy.TrafficMode == "all_plus_exclusions")
	digest := sha256.Sum256([]byte(script))
	policy.PACRevision = hex.EncodeToString(digest[:])
	d.pacSnapshotMu.Lock()
	defer d.pacSnapshotMu.Unlock()
	if d.pacSnapshots == nil {
		d.pacSnapshots = make(map[string]string)
	}
	if current {
		d.pacCurrentRevision = policy.PACRevision
	} else {
		d.pacCandidateRevision = policy.PACRevision
	}
	if _, exists := d.pacSnapshots[policy.PACRevision]; !exists {
		d.pacSnapshots[policy.PACRevision] = script
		d.pacSnapshotOrder = append(d.pacSnapshotOrder, policy.PACRevision)
		if len(d.pacSnapshotOrder) > maxPACSnapshots {
			for index, revision := range d.pacSnapshotOrder {
				if revision != d.pacCurrentRevision && revision != d.pacCandidateRevision && revision != d.pacActiveRevision {
					delete(d.pacSnapshots, revision)
					d.pacSnapshotOrder = append(d.pacSnapshotOrder[:index], d.pacSnapshotOrder[index+1:]...)
					break
				}
			}
		}
	}
	return policy
}
