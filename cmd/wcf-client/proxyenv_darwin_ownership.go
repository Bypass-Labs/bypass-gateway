//go:build darwin

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/trafficrouting"
)

const (
	darwinRoutingOwnershipSchema   = 1
	darwinRoutingOwnershipFile     = "routing-env-darwin-ownership.json"
	darwinRoutingOwnershipMaxBytes = 64 * 1024
	darwinNoProxyMaxBytes          = 8 * 1024
)

type darwinRoutingOwnershipPhase string

const (
	darwinRoutingOwnershipPending darwinRoutingOwnershipPhase = "pending"
	darwinRoutingOwnershipActive  darwinRoutingOwnershipPhase = "active"
)

type darwinRoutingEnvironmentIdentity struct {
	HTTPProxy  string `json:"http_proxy,omitempty"`
	HTTPSProxy string `json:"https_proxy,omitempty"`
	NoProxy    string `json:"no_proxy,omitempty"`
	NodeCA     string `json:"node_extra_ca_certs,omitempty"`
}

type darwinRoutingEnvironmentOwnership struct {
	SchemaVersion int                                `json:"schema_version"`
	OwnerUID      int                                `json:"owner_uid"`
	Phase         darwinRoutingOwnershipPhase        `json:"phase"`
	Owned         []darwinRoutingEnvironmentIdentity `json:"owned"`
	Desired       darwinRoutingEnvironmentIdentity   `json:"desired"`
}

func localDarwinRoutingOwnershipPath() string {
	return filepath.Join(configDir(), darwinRoutingOwnershipFile)
}

func darwinEnvironmentIdentity(inputs darwinRoutingInputs) darwinRoutingEnvironmentIdentity {
	desired := darwinDesiredEnvironment(inputs)
	return darwinRoutingEnvironmentIdentity{
		HTTPProxy: desired["HTTP_PROXY"], HTTPSProxy: desired["HTTPS_PROXY"],
		NoProxy: desired["NO_PROXY"], NodeCA: desired["NODE_EXTRA_CA_CERTS"],
	}
}

func (identity darwinRoutingEnvironmentIdentity) values() map[string]string {
	return map[string]string{
		"HTTP_PROXY": identity.HTTPProxy, "HTTPS_PROXY": identity.HTTPSProxy,
		"NO_PROXY": identity.NoProxy, "NODE_EXTRA_CA_CERTS": identity.NodeCA,
	}
}

func validateDarwinRoutingEnvironmentIdentity(identity darwinRoutingEnvironmentIdentity) error {
	if identity.HTTPProxy != identity.HTTPSProxy {
		return errors.New("macOS routing ownership has inconsistent HTTP proxy endpoints")
	}
	if identity.HTTPProxy != "" {
		inputs, err := validateDarwinRoutingInputs(strings.TrimPrefix(identity.HTTPProxy, "http://"), "127.0.0.1:8401", identity.NodeCA)
		if err != nil || inputs.proxyURL != identity.HTTPProxy {
			return errors.New("macOS routing ownership has an invalid proxy endpoint")
		}
	} else if identity.NodeCA != "" || identity.NoProxy != "" {
		return errors.New("macOS routing ownership has support values without a process proxy")
	}
	if identity.NodeCA != "" && (!filepath.IsAbs(identity.NodeCA) || containsDarwinControlCharacter(identity.NodeCA) || strings.TrimSpace(identity.NodeCA) != identity.NodeCA) {
		return errors.New("macOS routing ownership has an invalid CA path")
	}
	if err := validateDarwinNoProxy(identity.NoProxy); err != nil {
		return err
	}
	return nil
}

func validateDarwinNoProxy(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > darwinNoProxyMaxBytes || containsDarwinControlCharacter(value) || strings.TrimSpace(value) != value {
		return errors.New("macOS NO_PROXY exceeds the supported canonical host list")
	}
	parts := strings.Split(value, ",")
	if len(parts)%2 != 0 {
		return errors.New("macOS NO_PROXY is not an apex/subdomain host sequence")
	}
	seen := make(map[string]struct{}, len(parts)/2)
	for index := 0; index < len(parts); index += 2 {
		host, err := applicationpolicy.NormalizeHost(parts[index])
		_, duplicate := seen[host]
		if err != nil || host != parts[index] || parts[index+1] != "."+host || duplicate {
			return errors.New("macOS NO_PROXY is not a canonical unique host sequence")
		}
		seen[host] = struct{}{}
	}
	return nil
}

func darwinNoProxyForPolicy(policy systemProxyPolicy) (string, error) {
	if policy.TrafficMode != "all_plus_exclusions" {
		return "", nil
	}
	cleaned, err := trafficrouting.ValidateExclusions(policy.HostExclusions)
	if err != nil {
		return "", fmt.Errorf("validate signed macOS host exclusions: %w", err)
	}
	seen := make(map[string]struct{}, len(cleaned))
	hosts := make([]string, 0, len(cleaned))
	for _, exclusion := range cleaned {
		if exclusion.Type != "host" {
			continue
		}
		if _, exists := seen[exclusion.Value]; exists {
			continue
		}
		seen[exclusion.Value] = struct{}{}
		hosts = append(hosts, exclusion.Value)
	}
	values := make([]string, 0, len(hosts)*2)
	for _, host := range hosts {
		values = append(values, host, "."+host)
	}
	value := strings.Join(values, ",")
	if err := validateDarwinNoProxy(value); err != nil {
		return "", err
	}
	return value, nil
}

func validateDarwinRoutingOwnership(record darwinRoutingEnvironmentOwnership) error {
	if record.SchemaVersion != darwinRoutingOwnershipSchema || record.OwnerUID != os.Getuid() {
		return errors.New("macOS routing ownership has an invalid schema or owner")
	}
	if record.Phase != darwinRoutingOwnershipPending && record.Phase != darwinRoutingOwnershipActive {
		return errors.New("macOS routing ownership has an invalid phase")
	}
	if len(record.Owned) == 0 || len(record.Owned) > 4 {
		return errors.New("macOS routing ownership has an invalid identity count")
	}
	if err := validateDarwinRoutingEnvironmentIdentity(record.Desired); err != nil {
		return err
	}
	desiredFound := false
	seen := make(map[darwinRoutingEnvironmentIdentity]struct{}, len(record.Owned))
	for _, identity := range record.Owned {
		if err := validateDarwinRoutingEnvironmentIdentity(identity); err != nil {
			return err
		}
		if _, duplicate := seen[identity]; duplicate {
			return errors.New("macOS routing ownership contains a duplicate identity")
		}
		seen[identity] = struct{}{}
		desiredFound = desiredFound || identity == record.Desired
	}
	if !desiredFound || (record.Phase == darwinRoutingOwnershipActive && (len(record.Owned) != 1 || record.Owned[0] != record.Desired)) {
		return errors.New("macOS routing ownership does not contain its desired identity")
	}
	return nil
}

func newDarwinRoutingOwnership(desired darwinRoutingEnvironmentIdentity, previous *darwinRoutingEnvironmentOwnership) darwinRoutingEnvironmentOwnership {
	owned := []darwinRoutingEnvironmentIdentity{desired}
	if previous != nil {
		for _, identity := range previous.Owned {
			duplicate := false
			for _, existing := range owned {
				duplicate = duplicate || existing == identity
			}
			if !duplicate {
				owned = append(owned, identity)
			}
		}
	}
	return darwinRoutingEnvironmentOwnership{
		SchemaVersion: darwinRoutingOwnershipSchema, OwnerUID: os.Getuid(),
		Phase: darwinRoutingOwnershipPending, Owned: owned, Desired: desired,
	}
}

func persistDarwinRoutingOwnership(record darwinRoutingEnvironmentOwnership) error {
	if err := validateDarwinRoutingOwnership(record); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if len(payload) > darwinRoutingOwnershipMaxBytes {
		return errors.New("macOS routing ownership exceeds the bounded size")
	}
	return atomicWriteDarwinCATrustState(localDarwinRoutingOwnershipPath(), payload)
}

func loadDarwinRoutingOwnership() (darwinRoutingEnvironmentOwnership, bool, error) {
	path := localDarwinRoutingOwnershipPath()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return darwinRoutingEnvironmentOwnership{}, false, nil
	}
	if err != nil {
		return darwinRoutingEnvironmentOwnership{}, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return darwinRoutingEnvironmentOwnership{}, true, errors.New("macOS routing ownership is not a private regular file")
	}
	payload, exists, err := readBoundedRegularFile(path, darwinRoutingOwnershipMaxBytes)
	if err != nil || !exists {
		return darwinRoutingEnvironmentOwnership{}, exists, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(payload)))
	decoder.DisallowUnknownFields()
	var record darwinRoutingEnvironmentOwnership
	if err := decoder.Decode(&record); err != nil {
		return darwinRoutingEnvironmentOwnership{}, true, err
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return darwinRoutingEnvironmentOwnership{}, true, err
	}
	if err := validateDarwinRoutingOwnership(record); err != nil {
		return darwinRoutingEnvironmentOwnership{}, true, err
	}
	return record, true, nil
}

func removeDarwinRoutingOwnership() error {
	if err := os.Remove(localDarwinRoutingOwnershipPath()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return syncDarwinServiceDirectory(filepath.Dir(localDarwinRoutingOwnershipPath()))
}

func restoreDarwinRoutingOwnership(record darwinRoutingEnvironmentOwnership, exists bool) error {
	if !exists {
		return removeDarwinRoutingOwnership()
	}
	return persistDarwinRoutingOwnership(record)
}

func darwinOwnershipMatches(record *darwinRoutingEnvironmentOwnership, name, value string) bool {
	if record == nil || value == "" {
		return false
	}
	for _, identity := range record.Owned {
		if wanted := identity.values()[name]; wanted != "" && darwinEnvironmentEqual(name, value, wanted) {
			return true
		}
	}
	return false
}
