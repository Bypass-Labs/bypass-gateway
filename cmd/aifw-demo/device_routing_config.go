package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const defaultDeviceTrafficModesJSON = `{"windows":"ai_only","macos":"ai_only","linux":"ai_only"}`
const defaultDeviceTrafficExclusionsJSON = `{"windows":[],"macos":[],"linux":[]}`

type deviceRoutingConfig struct {
	TrafficModes      map[string]string
	TrafficExclusions map[string][]trafficExclusion
}

func defaultDeviceRoutingConfig() deviceRoutingConfig {
	modes := make(map[string]string, len(deviceTrafficOSes))
	exclusions := make(map[string][]trafficExclusion, len(deviceTrafficOSes))
	for _, os := range deviceTrafficOSes {
		modes[os] = "ai_only"
		exclusions[os] = []trafficExclusion{}
	}
	return deviceRoutingConfig{TrafficModes: modes, TrafficExclusions: exclusions}
}

func normalizeDeviceRoutingConfig(modes map[string]string, exclusions map[string][]trafficExclusion) (deviceRoutingConfig, error) {
	config := defaultDeviceRoutingConfig()
	for os, mode := range modes {
		if !validDeviceTrafficOS(os) || !deviceTrafficModeValues[mode] {
			return deviceRoutingConfig{}, fmt.Errorf("invalid stored traffic mode %s=%q", os, mode)
		}
		config.TrafficModes[os] = mode
	}
	for os, list := range exclusions {
		if !validDeviceTrafficOS(os) {
			return deviceRoutingConfig{}, fmt.Errorf("invalid stored traffic exclusion OS %q", os)
		}
		cleaned, err := validateTrafficExclusions(list)
		if err != nil {
			return deviceRoutingConfig{}, fmt.Errorf("invalid stored %s traffic exclusions: %w", os, err)
		}
		config.TrafficExclusions[os] = cleaned
	}
	return config, nil
}

func (rt *demoRuntime) deviceRoutingConfig(ctx context.Context, tenantID string) (deviceRoutingConfig, error) {
	if rt == nil {
		return deviceRoutingConfig{}, errors.New("runtime unavailable")
	}
	if rt.demoDB == nil || rt.demoDB.db == nil {
		return normalizeDeviceRoutingConfig(rt.deviceTrafficModesFor(tenantID), rt.deviceTrafficExclusionsFor(tenantID))
	}
	var modesJSON, exclusionsJSON []byte
	err := rt.demoDB.db.QueryRowContext(ctx, `
		SELECT traffic_modes, traffic_exclusions
		FROM demo.device_routing_configs
		WHERE tenant_id = $1`, tenantID).Scan(&modesJSON, &exclusionsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return defaultDeviceRoutingConfig(), nil
	}
	if err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("read device routing config: %w", err)
	}
	var modes map[string]string
	var exclusions map[string][]trafficExclusion
	if err := json.Unmarshal(modesJSON, &modes); err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("decode stored traffic modes: %w", err)
	}
	if err := json.Unmarshal(exclusionsJSON, &exclusions); err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("decode stored traffic exclusions: %w", err)
	}
	return normalizeDeviceRoutingConfig(modes, exclusions)
}

// updateDeviceRoutingConfig applies partial per-OS patches in one PostgreSQL
// statement. JSONB merge avoids lost updates when two administrators change
// different OSes concurrently, and RETURNING makes the response reflect the
// same committed revision that subsequent client bundles will read.
func (rt *demoRuntime) updateDeviceRoutingConfig(
	ctx context.Context,
	tenantID string,
	modePatch map[string]string,
	exclusionPatch map[string][]trafficExclusion,
) (deviceRoutingConfig, error) {
	if rt == nil {
		return deviceRoutingConfig{}, errors.New("runtime unavailable")
	}
	if rt.demoDB == nil || rt.demoDB.db == nil {
		for os, mode := range modePatch {
			rt.setDeviceTrafficMode(tenantID, os, mode)
		}
		for os, exclusions := range exclusionPatch {
			rt.setDeviceTrafficExclusions(tenantID, os, exclusions)
		}
		return rt.deviceRoutingConfig(ctx, tenantID)
	}
	if modePatch == nil {
		modePatch = map[string]string{}
	}
	if exclusionPatch == nil {
		exclusionPatch = map[string][]trafficExclusion{}
	}
	modesJSON, err := json.Marshal(modePatch)
	if err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("encode traffic mode patch: %w", err)
	}
	exclusionsJSON, err := json.Marshal(exclusionPatch)
	if err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("encode traffic exclusion patch: %w", err)
	}
	var storedModesJSON, storedExclusionsJSON []byte
	err = rt.demoDB.db.QueryRowContext(ctx, `
		INSERT INTO demo.device_routing_configs
			(tenant_id, traffic_modes, traffic_exclusions)
		VALUES (
			$1,
			$2::jsonb || $3::jsonb,
			$4::jsonb || $5::jsonb
		)
		ON CONFLICT (tenant_id) DO UPDATE SET
			traffic_modes = demo.device_routing_configs.traffic_modes || $3::jsonb,
			traffic_exclusions = demo.device_routing_configs.traffic_exclusions || $5::jsonb,
			revision = demo.device_routing_configs.revision + 1,
			updated_at = now()
		RETURNING traffic_modes, traffic_exclusions`,
		tenantID, defaultDeviceTrafficModesJSON, string(modesJSON),
		defaultDeviceTrafficExclusionsJSON, string(exclusionsJSON),
	).Scan(&storedModesJSON, &storedExclusionsJSON)
	if err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("persist device routing config: %w", err)
	}
	var storedModes map[string]string
	var storedExclusions map[string][]trafficExclusion
	if err := json.Unmarshal(storedModesJSON, &storedModes); err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("decode persisted traffic modes: %w", err)
	}
	if err := json.Unmarshal(storedExclusionsJSON, &storedExclusions); err != nil {
		return deviceRoutingConfig{}, fmt.Errorf("decode persisted traffic exclusions: %w", err)
	}
	return normalizeDeviceRoutingConfig(storedModes, storedExclusions)
}
