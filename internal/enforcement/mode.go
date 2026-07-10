// Package enforcement adapts policy findings to runtime behavior.
package enforcement

import "github.com/aifw/aifw/internal/tenant"

// Disposition is the orchestrator action for a successfully evaluated finding.
type Disposition uint8

const (
	Permit Disposition = iota
	Deny
	Observe
)

// Adapt converts a policy mode and finding into an orchestrator action.
// Unknown and empty modes fail closed. Evaluation/detector errors must bypass
// this adapter and remain hard failures at the caller.
func Adapt(mode tenant.Mode, violation bool) Disposition {
	if !violation {
		return Permit
	}
	switch mode {
	case tenant.ModeMonitor, tenant.ModeShadow:
		return Observe
	case tenant.ModeBlock, "":
		return Deny
	default:
		return Deny
	}
}

func IsObserveOnly(mode tenant.Mode) bool {
	return mode == tenant.ModeMonitor || mode == tenant.ModeShadow
}
