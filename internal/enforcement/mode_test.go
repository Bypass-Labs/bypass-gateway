package enforcement

import (
	"testing"

	"github.com/aifw/aifw/internal/tenant"
)

func TestAdapt(t *testing.T) {
	tests := []struct {
		name      string
		mode      tenant.Mode
		violation bool
		want      Disposition
	}{
		{name: "clean block", mode: tenant.ModeBlock, want: Permit},
		{name: "clean monitor", mode: tenant.ModeMonitor, want: Permit},
		{name: "block violation", mode: tenant.ModeBlock, violation: true, want: Deny},
		{name: "monitor violation", mode: tenant.ModeMonitor, violation: true, want: Observe},
		{name: "shadow violation", mode: tenant.ModeShadow, violation: true, want: Observe},
		{name: "empty fails closed", violation: true, want: Deny},
		{name: "unknown fails closed", mode: tenant.Mode("invalid"), violation: true, want: Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Adapt(tt.mode, tt.violation); got != tt.want {
				t.Fatalf("Adapt(%q, %v) = %v, want %v", tt.mode, tt.violation, got, tt.want)
			}
		})
	}
}
