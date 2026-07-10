package compliance_test

import (
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
)

// testReport builds a complete Report with realistic data for renderer tests.
func testReport() *compliance.Report {
	return &compliance.Report{
		Tenant: "acme-corp",
		Frameworks: []compliance.FrameworkReport{
			{
				Framework: "soc2",
				Version:   "2024",
				Status:    compliance.AssessmentSatisfied,
				Controls: []compliance.ControlReport{
					{
						ID:          "CC6.1",
						Title:       "Logical access security",
						Description: "The entity implements logical access security.",
						Status:      "satisfied",
						EvidenceItems: []compliance.EvidenceReport{
							{Capability: "rbac_enforcement", Label: "Policy decisions enforcing RBAC", Count: 150},
							{Capability: "identity_verification", Label: "Authenticated identity present", Count: 200},
						},
					},
					{
						ID:          "CC7.1",
						Title:       "Monitoring",
						Description: "Detection and monitoring procedures.",
						Status:      "satisfied",
						EvidenceItems: []compliance.EvidenceReport{
							{Capability: "audit_trail", Label: "Tamper-evident hash chain", Count: 200},
						},
					},
				},
			},
			{
				Framework: "gdpr",
				Version:   "2024",
				Status:    compliance.AssessmentSatisfied,
				Controls: []compliance.ControlReport{
					{
						ID:          "GDPR-25",
						Title:       "Data protection by design",
						Description: "Appropriate technical and organisational measures.",
						Status:      "satisfied",
						EvidenceItems: []compliance.EvidenceReport{
							{Capability: "data_protection", Label: "Identity HMAC binding", Count: 200},
						},
					},
				},
			},
		},
		Stats: audit.AuditStats{
			TotalRequests:    200,
			AllowCount:       180,
			BlockCount:       15,
			RestrictedCount:  5,
			UniqueIdentities: 42,
			AttackAttempts:   3,
			TopBlockReasons: []audit.ReasonCount{
				{Code: "prompt_injection", Count: 10},
				{Code: "tool_abuse", Count: 5},
			},
			TopRoles: []audit.RoleCount{
				{Role: "developer", Count: 120},
				{Role: "admin", Count: 80},
			},
		},
		ChainIntegrity: compliance.ChainStatus{
			Verified: true,
			Status:   compliance.ChainVerified,
			Message:  "All 200 records verified",
		},
		GeneratedAt:    time.Date(2026, 4, 16, 10, 0, 0, 0, time.UTC),
		GatewayVersion: "0.1.0",
	}
}
