package compliance

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// oscalRoot is the top-level OSCAL Assessment Results envelope.
type oscalRoot struct {
	AssessmentResults oscalAssessmentResults `json:"assessment-results"`
}

type oscalAssessmentResults struct {
	UUID     string        `json:"uuid"`
	Metadata oscalMetadata `json:"metadata"`
	Results  []oscalResult `json:"results"`
}

type oscalMetadata struct {
	Title        string `json:"title"`
	LastModified string `json:"last-modified"`
	Version      string `json:"version"`
	OSCALVersion string `json:"oscal-version"`
}

type oscalResult struct {
	UUID     string         `json:"uuid"`
	Title    string         `json:"title"`
	Start    string         `json:"start"`
	End      string         `json:"end"`
	Findings []oscalFinding `json:"findings"`
}

type oscalFinding struct {
	UUID        string      `json:"uuid"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Target      oscalTarget `json:"target"`
}

type oscalTarget struct {
	Type     string      `json:"type"`
	TargetID string      `json:"target-id"`
	Status   oscalStatus `json:"status"`
}

type oscalStatus struct {
	State string `json:"state"`
}

// RenderOSCAL produces NIST OSCAL Assessment Results JSON from a Report.
func RenderOSCAL(report *Report) ([]byte, error) {
	var findings []oscalFinding
	for _, fw := range report.Frameworks {
		for _, ctrl := range fw.Controls {
			state := "not-satisfied"
			if ctrl.Status == "satisfied" {
				state = "satisfied"
			}
			evidenceCount := 0
			for _, evidence := range ctrl.EvidenceItems {
				evidenceCount += evidence.Count
			}
			findings = append(findings, oscalFinding{
				UUID:        uuid.New().String(),
				Title:       ctrl.Title,
				Description: fmt.Sprintf("%s Evidence assessment: %s (%d predicate matches).", ctrl.Description, ctrl.Status, evidenceCount),
				Target: oscalTarget{
					Type:     "objective-id",
					TargetID: ctrl.ID,
					Status:   oscalStatus{State: state},
				},
			})
		}
	}

	root := oscalRoot{
		AssessmentResults: oscalAssessmentResults{
			UUID: uuid.New().String(),
			Metadata: oscalMetadata{
				Title:        "AI Gateway Compliance Assessment",
				LastModified: report.GeneratedAt.Format(time.RFC3339),
				Version:      "1.0.0",
				OSCALVersion: "1.1.2",
			},
			Results: []oscalResult{
				{
					UUID:     uuid.New().String(),
					Title:    "Assessment for " + report.Tenant,
					Start:    report.GeneratedAt.Format(time.RFC3339),
					End:      report.GeneratedAt.Format(time.RFC3339),
					Findings: findings,
				},
			},
		},
	}

	return json.MarshalIndent(root, "", "  ")
}
