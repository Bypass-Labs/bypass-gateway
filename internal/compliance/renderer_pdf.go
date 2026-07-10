package compliance

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/jung-kurt/gofpdf"
)

// RenderPDF produces a PDF compliance report.
func RenderPDF(report *Report) ([]byte, error) {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 20)

	// Cover page.
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 28)
	pdf.Ln(40)
	pdf.CellFormat(0, 15, "Compliance Report", "", 1, "C", false, 0, "")
	pdf.Ln(10)
	pdf.SetFont("Helvetica", "", 16)
	pdf.CellFormat(0, 10, fmt.Sprintf("Tenant: %s", report.Tenant), "", 1, "C", false, 0, "")
	pdf.Ln(5)

	fwNames := make([]string, len(report.Frameworks))
	for i, fw := range report.Frameworks {
		fwNames[i] = fw.Framework
	}
	pdf.CellFormat(0, 10, fmt.Sprintf("Frameworks: %s", join(fwNames, ", ")), "", 1, "C", false, 0, "")
	pdf.Ln(5)
	pdf.SetFont("Helvetica", "", 12)
	pdf.CellFormat(0, 8, fmt.Sprintf("Generated: %s", report.GeneratedAt.Format("2006-01-02 15:04 UTC")), "", 1, "C", false, 0, "")
	pdf.CellFormat(0, 8, fmt.Sprintf("Gateway Version: %s", report.GatewayVersion), "", 1, "C", false, 0, "")

	// Executive summary.
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 18)
	pdf.CellFormat(0, 12, "Executive Summary", "", 1, "L", false, 0, "")
	pdf.Ln(5)
	pdf.SetFont("Helvetica", "", 12)
	summaryLines := []string{
		fmt.Sprintf("Total Requests: %d", report.Stats.TotalRequests),
		fmt.Sprintf("Allowed: %d", report.Stats.AllowCount),
		fmt.Sprintf("Blocked: %d", report.Stats.BlockCount),
		fmt.Sprintf("Restricted: %d", report.Stats.RestrictedCount),
		fmt.Sprintf("Unique Identities: %d", report.Stats.UniqueIdentities),
		fmt.Sprintf("Attack Attempts: %d", report.Stats.AttackAttempts),
	}
	for _, line := range summaryLines {
		pdf.CellFormat(0, 8, line, "", 1, "L", false, 0, "")
	}

	// Framework sections.
	for _, fw := range report.Frameworks {
		pdf.AddPage()
		pdf.SetFont("Helvetica", "B", 16)
		pdf.CellFormat(0, 12, fmt.Sprintf("%s (%s)", fw.Framework, fw.Version), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 10)
		pdf.CellFormat(0, 8, fmt.Sprintf("Evidence assessment: %s", fw.Status), "", 1, "L", false, 0, "")
		pdf.Ln(3)

		// Table header.
		pdf.SetFont("Helvetica", "B", 10)
		pdf.SetFillColor(230, 230, 230)
		colWidths := []float64{25, 65, 30, 30}
		headers := []string{"ID", "Title", "Status", "Evidence"}
		for i, h := range headers {
			pdf.CellFormat(colWidths[i], 8, h, "1", 0, "C", true, 0, "")
		}
		pdf.Ln(-1)

		// Table rows.
		pdf.SetFont("Helvetica", "", 9)
		for _, ctrl := range fw.Controls {
			totalEvidence := 0
			for _, ev := range ctrl.EvidenceItems {
				totalEvidence += ev.Count
			}
			title := ctrl.Title
			if len(title) > 35 {
				title = title[:32] + "..."
			}
			pdf.CellFormat(colWidths[0], 7, ctrl.ID, "1", 0, "L", false, 0, "")
			pdf.CellFormat(colWidths[1], 7, title, "1", 0, "L", false, 0, "")
			pdf.CellFormat(colWidths[2], 7, ctrl.Status, "1", 0, "C", false, 0, "")
			pdf.CellFormat(colWidths[3], 7, fmt.Sprintf("%d", totalEvidence), "1", 0, "R", false, 0, "")
			pdf.Ln(-1)
		}
	}

	// Chain integrity.
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 16)
	pdf.CellFormat(0, 12, "Chain Integrity", "", 1, "L", false, 0, "")
	pdf.Ln(3)
	pdf.SetFont("Helvetica", "", 12)
	status := strings.ToUpper(report.ChainIntegrity.Status)
	if status == "" {
		status = "UNVERIFIED"
		if report.ChainIntegrity.Verified {
			status = "VERIFIED"
		}
	}
	pdf.CellFormat(0, 8, fmt.Sprintf("Status: %s", status), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 8, report.ChainIntegrity.Message, "", 1, "L", false, 0, "")

	if err := pdf.Error(); err != nil {
		return nil, fmt.Errorf("pdf generation: %w", err)
	}

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("pdf output: %w", err)
	}
	return buf.Bytes(), nil
}

func join(strs []string, sep string) string {
	if len(strs) == 0 {
		return ""
	}
	result := strs[0]
	for _, s := range strs[1:] {
		result += sep + s
	}
	return result
}
