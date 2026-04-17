package compliance_test

import (
	"testing"

	"github.com/aifw/aifw/internal/compliance"
)

func TestRenderPDF(t *testing.T) {
	report := testReport()

	data, err := compliance.RenderPDF(report)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("RenderPDF returned empty output")
	}
	// PDF files must start with %PDF.
	if len(data) < 4 || string(data[:4]) != "%PDF" {
		t.Fatalf("output does not start with %%PDF, got %q", string(data[:min(20, len(data))]))
	}
}
