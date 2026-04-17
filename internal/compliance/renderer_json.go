package compliance

import "encoding/json"

// RenderJSON serialises the report as indented JSON.
func RenderJSON(report *Report) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}
