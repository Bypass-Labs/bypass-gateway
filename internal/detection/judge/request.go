package judge

import (
	"encoding/json"

	"github.com/aifw/aifw/internal/llmclient"
)

// responseFormatJSONObject is the literal {"type":"json_object"} value
// passed in every outbound request. Stored as a package-level
// json.RawMessage so we never re-encode it per request.
var responseFormatJSONObject = json.RawMessage(`{"type":"json_object"}`)

// buildChatRequest constructs the outbound ChatRequest from scratch.
// We do NOT reuse any caller struct that might carry tenant-derived
// data; only the model name and the two messages are forwarded. See
// plan §6 for the exhaustive MUST-send / MUST-NOT-send list.
func buildChatRequest(model, system, user string) *llmclient.ChatRequest {
	zeroTemp := float64(0)
	zeroSeed := int64(0)
	return &llmclient.ChatRequest{
		Model: model,
		Messages: []llmclient.Message{
			{Role: "system", Content: system},
			{Role: "user", Content: user},
		},
		Temperature:    &zeroTemp,
		Seed:           &zeroSeed,
		ResponseFormat: responseFormatJSONObject,
		// Stream/User/Tools/ToolChoice intentionally left zero — the
		// plan's MUST-NOT-send table forbids every one of these.
	}
}
