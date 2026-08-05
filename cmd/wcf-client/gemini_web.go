package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
)

const geminiWebStreamGenerateSuffix = "/_/bardchatui/data/assistant.lamda.bardfrontendservice/streamgenerate"

func isGeminiWebStreamGeneratePath(path string) bool {
	lowerPath := strings.ToLower(strings.TrimSpace(path))
	if cut := strings.IndexAny(lowerPath, "?#"); cut >= 0 {
		lowerPath = lowerPath[:cut]
	}
	return strings.HasSuffix(strings.TrimSuffix(lowerPath, "/"), geminiWebStreamGenerateSuffix)
}

// extractGeminiWebPrompt decodes the current Gemini browser form transport.
// The boolean distinguishes a recognized f.req envelope from unrelated or
// unknown bodies so content inspection can fail closed without scanning
// provider-owned metadata.
func extractGeminiWebPrompt(body []byte) ([]byte, bool) {
	if len(body) == 0 || int64(len(body)) > maxInspectedRequestBody {
		return nil, false
	}
	rawBody := string(body)
	if !strings.Contains(rawBody, "f.req=") {
		return nil, false
	}
	form, err := url.ParseQuery(rawBody)
	values, recognized := form["f.req"]
	if !recognized {
		// The transport is still recognized when an invalid escape prevents
		// ParseQuery from returning the field. Callers must treat this as an
		// unavailable current-user view, not fall back to scanning raw metadata.
		return nil, true
	}
	if err != nil || len(values) == 0 || values[0] == "" {
		return nil, true
	}

	var envelope []json.RawMessage
	if json.Unmarshal([]byte(values[0]), &envelope) != nil || len(envelope) < 2 {
		return nil, true
	}
	var encodedRequest string
	if json.Unmarshal(envelope[1], &encodedRequest) != nil || encodedRequest == "" {
		return nil, true
	}
	var request []json.RawMessage
	if json.Unmarshal([]byte(encodedRequest), &request) != nil || len(request) == 0 {
		return nil, true
	}
	var promptFrame []json.RawMessage
	if json.Unmarshal(request[0], &promptFrame) != nil || len(promptFrame) == 0 {
		return nil, true
	}
	var prompt string
	if json.Unmarshal(promptFrame[0], &prompt) != nil {
		return nil, true
	}
	return []byte(prompt), true
}

// extractGeminiWebResponse decodes the length-prefixed, XSSI-protected
// StreamGenerate response frames used by the Gemini browser application.
func extractGeminiWebResponse(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var result string
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), maxBodyCapture)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "[[") {
			continue
		}
		var frames []json.RawMessage
		if json.Unmarshal([]byte(line), &frames) != nil {
			continue
		}
		for _, rawFrame := range frames {
			var frame []json.RawMessage
			if json.Unmarshal(rawFrame, &frame) != nil || len(frame) < 3 {
				continue
			}
			var tag, encodedPayload string
			if json.Unmarshal(frame[0], &tag) != nil || tag != "wrb.fr" ||
				json.Unmarshal(frame[2], &encodedPayload) != nil {
				continue
			}
			var payload any
			if json.Unmarshal([]byte(encodedPayload), &payload) != nil {
				continue
			}
			candidate, ok := nestedJSONArrayValue(payload, 4, 0, 1, 0)
			if !ok {
				continue
			}
			if text, ok := candidate.(string); ok && text != "" {
				result = text
			}
		}
	}
	return truncateStr(result, 4000)
}

func nestedJSONArrayValue(value any, indexes ...int) (any, bool) {
	current := value
	for _, index := range indexes {
		items, ok := current.([]any)
		if !ok || index < 0 || index >= len(items) {
			return nil, false
		}
		current = items[index]
	}
	return current, true
}
