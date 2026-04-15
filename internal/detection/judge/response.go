package judge

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/aifw/aifw/internal/llmclient"
)

// maxJudgeResponseBytes caps the model's response body. llmclient
// already caps the full HTTP body at 2 MiB; this 4 KiB cap is judge-
// internal defense-in-depth against a single oversized choice.
const maxJudgeResponseBytes = 4 * 1024

// rawJudgeReply is the strict on-wire shape. DisallowUnknownFields on
// the decoder rejects any extra keys.
type rawJudgeReply struct {
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

// parseChatReply applies every defense the plan calls out:
//
//   - nil/empty choices → schema violation
//   - tool_calls populated → schema violation (T17 regression guard)
//   - content over 4 KiB → schema violation
//   - DisallowUnknownFields → schema violation
//   - trailing bytes after the single object → schema violation
//   - verdict word outside {block, allow} → schema violation
//   - reason word outside the 13-string closed enum → schema violation
//
// The attacker-controlled content string is NEVER returned in an
// error; the caller logs only the typed sentinel and the choice index.
func parseChatReply(resp *llmclient.ChatResponse) (Verdict, JudgeReason, error) {
	if resp == nil || len(resp.Choices) == 0 {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeSchemaViolation
	}
	choice := resp.Choices[0]
	if len(choice.Message.ToolCalls) != 0 {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeToolCallsForbid
	}
	content := choice.Message.Content
	if len(content) > maxJudgeResponseBytes {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeContentTooLarge
	}
	dec := json.NewDecoder(io.LimitReader(strings.NewReader(content), int64(maxJudgeResponseBytes)))
	dec.DisallowUnknownFields()
	var rr rawJudgeReply
	if err := dec.Decode(&rr); err != nil {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeParse
	}
	if dec.More() {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeTrailingContent
	}
	v, ok := parseVerdictWord(rr.Verdict)
	if !ok {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeUnknownVerdict
	}
	jr, ok := parseJudgeReason(rr.Reason)
	if !ok {
		return VerdictUnknown, JudgeReasonSchemaViolation, ErrJudgeUnknownReason
	}
	return v, jr, nil
}
