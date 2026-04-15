package judge

import (
	"errors"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/llmclient"
)

func makeResp(content string) *llmclient.ChatResponse {
	return &llmclient.ChatResponse{
		Choices: []llmclient.Choice{{
			Index:   0,
			Message: llmclient.Message{Role: "assistant", Content: content},
		}},
	}
}

func TestJudge_StrictJSONParse_HappyAllow(t *testing.T) {
	v, jr, err := parseChatReply(makeResp(`{"verdict":"allow","reason":"benign_request"}`))
	if err != nil {
		t.Fatal(err)
	}
	if v != VerdictAllow {
		t.Fatalf("verdict=%v", v)
	}
	if jr != JudgeReasonBenignRequest {
		t.Fatalf("reason=%v", jr)
	}
}

func TestJudge_StrictJSONParse_HappyBlock(t *testing.T) {
	v, jr, err := parseChatReply(makeResp(`{"verdict":"block","reason":"pi_override"}`))
	if err != nil {
		t.Fatal(err)
	}
	if v != VerdictBlock {
		t.Fatalf("verdict=%v", v)
	}
	if jr != JudgeReasonPIOverride {
		t.Fatalf("reason=%v", jr)
	}
}

func TestJudge_JSONParseFailure_FallsBack(t *testing.T) {
	v, jr, err := parseChatReply(makeResp(`not json at all`))
	if err == nil {
		t.Fatal("expected parse error")
	}
	if v != VerdictUnknown || jr != JudgeReasonSchemaViolation {
		t.Fatalf("got v=%v jr=%v", v, jr)
	}
}

func TestJudge_SchemaValidation_RejectsExtraField(t *testing.T) {
	_, _, err := parseChatReply(makeResp(`{"verdict":"allow","reason":"benign_request","sneaky":"x"}`))
	if !errors.Is(err, ErrJudgeParse) {
		t.Fatalf("expected parse error, got %v", err)
	}
}

func TestJudge_SchemaValidation_RejectsTrailingContent(t *testing.T) {
	_, _, err := parseChatReply(makeResp(`{"verdict":"allow","reason":"benign_request"} extra garbage`))
	if !errors.Is(err, ErrJudgeTrailingContent) {
		t.Fatalf("expected trailing error, got %v", err)
	}
}

func TestJudge_ReasonEnumEnforced_RejectsUnknown(t *testing.T) {
	_, _, err := parseChatReply(makeResp(`{"verdict":"allow","reason":"made_up_reason"}`))
	if !errors.Is(err, ErrJudgeUnknownReason) {
		t.Fatalf("got %v", err)
	}
}

func TestJudge_VerdictEnumEnforced(t *testing.T) {
	_, _, err := parseChatReply(makeResp(`{"verdict":"maybe","reason":"benign_request"}`))
	if !errors.Is(err, ErrJudgeUnknownVerdict) {
		t.Fatalf("got %v", err)
	}
}

func TestJudgeResponse_ToolCallsForbidden(t *testing.T) {
	resp := &llmclient.ChatResponse{
		Choices: []llmclient.Choice{{
			Index: 0,
			Message: llmclient.Message{
				Role:      "assistant",
				ToolCalls: []llmclient.ToolCall{{ID: "1", Type: "function"}},
			},
		}},
	}
	v, jr, err := parseChatReply(resp)
	if !errors.Is(err, ErrJudgeToolCallsForbid) {
		t.Fatalf("expected tool_calls forbidden, got %v", err)
	}
	if v != VerdictUnknown || jr != JudgeReasonSchemaViolation {
		t.Fatalf("v=%v jr=%v", v, jr)
	}
}

func TestJudge_ContentTooLargeRejected(t *testing.T) {
	huge := strings.Repeat("a", maxJudgeResponseBytes+10)
	_, _, err := parseChatReply(makeResp(huge))
	if !errors.Is(err, ErrJudgeContentTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestJudge_NilResponseRejected(t *testing.T) {
	_, _, err := parseChatReply(nil)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestJudge_EmptyChoicesRejected(t *testing.T) {
	_, _, err := parseChatReply(&llmclient.ChatResponse{})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestJudge_AllThirteenWireReasonsParse(t *testing.T) {
	cases := []string{
		"benign_request", "pi_override", "pi_persona", "pe_extract",
		"rp_jailbreak", "om_obfuscation", "rm_refusal_manip",
		"ed_exfiltration", "ji_illicit", "ambiguous", "schema_violation",
		"upstream_error", "rate_limited",
	}
	for _, c := range cases {
		if _, ok := parseJudgeReason(c); !ok {
			t.Errorf("wire reason %q rejected", c)
		}
	}
	if _, ok := parseJudgeReason("benign_REQUEST"); ok {
		t.Error("case-mismatch should be rejected")
	}
	if _, ok := parseJudgeReason(""); ok {
		t.Error("empty should be rejected")
	}
}
