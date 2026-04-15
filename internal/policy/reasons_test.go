package policy

import (
	"errors"
	"testing"
)

func TestReasonCodeValidate_IncludesJudgeCodes(t *testing.T) {
	cases := []ReasonCode{
		ReasonJudgeBlocked,
		ReasonJudgeUnavailable,
	}
	for _, c := range cases {
		if err := c.Validate(); err != nil {
			t.Errorf("%q should validate, got %v", c, err)
		}
	}
}

func TestReasonCodeValidate_RejectsUnknown(t *testing.T) {
	if err := ReasonCode("totally_made_up").Validate(); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("got %v", err)
	}
}
