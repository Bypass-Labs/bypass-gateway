// Package judge implements the Slice-7 Phase-1 Tier-2 LLM judge.
//
// The judge wraps internal/llmclient.Client with a hardened prompt
// builder, strict JSON parser, in-process token-bucket rate limiter,
// daily request/spend caps, and a circuit breaker. It is consumed by
// internal/detection.Detector via the detection.Judge interface; the
// adapter that satisfies that interface lives in cmd/aifw and
// cmd/aifw-demo so this package never imports the detection root or
// the identity package.
//
// Threat-model anchors (TRD §5.4.3):
//   - T9  judge-spoofed false negative (FailClosed rules dominate)
//   - T17 judge-prompt-injection (delimiter, nonce, two-role framing,
//     strict JSON, schema-only response)
//   - T18 provider-cache cross-tenant side channel (no tenant id sent,
//     128-bit per-request nonce makes every body unique)
//
// All Evaluate failure modes collapse to a Decision with VerdictUnknown
// and a typed JudgeReason; the detector decides policy from there.
package judge
