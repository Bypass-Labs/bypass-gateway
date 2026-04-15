package llmclient

// Retry policy is intentionally narrow:
//
//   - Chat POSTs (the only POST this client ever issues) are NEVER retried.
//     The security review explicitly required zero retries on POST so we
//     never produce a double side-effect on the upstream.
//
//   - Idempotent GETs (none today, but reserved) MAY retry on dial errors
//     and pre-headers-sent 5xx, with full-jitter backoff capped at 2s and
//     a max of 2 retries.
//
// Because the only public methods today are ChatCompletions and
// StreamChatCompletions, both POST, this file is intentionally a stub —
// the policy is enforced by the absence of any retry loop in client.go.
//
// Tests in retry_test.go assert that a POST that gets a 502 is returned to
// the caller with zero retries.
