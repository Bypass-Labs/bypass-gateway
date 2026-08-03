# Provider capture qualification

The application catalog controls policy assignment. It does not, by itself,
prove that a provider's prompt and response transport is understood. Capture
support is tracked separately in
`extension/src/shared/provider-capture.ts` and enforced against the backend
catalog by tests.

## Support levels

- **Web fixture verified** means the current proprietary website request and
  response shapes have a provider-shaped regression fixture. ChatGPT, Claude,
  and Gemini also have prior live browser qualification.
- **Protocol covered** means the documented public API envelope is decoded by
  hostname-independent adapters. This includes customer-owned gateways and
  applications on arbitrary domains when their policy enables capture.
- **Web transport pending** means policy enforcement still works for the
  website, but prompt/response capture must not be promised until its current
  proprietary transport has been captured, redacted, and added as a fixture.

## Capability matrix

| Application | Proprietary website | Covered public protocol |
|---|---|---|
| ChatGPT | Web fixture verified | OpenAI Chat Completions and Responses |
| Claude | Web fixture verified | Anthropic Messages |
| Gemini | Web fixture verified | Gemini GenerateContent, Interactions, and OpenAI-compatible Chat Completions |
| Microsoft Copilot | Web transport pending | None qualified |
| Perplexity | Web transport pending | Sonar `/v1/sonar` |
| DeepSeek | Web transport pending | OpenAI Chat Completions, Responses, and Anthropic Messages |
| Grok | Web transport pending | OpenAI-compatible Chat Completions and Responses |
| Groq | Web transport pending | OpenAI-compatible Chat Completions and Responses |
| Mistral | Web transport pending | OpenAI-compatible Chat Completions |
| Poe | Web transport pending | OpenAI-compatible Chat Completions, Responses, and Anthropic Messages |
| You.com | Web transport pending | None qualified; the documented Search API is not a chat transport |
| AI Studio | Web transport pending | Gemini GenerateContent, Interactions, and OpenAI-compatible Chat Completions |
| Cohere | Web transport pending | Cohere v1/v2 Chat |
| OpenRouter | Web transport pending | OpenAI Chat Completions, Responses, and Anthropic Messages |
| Kimi | Web transport pending | OpenAI-compatible Chat Completions |

The public adapters follow current provider documentation: [OpenAI Responses](https://platform.openai.com/docs/api-reference/responses-streaming), [Gemini OpenAI compatibility](https://ai.google.dev/gemini-api/docs/openai), [Gemini Interactions](https://ai.google.dev/api/interactions-api), [Perplexity Sonar](https://docs.perplexity.ai/api-reference/sonar-post), [DeepSeek](https://api-docs.deepseek.com/), [xAI](https://docs.x.ai/developers/rest-api-reference/inference/chat), [Groq](https://console.groq.com/docs/openai), [Mistral](https://docs.mistral.ai/api), [Poe](https://creator.poe.com/docs/external-applications/openai-compatible-api), [Cohere](https://docs.cohere.com/v2/reference/chat), [OpenRouter](https://openrouter.ai/docs/quickstart), and [Kimi](https://platform.kimi.ai/docs/api/chat).

## Reliability contract

The browser extension and the shared Windows/macOS/Linux proxy report only
sanitized parser health alongside normal usage telemetry:

- `capture_protocol`
- `capture_request_status`: `parsed` or `missing`
- `capture_response_status`: `parsed`, `missing`, or `http_error`

These fields contain no prompt or response fragments. They distinguish an
empty model answer from a transport drift and make provider regressions visible
without collecting diagnostic content.

Both OpenAI-compatible adapters are hostname-independent. Chat Completions
matches any generation path ending in `/chat/completions`; Responses matches a
generation path ending in `/responses`. A customer domain is observed only
after signed application policy grants the browser extension or desktop proxy
coverage for that domain.

## Qualifying a proprietary website

1. Use a dedicated test account and send a unique non-sensitive prompt.
2. Record the request path, request envelope, response envelope or terminal SSE
   events, and token-usage fields. Remove cookies, authorization headers,
   account identifiers, conversation identifiers, and content not needed by the
   parser.
3. Add the redacted provider-shaped fixture to the browser hook tests and, when
   the desktop proxy can observe the same route, to the Go proxy tests.
4. Verify one non-streaming and one streaming response, an HTTP error, an empty
   response, and a long stream that exceeds the parser's retained buffer.
5. Run the full extension, desktop-client, and backend suites. Then perform a
   live browser canary and confirm `parsed` request/response health in Activity.
6. Change `browserQualification` to `fixture_verified` only after that evidence
   exists. Re-qualify whenever the sanitized health signal changes to `missing`.

Deploy the backend schema first, then desktop clients and the extension. Older
desktop clients remain accepted, while new clients need the backend to accept
the optional capture-health fields before rollout.
