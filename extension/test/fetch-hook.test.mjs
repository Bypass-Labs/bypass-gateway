import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const hookSource = readFileSync(new URL('../src/content/fetch-hook.js', import.meta.url), 'utf8');
const aiURL = 'https://api.openai.com/v1/chat/completions';

function payload(prompt) {
  return JSON.stringify({
    model: 'gpt-test',
    messages: [{ role: 'user', content: prompt }],
  });
}

function response() {
  return new Response(JSON.stringify({
    choices: [{ message: { content: 'done' } }],
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

function openAIResponsesResponse() {
  return new Response(JSON.stringify({
    id: 'resp_test',
    output: [{
      type: 'message',
      role: 'assistant',
      content: [{ type: 'output_text', text: 'Responses API reply' }],
    }],
    usage: { input_tokens: 13, output_tokens: 5, total_tokens: 18 },
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

function openAIResponsesStreamResponse() {
  return new Response([
    `data: ${JSON.stringify({ type: 'response.created', response: { id: 'resp_test' }, padding: 'x'.repeat(40_000) })}`,
    'data: {"type":"response.output_text.delta","delta":"streamed "}',
    'data: {"type":"response.output_text.delta","delta":"Responses reply"}',
    'data: {"type":"response.completed","response":{"usage":{"input_tokens":21,"output_tokens":8}}}',
    'data: [DONE]',
    '',
  ].join('\n'), {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function geminiInteractionResponse() {
  return new Response(JSON.stringify({
    id: 'int_test',
    object: 'interaction',
    status: 'completed',
    steps: [
      { type: 'user_input', content: [{ type: 'text', text: 'request copy' }] },
      { type: 'model_output', content: [{ type: 'text', text: 'Gemini interaction reply' }] },
    ],
    usage: { total_input_tokens: 16, total_output_tokens: 6, total_tokens: 22 },
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

function geminiResponse() {
  return new Response(JSON.stringify({
    candidates: [{ content: { parts: [{ text: 'GEMINI-OK' }] } }],
    usageMetadata: { promptTokenCount: 7, candidatesTokenCount: 3 },
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

function geminiWebResponse(text = 'GEMINI-WEB-OK') {
  const payload = [null, null, null, null, [[null, [text]]]];
  const frame = JSON.stringify([['wrb.fr', null, JSON.stringify(payload)]]);
  return `)]}'\n\n${frame.length}\n${frame}\n`;
}

function geminiWebBody(prompt) {
  const request = [[prompt, 0, null, null, null, null, 0], ['en'], ['conversation-test']];
  return new URLSearchParams({
    'f.req': JSON.stringify([null, JSON.stringify(request)]),
    at: 'test-token',
  }).toString();
}

function fakeXMLHttpRequest(responseText) {
  return class FakeXMLHttpRequest {
    static instances = [];

    constructor() {
      this.listeners = new Map();
      this.responseText = responseText;
      this.responseType = '';
      this.status = 200;
      this.constructor.instances.push(this);
    }

    open(method, url) {
      this.method = method;
      this.url = url;
    }

    addEventListener(type, listener) {
      const listeners = this.listeners.get(type) || [];
      listeners.push(listener);
      this.listeners.set(type, listeners);
    }

    getResponseHeader(name) {
      return name.toLowerCase() === 'content-type' ? 'application/json; charset=utf-8' : null;
    }

    send(body) {
      this.body = body;
      queueMicrotask(() => {
        for (const listener of this.listeners.get('loadend') || []) listener.call(this);
      });
    }
  };
}

function claudeStreamResponse() {
  return new Response([
    'data: {"type":"message_start","message":{"id":"msg_test","type":"message","role":"assistant","model":"claude-sonnet-4-5","usage":{"input_tokens":11,"output_tokens":0}}}',
    'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
    'data: {"type":"ping"}',
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Claude "}}',
    'data: {"type":"ping"}',
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"reply"}}',
    'data: {"type":"content_block_stop","index":0}',
    'data: {"type":"ping"}',
    'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}',
    'data: [DONE]',
    '',
  ].join('\n'), {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function claudeBrowserCompletionStreamResponse() {
  return new Response([
    'event: message_start',
    'data: {"type":"message_start","message":{"usage":{"input_tokens":23,"output_tokens":0}}}',
    '',
    'event: ping',
    'data: {"type":"ping"}',
    '',
    'data: {"completion":"Claude "}',
    'data: {"completion":"browser "}',
    'data: {"completion":"reply"}',
    'data: {"type":"ping"}',
    'data: {"type":"content_block_stop","index":0}',
    'data: {"type":"message_delta","usage":{"output_tokens":9}}',
    'data: [DONE]',
    '',
  ].join('\n'), {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function claudeBrowserCompletionNoSpaceStreamResponse() {
  return new Response([
    'event: message_start',
    'data:{"type":"message_start","message":{"usage":{"input_tokens":17,"output_tokens":0}}}',
    '',
    'event: ping',
    'data:{"type":"ping"}',
    '',
    'data:{"completion":"CRLF "}',
    'data:{"completion":"no-space "}',
    'data:{"completion":"reply"}',
    'data:{"type":"message_delta","usage":{"output_tokens":6}}',
    'data:[DONE]',
    '',
  ].join('\r\n'), {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function currentChatGPTWebStreamResponse() {
  const oversizedContext = 'x'.repeat(40_000);
  return new Response([
    'event: delta_encoding',
    'data: "v1"',
    `data: ${JSON.stringify({
      type: 'input_message',
      input_message: {
        author: { role: 'developer' },
        content: { content_type: 'text', parts: [oversizedContext] },
      },
    })}`,
    'event: delta',
    `data: ${JSON.stringify({
      v: {
        message: {
          author: { role: 'assistant' },
          content: { content_type: 'reasoning_recap', content: 'internal reasoning' },
          channel: null,
        },
      },
      c: 5,
    })}`,
    'event: delta',
    `data: ${JSON.stringify({
      v: {
        message: {
          author: { role: 'assistant' },
          content: { content_type: 'text', parts: [''] },
          status: 'in_progress',
          channel: 'final',
        },
      },
      c: 6,
    })}`,
    'event: delta',
    `data: ${JSON.stringify({
      p: '/message/content/parts/0',
      o: 'append',
      v: 'current ChatGPT web ',
    })}`,
    `data: ${JSON.stringify({ v: 'response' })}`,
    'data: [DONE]',
    '',
  ].join('\n'), {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function installHook(fetchImpl = async () => response(), XMLHttpRequestImpl) {
  const messages = [];
  const sandbox = {
    ArrayBuffer,
    Blob,
    Date,
    FormData,
    JSON,
    Promise,
    ReadableStream,
    Request,
    Response,
    TextDecoder,
    URLSearchParams,
    Uint8Array,
    clearTimeout,
    document: { currentScript: { dataset: { wcfNonce: 'nonce-test' } } },
    setTimeout,
    window: {
      fetch: fetchImpl,
      XMLHttpRequest: XMLHttpRequestImpl,
      location: { origin: 'https://app.example' },
      postMessage(message, targetOrigin) {
        messages.push({ message, targetOrigin });
      },
    },
  };
  vm.runInNewContext(hookSource, sandbox);
  return { fetch: sandbox.window.fetch.bind(sandbox.window), messages };
}

test('captures current ChatGPT web conversation route but ignores adjacent helper routes', async () => {
  const { fetch, messages } = installHook();
  const route = 'https://chatgpt.com/backend-api/f/conversation';

  await fetch(route, { method: 'POST', body: payload('current ChatGPT route') });
  const { message } = await nextMessage(messages);
  assert.equal(message.url, route);
  assert.equal(message.prompt, 'current ChatGPT route');

  for (const ignored of [
    'https://chatgpt.com/backend-api/f/conversation/prepare',
    'https://chatgpt.com/backend-api/conversation/stream_status',
    'https://chatgpt.com/backend-api/conversations',
    'https://chatgpt.com/backend-api/textdocs/conversation',
  ]) {
    await fetch(ignored, { method: 'POST', body: payload('must not capture') });
  }
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(messages.length, 1);
});

test('captures the author-scoped user message from the current ChatGPT web payload', async () => {
  const { fetch, messages } = installHook();
  const route = 'https://chatgpt.com/backend-api/f/conversation';

  await fetch(route, {
    method: 'POST',
    body: JSON.stringify({
      action: 'next',
      model: 'gpt-5-6-thinking',
      messages: [{
        id: 'message-test',
        author: { role: 'user' },
        content: {
          content_type: 'text',
          parts: ['current ChatGPT web prompt'],
        },
      }],
    }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.model, 'gpt-5-6-thinking');
  assert.equal(message.prompt, 'current ChatGPT web prompt');
});

test('captures the current ChatGPT delta-encoded final response after a large context frame', async () => {
  const { fetch, messages } = installHook(async () => currentChatGPTWebStreamResponse());

  await fetch('https://chatgpt.com/backend-api/f/conversation', {
    method: 'POST',
    body: JSON.stringify({
      model: 'gpt-5-6-thinking',
      messages: [{
        author: { role: 'user' },
        content: { content_type: 'text', parts: ['current ChatGPT web prompt'] },
      }],
    }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'current ChatGPT web prompt');
  assert.equal(message.response, 'current ChatGPT web response');
});

test('ignores Claude conversation metadata requests that are not model completions', async () => {
  const { fetch, messages } = installHook();
  await fetch('https://claude.ai/api/organizations/o/chat_conversations/c/title', {
    method: 'POST',
    body: JSON.stringify({ title: 'metadata only' }),
  });
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(messages.length, 0);
});

test('captures the live Gemini web XMLHttpRequest transport and batched response', async () => {
  const XMLHttpRequestImpl = fakeXMLHttpRequest(geminiWebResponse());
  const { messages } = installHook(async () => response(), XMLHttpRequestImpl);
  const route = 'https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?rpcids=abc';
  const xhr = new XMLHttpRequestImpl();

  xhr.open('POST', route);
  xhr.send(geminiWebBody('real Gemini XHR prompt'));

  const { message } = await nextMessage(messages);
  assert.equal(messages.length, 1);
  assert.equal(message.url, route);
  assert.equal(message.prompt, 'real Gemini XHR prompt');
  assert.equal(message.response, 'GEMINI-WEB-OK');
  assert.equal(message.status, 200);
  assert.equal(message.streaming, false);
});

async function nextMessage(messages) {
  for (let i = 0; i < 20; i++) {
    if (messages.length > 0) return messages[0];
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.fail('expected fetch hook telemetry message');
}

test('captures string init bodies', async () => {
  const { fetch, messages } = installHook();

  await fetch(aiURL, { method: 'POST', body: payload('hello string') });

  const { message, targetOrigin } = await nextMessage(messages);
  assert.equal(targetOrigin, 'https://app.example');
  assert.equal(message.nonce, 'nonce-test');
  assert.equal(message.model, 'gpt-test');
  assert.equal(message.prompt, 'hello string');
  assert.equal(message.response, 'done');
});

test('captures OpenAI-compatible Chat Completions on an arbitrary customer hostname', async () => {
  const { fetch, messages } = installHook();
  const url = 'https://llm.customer.example/gateway/openai/v1/chat/completions';

  await fetch(url, { method: 'POST', body: payload('customer-host prompt') });

  const { message } = await nextMessage(messages);
  assert.equal(message.url, url);
  assert.equal(message.prompt, 'customer-host prompt');
  assert.equal(message.response, 'done');
});

test('captures OpenAI-compatible Chat Completions across provider base-path variants', async () => {
  for (const url of [
    'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions',
    'https://api.x.ai/v1/chat/completions',
    'https://api.groq.com/openai/v1/chat/completions',
    'https://api.mistral.ai/v1/chat/completions',
    'https://api.poe.com/v1/chat/completions',
    'https://openrouter.ai/api/v1/chat/completions',
    'https://api.deepseek.com/chat/completions',
    'https://api.moonshot.ai/v1/chat/completions',
  ]) {
    const { fetch, messages } = installHook();
    await fetch(url, { method: 'POST', body: payload('portable provider prompt') });
    const { message } = await nextMessage(messages);
    assert.equal(message.prompt, 'portable provider prompt', url);
    assert.equal(message.response, 'done', url);
    assert.equal(message.capture_protocol, 'openai_chat_completions', url);
  }
});

test('captures the current Perplexity Sonar route with Chat Completions envelopes', async () => {
  const { fetch, messages } = installHook();
  await fetch('https://api.perplexity.ai/v1/sonar', {
    method: 'POST',
    body: payload('Perplexity Sonar prompt'),
  });
  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'Perplexity Sonar prompt');
  assert.equal(message.response, 'done');
});

test('captures the current Gemini Interactions request, response, and usage', async () => {
  const { fetch, messages } = installHook(async () => geminiInteractionResponse());
  await fetch('https://generativelanguage.googleapis.com/v1beta/interactions', {
    method: 'POST',
    body: JSON.stringify({ model: 'gemini-3.6-flash', input: 'Gemini interaction prompt' }),
  });
  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'Gemini interaction prompt');
  assert.equal(message.response, 'Gemini interaction reply');
  assert.equal(message.tokens.input, 16);
  assert.equal(message.tokens.output, 6);
});

test('captures OpenAI Responses input/output on an arbitrary customer hostname', async () => {
  const { fetch, messages } = installHook(async () => openAIResponsesResponse());
  const url = 'https://llm.customer.example/compatible/v1/responses';

  await fetch(url, {
    method: 'POST',
    body: JSON.stringify({
      model: 'customer-model',
      input: [
        { role: 'developer', content: 'do not log as the user prompt' },
        { role: 'user', content: [{ type: 'input_text', text: 'Responses customer prompt' }] },
      ],
    }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'Responses customer prompt');
  assert.equal(message.response, 'Responses API reply');
  assert.equal(message.capture_protocol, 'openai_responses');
  assert.equal(message.capture_request_status, 'parsed');
  assert.equal(message.capture_response_status, 'parsed');
  assert.equal(message.tokens.input, 13);
  assert.equal(message.tokens.output, 5);
});

test('captures OpenAI Responses across documented provider base URLs', async () => {
  for (const url of [
    'https://api.openai.com/v1/responses',
    'https://api.x.ai/v1/responses',
    'https://api.groq.com/openai/v1/responses',
    'https://api.poe.com/v1/responses',
    'https://openrouter.ai/api/v1/responses',
    'https://api.deepseek.com/v1/responses',
  ]) {
    const { fetch, messages } = installHook(async () => openAIResponsesResponse());
    await fetch(url, {
      method: 'POST',
      body: JSON.stringify({ model: 'provider-model', input: 'provider Responses prompt' }),
    });
    const { message } = await nextMessage(messages);
    assert.equal(message.prompt, 'provider Responses prompt', url);
    assert.equal(message.response, 'Responses API reply', url);
    assert.equal(message.capture_protocol, 'openai_responses', url);
  }
});

test('reports sanitized capture health for missing content and HTTP errors', async () => {
  const missing = installHook(async () => new Response(null, { status: 204 }));
  await missing.fetch('https://llm.customer.example/v1/chat/completions', {
    method: 'POST', body: '{}',
  });
  const missingMessage = (await nextMessage(missing.messages)).message;
  assert.equal(missingMessage.capture_request_status, 'missing');
  assert.equal(missingMessage.capture_response_status, 'missing');

  const failed = installHook(async () => new Response(JSON.stringify({ error: { message: 'rate limited' } }), {
    status: 429,
    headers: { 'content-type': 'application/json' },
  }));
  await failed.fetch('https://llm.customer.example/v1/responses', {
    method: 'POST', body: JSON.stringify({ input: 'retry later' }),
  });
  const failedMessage = (await nextMessage(failed.messages)).message;
  assert.equal(failedMessage.capture_request_status, 'parsed');
  assert.equal(failedMessage.capture_response_status, 'http_error');
});

test('drains long OpenAI Responses streams through terminal text and usage', async () => {
  const { fetch, messages } = installHook(async () => openAIResponsesStreamResponse());

  await fetch('https://llm.customer.example/v1/responses', {
    method: 'POST',
    body: JSON.stringify({ model: 'customer-model', input: 'streamed customer prompt', stream: true }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'streamed customer prompt');
  assert.equal(message.response, 'streamed Responses reply');
  assert.equal(message.tokens.input, 21);
  assert.equal(message.tokens.output, 8);
});

test('captures Cohere v1 chat request, response, and nested token usage', async () => {
  const { fetch, messages } = installHook(async () => new Response(JSON.stringify({
    text: 'Cohere reply',
    meta: {},
    usage: { billed_units: { input_tokens: 9, output_tokens: 4 } },
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  }));

  await fetch('https://api.cohere.ai/v1/chat', {
    method: 'POST',
    body: JSON.stringify({ model: 'command-r', message: 'Cohere customer prompt' }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'Cohere customer prompt');
  assert.equal(message.response, 'Cohere reply');
  assert.equal(message.tokens.input, 9);
  assert.equal(message.tokens.output, 4);
});

test('captures the current DeepSeek web completion route', async () => {
  const { fetch, messages } = installHook();

  await fetch('https://chat.deepseek.com/api/v0/chat/completion', {
    method: 'POST',
    body: JSON.stringify({ model: 'deepseek-chat', prompt: 'DeepSeek web prompt' }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'DeepSeek web prompt');
  assert.equal(message.capture_protocol, 'deepseek_web');
});

test('captures POST Request object bodies', async () => {
  const { fetch, messages } = installHook();
  const req = new Request(aiURL, { method: 'POST', body: payload('hello request') });

  await fetch(req);

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'hello request');
});

test('captures typed-array JSON bodies', async () => {
  const { fetch, messages } = installHook();
  const bytes = new TextEncoder().encode(payload('hello bytes'));

  await fetch(aiURL, { method: 'POST', body: bytes });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, 'hello bytes');
});

test('falls back gracefully for unsupported body streams', async () => {
  const { fetch, messages } = installHook();

  await fetch(aiURL, { method: 'POST', body: new ReadableStream() });

  const { message } = await nextMessage(messages);
  assert.equal(message.prompt, '');
  assert.equal(message.response, 'done');
});

test('captures Gemini web and public API conversation routes exactly once', async () => {
  const routes = [
    'https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?rpcids=abc',
    'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent',
  ];

  for (const url of routes) {
    const { fetch, messages } = installHook(async () => geminiResponse());
    await fetch(url, {
      method: 'POST',
      body: JSON.stringify({
        model: 'gemini-2.5-flash',
        contents: [{ role: 'user', parts: [{ text: 'unique Gemini prompt' }] }],
      }),
    });

    const { message } = await nextMessage(messages);
    await new Promise(resolve => setTimeout(resolve, 20));
    assert.equal(messages.length, 1, url);
    assert.equal(message.url, url);
    assert.equal(message.model, 'gemini-2.5-flash');
    assert.equal(message.prompt, 'unique Gemini prompt');
    assert.equal(message.response, 'GEMINI-OK');
    assert.equal(message.status, 200);
    assert.ok(message.duration >= 0);
    assert.equal(message.tokens.input, 7);
    assert.equal(message.tokens.output, 3);
  }
});

test('captures Claude v1/messages requests and Anthropic SSE responses', async () => {
  const { fetch, messages } = installHook(async () => claudeStreamResponse());
  await fetch('https://claude.ai/v1/messages', {
    method: 'POST',
    body: JSON.stringify({
      model: 'claude-sonnet-4-5',
      messages: [{
        role: 'user',
        content: [{ type: 'text', text: 'claude prompt text' }],
      }],
      stream: true,
    }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.url, 'https://claude.ai/v1/messages');
  assert.equal(message.model, 'claude-sonnet-4-5');
  assert.equal(message.prompt, 'claude prompt text');
  assert.equal(message.response, 'Claude reply');
  assert.equal(message.streaming, true);
  assert.equal(message.tokens.input, 11);
  assert.equal(message.tokens.output, 5);
});

test('drains long Claude streams to terminal usage while bounding retained response content', async () => {
  const longBody = [
    'data: {"type":"message_start","message":{"usage":{"input_tokens":31,"output_tokens":0}}}',
    `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"${'x'.repeat(40000)}"}}`,
    'data: {"type":"message_delta","usage":{"output_tokens":17}}',
    'data: [DONE]',
    '',
  ].join('\n');
  const { fetch, messages } = installHook(async () => new Response(longBody, {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  }));
  await fetch('https://claude.ai/v1/messages', {
    method: 'POST',
    body: JSON.stringify({ model: 'claude-test', messages: [], stream: true }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.tokens.input, 31);
  assert.equal(message.tokens.output, 17);
  assert.ok(message.response.length <= 32768);
});

test('drops an oversized unterminated SSE line but still drains later terminal usage', async () => {
  const oversizedLine = `data: {"noise":"${'x'.repeat(90000)}"}`;
  const longBody = [
    oversizedLine,
    'data: {"type":"message_delta","usage":{"input_tokens":41,"output_tokens":23}}',
    'data: [DONE]',
    '',
  ].join('\n');
  const { fetch, messages } = installHook(async () => new Response(longBody, {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  }));
  await fetch('https://claude.ai/v1/messages', {
    method: 'POST',
    body: JSON.stringify({ model: 'claude-test', messages: [], stream: true }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.tokens.input, 41);
  assert.equal(message.tokens.output, 23);
  assert.ok(message.response.length <= 32768);
});

test('captures Claude browser completion SSE for /api/organizations/.../chat_conversations/.../completion', async () => {
  const { fetch, messages } = installHook(async () => claudeBrowserCompletionStreamResponse());
  await fetch('https://claude.ai/api/organizations/o/chat_conversations/c/completion', {
    method: 'POST',
    body: JSON.stringify({
      model: 'claude-sonnet-4-5',
      prompt: {
        text: 'customer PDF Claude web prompt',
        attachments: [{ file_name: 'customer.pdf', file_type: 'application/pdf' }],
      },
      timezone: 'America/Los_Angeles',
      stream: true,
    }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.url, 'https://claude.ai/api/organizations/o/chat_conversations/c/completion');
  assert.equal(message.model, 'claude-sonnet-4-5');
  assert.equal(message.prompt, 'customer PDF Claude web prompt');
  assert.equal(message.response, 'Claude browser reply');
  assert.equal(message.streaming, true);
  assert.equal(message.tokens.input, 23);
  assert.equal(message.tokens.output, 9);
});

test('parses SSE data fields without a space and with CRLF framing', async () => {
  const { fetch, messages } = installHook(async () => claudeBrowserCompletionNoSpaceStreamResponse());
  await fetch('https://claude.ai/api/organizations/o/chat_conversations/c/completion', {
    method: 'POST',
    body: JSON.stringify({
      model: 'claude-sonnet-4-5',
      prompt: { text: 'customer browser prompt' },
      stream: true,
    }),
  });

  const { message } = await nextMessage(messages);
  assert.equal(message.response, 'CRLF no-space reply');
  assert.equal(message.tokens.input, 17);
  assert.equal(message.tokens.output, 6);
});
