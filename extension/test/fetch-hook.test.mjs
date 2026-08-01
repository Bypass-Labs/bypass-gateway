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

function geminiResponse() {
  return new Response(JSON.stringify({
    candidates: [{ content: { parts: [{ text: 'GEMINI-OK' }] } }],
    usageMetadata: { promptTokenCount: 7, candidatesTokenCount: 3 },
  }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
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

function installHook(fetchImpl = async () => response()) {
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
      location: { origin: 'https://app.example' },
      postMessage(message, targetOrigin) {
        messages.push({ message, targetOrigin });
      },
    },
  };
  vm.runInNewContext(hookSource, sandbox);
  return { fetch: sandbox.window.fetch.bind(sandbox.window), messages };
}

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
