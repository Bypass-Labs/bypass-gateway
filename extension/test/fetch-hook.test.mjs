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
