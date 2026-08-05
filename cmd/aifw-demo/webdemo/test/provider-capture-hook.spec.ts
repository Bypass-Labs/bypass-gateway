import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { expect, test } from '@playwright/test';

const hookSource = readFileSync(
  resolve(process.cwd(), 'extension/src/content/fetch-hook.js'),
  'utf8',
);

test('built browser hook captures arbitrary OpenAI-compatible customer traffic', async ({ page }) => {
  const browserErrors: string[] = [];
  page.on('console', message => {
    if (message.type() === 'error') browserErrors.push(message.text());
  });
  await page.route('http://capture.local/**', async route => {
    const request = route.request();
    if (request.resourceType() === 'document') {
      await route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>Capture canary</title>' });
      return;
    }
    if (request.method() !== 'POST') {
      await route.abort();
      return;
    }
    const path = new URL(request.url()).pathname;
    if (path.endsWith('/chat/completions')) {
      await route.fulfill({
        contentType: 'application/json',
        json: {
          choices: [{ message: { content: 'browser chat reply' } }],
          usage: { prompt_tokens: 4, completion_tokens: 3, total_tokens: 7 },
        },
      });
      return;
    }
    if (path.endsWith('/responses')) {
      await route.fulfill({
        contentType: 'application/json',
        json: {
          output: [{
            type: 'message', role: 'assistant',
            content: [{ type: 'output_text', text: 'browser responses reply' }],
          }],
          usage: { input_tokens: 5, output_tokens: 4, total_tokens: 9 },
        },
      });
      return;
    }
    await route.abort();
  });

  await page.goto('http://capture.local/');
  await page.evaluate(source => {
    (window as typeof window & { captures: unknown[] }).captures = [];
    window.addEventListener('message', event => {
      if (event.data?.type === 'WCF_AI_REQUEST')
        (window as typeof window & { captures: unknown[] }).captures.push(event.data);
    });
    const script = document.createElement('script');
    script.dataset.wcfNonce = 'browser-canary';
    script.textContent = source;
    document.head.append(script);
  }, hookSource);

  await page.evaluate(async () => {
    await fetch('/customer/openai/v1/chat/completions', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'customer-chat',
        messages: [{ role: 'user', content: 'browser chat canary' }],
      }),
    });
    await fetch('/customer/openai/v1/responses', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'customer-responses', input: 'browser responses canary' }),
    });
  });

  await expect.poll(() => page.evaluate(
    () => (window as typeof window & { captures: unknown[] }).captures.length,
  )).toBe(2);
  const captures = await page.evaluate(
    () => (window as typeof window & { captures: Array<Record<string, unknown>> }).captures,
  );
  expect(captures).toMatchObject([
    {
      model: 'customer-chat',
      prompt: 'browser chat canary', response: 'browser chat reply',
      tokens: { input: 4, output: 3 },
      capture_protocol: 'openai_chat_completions',
      capture_request_status: 'parsed', capture_response_status: 'parsed',
      nonce: 'browser-canary',
    },
    {
      model: 'customer-responses',
      prompt: 'browser responses canary', response: 'browser responses reply',
      tokens: { input: 5, output: 4 },
      capture_protocol: 'openai_responses',
      capture_request_status: 'parsed', capture_response_status: 'parsed',
      nonce: 'browser-canary',
    },
  ]);
  expect(browserErrors).toEqual([]);
});
