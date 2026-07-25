import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/content/overlay.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const overlay = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

// Minimal DOM: a shadow root whose querySelector returns the banner parts, so we
// can read back what showOverlay renders.
function installFakeDom() {
  const nodes = {
    banner: { style: { display: 'none' } },
    title: { textContent: '' },
    body: { textContent: '' },
    ref: { style: { display: 'none' } },
    refId: { textContent: '' },
    dismiss: { addEventListener() {} },
  };
  const shadow = {
    innerHTML: '',
    querySelector(sel) {
      return {
        '.wcf-banner': nodes.banner,
        '.wcf-title': nodes.title,
        '.wcf-banner p': nodes.body,
        '.wcf-ref': nodes.ref,
        '.wcf-ref-id': nodes.refId,
        '.dismiss': nodes.dismiss,
      }[sel] ?? null;
    },
  };
  globalThis.document = {
    createElement() { return { id: '', attachShadow() { return shadow; } }; },
    body: { appendChild() {} },
  };
  return nodes;
}

// The overlay caches one closed shadow root across calls, so both scenarios
// share a single DOM and re-read the same nodes after each showOverlay.
const nodes = installFakeDom();

test('block overlay names the company policy and shows a lookup-able reference ID', () => {
  overlay.showOverlay('Meridian Bank', 'REF-abc-123');

  assert.equal(nodes.title.textContent, 'Blocked by Meridian Bank AI Policy');
  assert.match(nodes.body.textContent, /Meridian Bank/);
  assert.match(nodes.body.textContent, /IT department/);
  assert.match(nodes.body.textContent, /reference ID/i);
  // The matched-rule list must NOT be surfaced to the user.
  assert.doesNotMatch(nodes.body.textContent, /matched rule/i);
  assert.equal(nodes.refId.textContent, 'REF-abc-123');
  assert.equal(nodes.ref.style.display, 'block');
  assert.equal(nodes.banner.style.display, 'block');
});

test('block overlay degrades gracefully without a company name or reference ID', () => {
  overlay.showOverlay('', '');

  assert.equal(nodes.title.textContent, "Blocked by your organization's AI policy");
  assert.match(nodes.body.textContent, /IT department/);
  assert.equal(nodes.ref.style.display, 'none');
  assert.equal(nodes.banner.style.display, 'block');
});
