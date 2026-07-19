import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';

async function buildModule(relativePath) {
  const result = await build({
    entryPoints: [fileURLToPath(new URL(relativePath, import.meta.url))],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    write: false,
  });
  return import(`data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`);
}

const uuid = await buildModule('../src/content/uuid.ts');

test('uses randomUUID when the page context exposes it', () => {
  const value = uuid.newContentScriptNonce({
    randomUUID: () => 'native-random-uuid',
    getRandomValues: () => { throw new Error('fallback should not run'); },
  });
  assert.equal(value, 'native-random-uuid');
});

test('creates an RFC 4122 v4 nonce when an HTTP page lacks randomUUID', () => {
  const value = uuid.newContentScriptNonce({
    getRandomValues(bytes) {
      for (let index = 0; index < bytes.length; index++) bytes[index] = index;
      return bytes;
    },
  });
  assert.equal(value, '00010203-0405-4607-8809-0a0b0c0d0e0f');
  assert.match(value, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
});
