import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { build } from 'esbuild';
import { withRuntimePolicy } from './policy-fixture.mjs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });

const result = await build({
  entryPoints: [fileURLToPath(new URL('../src/background/bundle-verifier.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  write: false,
});
const verifier = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString('base64')}`
);

function policy(appID = 'app-current', version = 'version-1') {
  return withRuntimePolicy({
    app_id: appID,
    version,
    rules: 'eA==',
    compiled_rules: {
      regex: [{ id: 'R-EN-PI-001', pattern: 'ignore previous', severity: 'high', action: 'block' }],
      combos: [],
    },
    roles: [],
    normalizer: { lowercase: true, confusables: { '\u0410': 'A' } },
  });
}

async function signingFixture(payload = policy(), kid = 'bundle-key-1') {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const publicJWK = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  const digest = await crypto.subtle.digest('SHA-256', payloadBytes);
  const signature = await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, digest);
  return {
    pair,
    envelope: {
      app_id: payload.app_id,
      version: payload.version,
      key_id: kid,
      signed_payload: Buffer.from(payloadBytes).toString('base64'),
      signature: Buffer.from(signature).toString('base64'),
    },
    jwks: {
      keys: [{ ...publicJWK, kid, kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA' }],
    },
  };
}

test('verifies and returns the exact signed policy payload', async () => {
  const fixture = await signingFixture();
  const verified = await verifier.verifySignedSensorBundle(
    fixture.envelope, fixture.jwks, 'app-current',
  );
  assert.deepEqual(verified, policy());
});

test('rejects a payload changed after signing', async () => {
  const fixture = await signingFixture();
  const tampered = {
    ...fixture.envelope,
    signed_payload: Buffer.from(JSON.stringify(policy('app-current', 'version-tampered'))).toString('base64'),
  };
  await assert.rejects(
    verifier.verifySignedSensorBundle(tampered, fixture.jwks, 'app-current'),
    /signature verification failed/,
  );
});

test('rejects a matching key ID with the wrong public key', async () => {
  const fixture = await signingFixture();
  const wrong = await signingFixture(policy(), fixture.envelope.key_id);
  await assert.rejects(
    verifier.verifySignedSensorBundle(fixture.envelope, wrong.jwks, 'app-current'),
    /signature verification failed/,
  );
});

test('rejects a JWKS without the referenced signing key', async () => {
  const fixture = await signingFixture();
  await assert.rejects(
    verifier.verifySignedSensorBundle(fixture.envelope, { keys: [] }, 'app-current'),
    /was not found/,
  );
});

test('rejects missing signature metadata and outer fields that disagree with signed bytes', async () => {
  const fixture = await signingFixture();
  assert.throws(
    () => verifier.validateSignedSensorBundle({ ...fixture.envelope, signature: ' ' }),
    /signature is missing/,
  );
  await assert.rejects(
    verifier.verifySignedSensorBundle(
      { ...fixture.envelope, version: 'outer-version' }, fixture.jwks, 'app-current',
    ),
    /outer fields do not match/,
  );
});

test('rejects correctly signed payloads with malformed policy metadata', async () => {
  const fixture = await signingFixture({
    ...policy(), roles: [{ name: 'analyst', sensitive: 'yes' }],
  });
  await assert.rejects(
    verifier.verifySignedSensorBundle(fixture.envelope, fixture.jwks, 'app-current'),
    /role 0 is invalid/,
  );
});
