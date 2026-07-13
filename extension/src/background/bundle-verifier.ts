import { validateSensorBundle } from './bundle-policy.js';
import type { SensorBundle, SignedSensorBundle } from '../shared/types.js';

export interface GatewayJWKSet {
  keys: unknown[];
}

export function validateSignedSensorBundle(value: unknown): SignedSensorBundle {
  if (!isRecord(value)) throw new Error('signed bundle must be an object');
  return {
    app_id: requiredString(value.app_id, 'app_id'),
    version: requiredString(value.version, 'version'),
    key_id: requiredString(value.key_id, 'key_id'),
    signed_payload: requiredString(value.signed_payload, 'signed_payload'),
    signature: requiredString(value.signature, 'signature'),
  };
}

export function validateGatewayJWKSet(value: unknown): GatewayJWKSet {
  if (!isRecord(value) || !Array.isArray(value.keys)) throw new Error('gateway JWKS is invalid');
  return { keys: value.keys };
}

export async function verifySignedSensorBundle(
  rawEnvelope: unknown,
  rawJWKSet: unknown,
  expectedAppID: string,
): Promise<SensorBundle> {
  const envelope = validateSignedSensorBundle(rawEnvelope);
  if (envelope.app_id !== expectedAppID) throw new Error('signed bundle belongs to another App ID');

  const jwks = validateGatewayJWKSet(rawJWKSet);
  const matching = jwks.keys.filter(candidate => isRecord(candidate) && candidate.kid === envelope.key_id);
  if (matching.length === 0) throw new Error(`bundle signing key ${envelope.key_id} was not found`);
  if (matching.length !== 1) throw new Error(`bundle signing key ${envelope.key_id} is ambiguous`);
  const jwk = matching[0] as Record<string, unknown>;
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !nonEmptyString(jwk.x) ||
      (jwk.use !== undefined && jwk.use !== 'sig') ||
      (jwk.alg !== undefined && jwk.alg !== 'EdDSA')) {
    throw new Error(`bundle signing key ${envelope.key_id} is not an Ed25519 signing key`);
  }

  const signedPayload = decodeBase64(envelope.signed_payload, false);
  const signature = decodeBase64(envelope.signature, false);
  if (signature.byteLength !== 64) throw new Error('bundle signature has an invalid length');
  const publicKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'OKP', crv: 'Ed25519', x: jwk.x, alg: 'EdDSA', use: 'sig', ext: true },
    { name: 'Ed25519' },
    false,
    ['verify'],
  );
  const digest = await crypto.subtle.digest('SHA-256', signedPayload);
  const verified = await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, signature, digest);
  if (!verified) throw new Error('bundle signature verification failed');

  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(signedPayload));
  } catch (error) {
    throw new Error(`signed bundle payload is invalid: ${String(error)}`);
  }
  const bundle = validateSensorBundle(parsed);
  if (bundle.app_id !== envelope.app_id || bundle.version !== envelope.version) {
    throw new Error('signed bundle outer fields do not match its payload');
  }
  return bundle;
}

function decodeBase64(value: string, urlSafe: boolean): Uint8Array<ArrayBuffer> {
  let normalized = urlSafe ? value.replace(/-/g, '+').replace(/_/g, '/') : value;
  normalized += '='.repeat((4 - normalized.length % 4) % 4);
  let binary: string;
  try {
    binary = atob(normalized);
  } catch (error) {
    throw new Error(`bundle contains invalid base64: ${String(error)}`);
  }
  const bytes = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function requiredString(value: unknown, field: string): string {
  if (!nonEmptyString(value)) throw new Error(`signed bundle ${field} is missing`);
  return value;
}
