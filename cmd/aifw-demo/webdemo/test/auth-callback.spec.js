import { describe, expect, it } from 'vitest';
import { buildClientCallback } from '../auth-callback.js';

describe('buildClientCallback', () => {
  it('preserves state and appends credentials to the local client callback', () => {
    const target = buildClientCallback(
      'http://127.0.0.1:8401/auth/callback?state=one-time',
      'signed.token',
      'admin@example.com',
    );
    const url = new URL(target);
    expect(url.searchParams.get('state')).toBe('one-time');
    expect(url.searchParams.get('token')).toBe('signed.token');
    expect(url.searchParams.get('email')).toBe('admin@example.com');
  });

  it.each([
    'https://127.0.0.1:8401/auth/callback?state=x',
    'http://example.com:8401/auth/callback?state=x',
    'http://127.0.0.1:8401/not-the-callback?state=x',
    'http://user@127.0.0.1:8401/auth/callback?state=x',
    'http://localhost/auth/callback?state=x',
    'not a URL',
  ])('rejects unsafe callback %s', (callback) => {
    expect(buildClientCallback(callback, 'token', 'a@example.com')).toBeNull();
  });

  it('accepts localhost and IPv6 loopback on an explicit client port', () => {
    expect(buildClientCallback('http://localhost:8401/auth/callback?state=x', 't', 'e')).toContain('token=t');
    expect(buildClientCallback('http://[::1]:8401/auth/callback?state=x', 't', 'e')).toContain('token=t');
  });
});
