const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

// buildClientCallback returns a loopback-only WCF callback URL with the
// existing one-time state preserved. Tokens must never be redirected to an
// arbitrary URL supplied through the public login page.
export function buildClientCallback(raw, token, email) {
  if (!raw || !token) return null;

  let url;
  try {
    url = new URL(raw);
  } catch (_) {
    return null;
  }

  if (url.protocol !== 'http:' ||
      !LOOPBACK_HOSTS.has(url.hostname) ||
      url.pathname !== '/auth/callback' ||
      !url.port || url.username || url.password || url.hash) {
    return null;
  }

  url.searchParams.set('token', token);
  url.searchParams.set('email', email || '');
  return url.toString();
}
