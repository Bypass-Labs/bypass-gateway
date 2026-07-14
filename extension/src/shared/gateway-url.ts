export function normalizeGatewayURL(raw: string): string {
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    throw new Error('Invalid gateway URL.');
  }

  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('Gateway URL must not contain credentials, a query, or a fragment.');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('Gateway URL must be an origin without a path.');
  }

  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!host) throw new Error('Gateway URL must include a host.');
  const loopback = host === 'localhost'
    || host === '[::1]'
    || host === '::1'
    || /^127(?:\.\d{1,3}){3}$/.test(host);
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
    throw new Error('Remote gateways must use HTTPS.');
  }
  parsed.hostname = host;
  return parsed.origin;
}
