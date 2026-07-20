import type { SensorEvent } from '../shared/types.js';

export type BlockActivityContext = Pick<
  SensorEvent,
  'host' | 'path' | 'status_code' | 'version'
>;

export function blockActivitySenderURL(sender: {
  url?: string;
  tab?: { url?: string };
}): string | undefined {
  // MessageSender.url is the canonical content-script document URL and does
  // not depend on the optional tabs permission. Keep tab.url only as a
  // compatibility fallback for browser implementations that omit it.
  return sender.url ?? sender.tab?.url;
}

// A policy block prevents the provider request from being created.  Record the
// top-level page where the user attempted the submission, not a fabricated API
// URL, and use 403 only as the local enforcement result surfaced in Activity.
export function blockActivityContext(
  senderTabURL: string | undefined,
  reportedDomain: string,
  extensionVersion: string,
): BlockActivityContext {
  let page: URL;
  try {
    page = new URL(senderTabURL || '');
  } catch {
    throw new Error('blocked request sender URL is invalid');
  }
  if (!['http:', 'https:'].includes(page.protocol) || page.username || page.password) {
    throw new Error('blocked request sender URL is not an HTTP(S) page');
  }
  return blockActivityPageContext(
    page.hostname,
    page.pathname || '/',
    reportedDomain,
    extensionVersion,
  );
}

export function blockActivityPageContext(
  pageHostname: string,
  pagePath: string,
  reportedDomain: string,
  extensionVersion: string,
): BlockActivityContext {
  const domain = reportedDomain.trim().toLowerCase();
  if (!domain || /[\u0000-\u001f\u007f]/.test(domain)) {
    throw new Error('blocked request domain is invalid');
  }
  const host = pageHostname.trim().toLowerCase();
  if (!host || /[\u0000-\u001f\u007f]/.test(host)) {
    throw new Error('blocked request page host is invalid');
  }
  if (host !== domain) {
    throw new Error('blocked request domain does not match its sender tab');
  }

  const path = pagePath || '/';
  if (path.length > 2_048 || !path.startsWith('/') ||
      /[\u0000-\u001f\u007f]/.test(path) || /[?#]/.test(path)) {
    throw new Error('blocked request page path is invalid');
  }
  const version = extensionVersion.trim();
  if (!/^\d+(?:\.\d+){0,3}$/.test(version) || version.length > 64) {
    throw new Error('extension version is invalid');
  }

  return { host, path, status_code: 403, version };
}
