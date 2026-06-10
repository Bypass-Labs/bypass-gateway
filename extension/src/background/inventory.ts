// inventory.ts — AI domain detection and account context.

import { AI_DOMAINS } from '../shared/constants.js';

export function isAIDomain(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return AI_DOMAINS.some(d => h === d || h.endsWith('.' + d));
}

export function detectAccountContext(_domain: string): 'corporate' | 'personal' | 'unknown' {
  // Phase 0: always unknown. Phase 1 will check SSO cookies / managed profiles.
  return 'unknown';
}
