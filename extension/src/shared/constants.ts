// constants.ts — AI domain list and API paths.

import {
  BUILTIN_BROWSER_DOMAINS,
  BUILTIN_CONNECTOR_DOMAINS,
  BUILTIN_PROTOCOL_DOMAINS,
} from './provider-capture.js';

export const AI_DOMAINS = BUILTIN_BROWSER_DOMAINS;

export const PACKAGED_APPLICATION_DOMAINS = [
  ...new Set([...AI_DOMAINS, ...BUILTIN_PROTOCOL_DOMAINS, ...BUILTIN_CONNECTOR_DOMAINS]),
].sort();

export const API_PATHS = {
  ENROLL:  '/api/client/enroll',
  REFRESH: '/api/client/refresh',
  USAGE:   '/api/client/usage',
  BUNDLE:  '/v1/sensor/bundle',
  JWKS:    '/api/org/jwks',
  EVENTS:  '/v1/sensor/events',
} as const;

export const BUNDLE_SYNC_INTERVAL_MIN = 5;
export const EVENT_BATCH_SIZE = 20;
export const MAX_EVENT_QUEUE = 500;
export const MAX_RETRY = 3;
