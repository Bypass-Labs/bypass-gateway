// constants.ts — AI domain list and API paths.

export const AI_DOMAINS = [
  'chatgpt.com',
  'claude.ai',
  'gemini.google.com',
  'copilot.microsoft.com',
  'perplexity.ai',
  'chat.deepseek.com',
  'poe.com',
] as const;

export const API_PATHS = {
  ENROLL:  '/api/client/enroll',
  REFRESH: '/api/client/refresh',
  BUNDLE:  '/v1/sensor/bundle',
  EVENTS:  '/v1/sensor/events',
} as const;

export const BUNDLE_SYNC_INTERVAL_MIN = 5;
export const EVENT_FLUSH_INTERVAL_MS = 10_000;
export const EVENT_BATCH_SIZE = 20;
export const MAX_RETRY = 3;
