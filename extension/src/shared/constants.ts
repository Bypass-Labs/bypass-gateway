// constants.ts — AI domain list and API paths.

export const AI_DOMAINS = [
  'chatgpt.com',
  'claude.ai',
  'gemini.google.com',
  'aistudio.google.com',
  'copilot.microsoft.com',
  'perplexity.ai',
  'chat.deepseek.com',
  'poe.com',
  'grok.com',
  'x.ai',
  'groq.com',
  'chat.mistral.ai',
  'you.com',
  'dashboard.cohere.com',
  'openrouter.ai',
] as const;

export const PACKAGED_APPLICATION_DOMAINS = [
  ...AI_DOMAINS,
  'api.openai.com',
  'api.anthropic.com',
  'bridge.claudeusercontent.com',
  'platform.claude.com',
  'generativelanguage.googleapis.com',
  'api.perplexity.ai',
  'api.x.ai',
  'api.groq.com',
  'api.mistral.ai',
  'api.cohere.ai',
  'api.openrouter.ai',
] as const;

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
