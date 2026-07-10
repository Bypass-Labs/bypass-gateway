export interface FetchHookMessage {
  type: 'WCF_AI_REQUEST';
  nonce: string;
  url?: string;
  model?: string;
  prompt?: string;
  response?: string;
  status?: number;
  duration?: number;
  streaming?: boolean;
  tokens?: {
    input?: number;
    output?: number;
  };
}

// The page owns the MAIN world and can inspect the injected script tag, so
// this is defense-in-depth rather than a hard security boundary. It still
// rejects cross-origin, unrelated, and stale messages.
export function isTrustedFetchHookMessage(
  event: MessageEvent<unknown>,
  expectedNonce: string,
): event is MessageEvent<FetchHookMessage> {
  if (event.source !== window || event.origin !== window.location.origin) return false;
  if (!event.data || typeof event.data !== 'object') return false;

  const data = event.data as Partial<FetchHookMessage>;
  return data.type === 'WCF_AI_REQUEST' && data.nonce === expectedNonce;
}
