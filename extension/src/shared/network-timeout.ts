export const GATEWAY_REQUEST_TIMEOUT_MS = 15_000;

export function gatewayRequestSignal(): AbortSignal {
  return AbortSignal.timeout(GATEWAY_REQUEST_TIMEOUT_MS);
}

export function gatewayErrorMessage(error: unknown): string {
  if (error instanceof DOMException && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
    return 'Gateway did not respond within 15 seconds.';
  }
  return error instanceof Error ? error.message : String(error);
}
