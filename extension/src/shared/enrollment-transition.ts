import { sameEnrollmentIdentity } from './enrollment-identity.js';
import type { EnrollmentIdentity } from './enrollment-identity.js';

export interface EnrollmentTransition {
  identityChanged: boolean;
  resetState: Record<string, unknown>;
  ownedGatewayOrigin: string;
  staleOwnedGatewayOrigin: string | null;
}

export function planEnrollmentTransition(
  previousIdentity: EnrollmentIdentity | null,
  nextIdentity: EnrollmentIdentity,
  previousOwnedGatewayOrigin: string | undefined,
  nextGatewayOrigin: string,
  nextGatewayNewlyGranted: boolean,
): EnrollmentTransition {
  const identityChanged = !sameEnrollmentIdentity(previousIdentity, nextIdentity);
  const expectedPreviousOrigin = previousIdentity ? `${previousIdentity.gatewayURL}/*` : null;
  const validPreviousOwnedOrigin = expectedPreviousOrigin &&
    previousOwnedGatewayOrigin === expectedPreviousOrigin
    ? previousOwnedGatewayOrigin
    : null;
  const ownedGatewayOrigin = nextGatewayNewlyGranted ||
    validPreviousOwnedOrigin === nextGatewayOrigin
    ? nextGatewayOrigin
    : '';
  const staleOwnedGatewayOrigin = identityChanged && validPreviousOwnedOrigin &&
    validPreviousOwnedOrigin !== nextGatewayOrigin
    ? validPreviousOwnedOrigin
    : null;

  return {
    identityChanged,
    resetState: identityChanged ? {
      event_queue: [],
      sensor_bundle: null,
      bundle_jwks: null,
      bundle_etag: '',
      bundle_app_id: '',
      bundle_gateway_url: '',
      last_sync: null,
    } : {},
    ownedGatewayOrigin,
    staleOwnedGatewayOrigin,
  };
}
