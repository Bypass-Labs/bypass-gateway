import { normalizeGatewayURL } from './gateway-url.js';

export interface EnrollmentIdentity {
  appID: string;
  gatewayURL: string;
}

export function toEnrollmentIdentity(
  appID: string | undefined,
  gatewayURL: string | undefined,
): EnrollmentIdentity | null {
  const normalizedAppID = appID?.trim();
  if (!normalizedAppID || !gatewayURL) return null;
  try {
    return {
      appID: normalizedAppID,
      gatewayURL: normalizeGatewayURL(gatewayURL),
    };
  } catch {
    return null;
  }
}

export function sameEnrollmentIdentity(
  left: EnrollmentIdentity | null,
  right: EnrollmentIdentity | null,
): boolean {
  return !!left && !!right &&
    left.appID === right.appID && left.gatewayURL === right.gatewayURL;
}
