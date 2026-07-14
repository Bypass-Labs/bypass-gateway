export interface GatewayPermissionGrant {
  originPattern: string;
  newlyGranted: boolean;
}

export const ENROLLMENT_QUARANTINE_ORIGINS = ['http://*/*', 'https://*/*'] as const;

export interface QuarantinePermissionGrant {
  newlyGrantedOrigins: string[];
}

export async function ensureGatewayPermission(gatewayURL: string): Promise<GatewayPermissionGrant> {
  const originPattern = `${new URL(gatewayURL).origin}/*`;
  const permission = { origins: [originPattern] };
  if (await chrome.permissions.contains(permission)) {
    return { originPattern, newlyGranted: false };
  }
  if (!await chrome.permissions.request(permission)) {
    throw new Error('Gateway access permission was not granted.');
  }
  return { originPattern, newlyGranted: true };
}

export async function rollbackGatewayPermission(grant: GatewayPermissionGrant): Promise<void> {
  if (!grant.newlyGranted) return;
  await chrome.permissions.remove({ origins: [grant.originPattern] });
}

export async function removeGatewayPermission(originPattern: string): Promise<void> {
  await chrome.permissions.remove({ origins: [originPattern] });
}

export async function ensureQuarantinePermission(): Promise<QuarantinePermissionGrant> {
  const missing: string[] = [];
  for (const origin of ENROLLMENT_QUARANTINE_ORIGINS) {
    if (!await chrome.permissions.contains({ origins: [origin] })) missing.push(origin);
  }
  if (missing.length === 0) return { newlyGrantedOrigins: [] };
  if (!await chrome.permissions.request({ origins: missing })) {
    throw new Error('Browser-wide protection permission was not granted.');
  }
  return { newlyGrantedOrigins: missing };
}

export async function rollbackQuarantinePermission(grant: QuarantinePermissionGrant): Promise<void> {
  if (grant.newlyGrantedOrigins.length === 0) return;
  await chrome.permissions.remove({ origins: grant.newlyGrantedOrigins });
}
