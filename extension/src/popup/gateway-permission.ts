export interface GatewayPermissionGrant {
  originPattern: string;
  newlyGranted: boolean;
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
