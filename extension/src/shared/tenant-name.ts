// tenant-name.ts — derive a human-readable company name from a tenant slug.
// The enrolled client only stores the tenant id (a slug like "acme-corp" or
// "meridian"); the block overlay presents it as "Acme Corp" / "Meridian". This
// is a best-effort display label, not an authoritative legal name.

export function humanizeTenant(tenantId: string | undefined | null): string {
  const slug = String(tenantId || '').trim().toLowerCase();
  if (!slug) return '';
  return slug
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}
