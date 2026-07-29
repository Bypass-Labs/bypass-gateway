export async function clearPublishedPolicyStateBestEffort(
  remove: (keys: string[]) => Promise<void>,
  keys: string[],
  repair?: () => Promise<void>,
  warn: (message: string, error: unknown) => void = console.warn,
): Promise<boolean> {
  try {
    await remove(keys);
    return true;
  } catch (error) {
    // The bundle is already active in memory and cache. Stale presentation
    // metadata must not turn a successful policy activation into a failed sync
    // or roll the cache back behind the rules currently being enforced.
    warn('[wcf-sensor] active policy state cleanup failed:', error);
    if (!repair) return false;
    try {
      await repair();
      return false;
    } catch (repairError) {
      warn('[wcf-sensor] active policy state repair failed:', repairError);
      throw repairError;
    }
  }
}
