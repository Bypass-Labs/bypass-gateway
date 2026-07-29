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
    // The caller owns the activation transaction. Give it one durable repair
    // opportunity before surfacing failure so memory, cache, and presentation
    // state can either advance together or roll back together.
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
