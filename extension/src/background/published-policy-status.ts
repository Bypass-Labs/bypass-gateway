export type PublishedPolicySnapshot = {
  published_policy_version?: string | null;
  published_missing_application_origins?: string[];
};

export function publishedPolicyStatus(
  activePolicyVersion: string | undefined,
  activeMissingOrigins: string[],
  snapshot: PublishedPolicySnapshot,
  supersededByActivePolicy: boolean,
): { policyVersion: string; missingOrigins: string[]; pending: boolean } {
  const active = activePolicyVersion ?? '';
  const pending = !supersededByActivePolicy &&
    typeof snapshot.published_policy_version === 'string' &&
    snapshot.published_policy_version.length > 0 &&
    snapshot.published_policy_version !== active;
  return {
    policyVersion: pending ? snapshot.published_policy_version! : active || 'none',
    missingOrigins: pending
      ? [...(snapshot.published_missing_application_origins ?? [])]
      : [...activeMissingOrigins],
    pending,
  };
}
