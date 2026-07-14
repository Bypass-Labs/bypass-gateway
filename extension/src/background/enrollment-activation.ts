import { sameEnrollmentIdentity } from '../shared/enrollment-identity.js';
import type { EnrollmentIdentity } from '../shared/enrollment-identity.js';
import type { SyncBundleResponse } from '../shared/types.js';

export interface EnrollmentActivationHooks {
  currentIdentity(): Promise<EnrollmentIdentity | null>;
  enterQuarantine(identity: EnrollmentIdentity): Promise<void>;
  commitIdentity(identityChanged: boolean): Promise<void>;
  rollbackCommit(): Promise<void>;
  deactivatePreviousPolicy(): Promise<void> | void;
  syncPolicy(identity: EnrollmentIdentity): Promise<SyncBundleResponse>;
}

export interface EnrollmentActivationResult extends SyncBundleResponse {
  enrollment_saved: boolean;
  identity_changed: boolean;
}

export async function activateEnrollment(
  identity: EnrollmentIdentity,
  hooks: EnrollmentActivationHooks,
): Promise<EnrollmentActivationResult> {
  const previousIdentity = await hooks.currentIdentity();
  const identityChanged = !sameEnrollmentIdentity(previousIdentity, identity);

  if (identityChanged) await hooks.enterQuarantine(identity);
  try {
    await hooks.commitIdentity(identityChanged);
  } catch (error) {
    try {
      await hooks.rollbackCommit();
    } catch (rollbackError) {
      throw new AggregateError(
        [error, rollbackError],
        'Enrollment activation failed and the previous policy could not be restored.',
      );
    }
    throw error;
  }
  let sync: SyncBundleResponse;
  try {
    if (identityChanged) await hooks.deactivatePreviousPolicy();
    sync = await hooks.syncPolicy(identity);
  } catch (error) {
    sync = { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
  return {
    ...sync,
    enrollment_saved: true,
    identity_changed: identityChanged,
  };
}
