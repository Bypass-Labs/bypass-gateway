import type { GetStatusResponse } from '../shared/types.js';

export interface PopupStatusViewModel {
  badgeTone: 'ok' | 'warn' | 'off';
  badgeLabel: string;
  activePolicyLabel: string;
  publishedPolicyLabel: string | null;
  note: string | null;
  showSyncButton: boolean;
  showAppAccessButton: boolean;
  appAccessButtonLabel: string;
}

export function buildPopupStatusView(status: GetStatusResponse): PopupStatusViewModel {
  const activePolicy = status.policy_version;
  const publishedPolicy = status.published_policy_version;
  const hasActivePolicy = activePolicy !== 'none';
  const hasPublishedPolicy = publishedPolicy !== 'none';
  const needsBrowserAccess = status.missing_application_origins.length > 0;
  const publishedUpdatePending = hasPublishedPolicy && publishedPolicy !== activePolicy;

  if (!status.enrolled) {
    return {
      badgeTone: 'off',
      badgeLabel: 'Not enrolled',
      activePolicyLabel: 'none',
      publishedPolicyLabel: null,
      note: null,
      showSyncButton: false,
      showAppAccessButton: false,
      appAccessButtonLabel: 'Grant browser access',
    };
  }

  if (publishedUpdatePending) {
    return {
      badgeTone: 'warn',
      badgeLabel: hasActivePolicy ? 'Published update pending' : 'Policy activation required',
      activePolicyLabel: activePolicy,
      publishedPolicyLabel: publishedPolicy,
      note: hasActivePolicy
        ? `Policy ${publishedPolicy} is published, but this browser is still enforcing ${activePolicy}. Grant browser access to activate the published policy.`
        : `Policy ${publishedPolicy} is published for this browser, but protection is not active yet. Grant browser access to activate the published policy.`,
      showSyncButton: !needsBrowserAccess,
      showAppAccessButton: needsBrowserAccess,
      appAccessButtonLabel: 'Grant browser access',
    };
  }

  if (needsBrowserAccess) {
    return {
      badgeTone: 'warn',
      badgeLabel: hasActivePolicy ? 'Coverage incomplete' : 'Protection setup required',
      activePolicyLabel: activePolicy,
      publishedPolicyLabel: null,
      note: hasActivePolicy
        ? `Policy ${activePolicy} is active, but this browser needs additional access to cover every governed application.`
        : 'Grant browser access so this browser can activate organization policy.',
      showSyncButton: false,
      showAppAccessButton: true,
      appAccessButtonLabel: 'Grant browser access',
    };
  }

  if (status.enforcement_ready) {
    return {
      badgeTone: 'ok',
      badgeLabel: 'Policy active',
      activePolicyLabel: activePolicy,
      publishedPolicyLabel: null,
      note: null,
      showSyncButton: false,
      showAppAccessButton: false,
      appAccessButtonLabel: 'Grant browser access',
    };
  }

  return {
    badgeTone: 'warn',
    badgeLabel: 'Policy sync required',
    activePolicyLabel: activePolicy,
    publishedPolicyLabel: null,
    note: hasActivePolicy
      ? 'Retry policy sync to confirm this browser is enforcing the current organization policy.'
      : 'This browser has not activated an organization policy yet. Retry policy sync.',
    showSyncButton: true,
    showAppAccessButton: false,
    appAccessButtonLabel: 'Grant browser access',
  };
}
