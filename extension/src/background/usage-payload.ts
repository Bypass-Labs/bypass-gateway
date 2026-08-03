import type {
  ApplicationDecision,
  EvidenceProof,
  ReportUsageRequest,
  RuleOutcome,
} from '../shared/types.js';

interface UsageContext {
  appID: string;
  deviceID: string;
  hostname: string;
  username: string;
  extensionVersion: string;
  captureContent?: boolean;
  policyEvidence?: {
    policyVersion: string;
    bundleVersion: string;
    matchedRules: string[];
    ruleOutcomes: RuleOutcome[];
    verdict: string;
    detection: string;
    evidenceProof: EvidenceProof;
    applicationDecision: ApplicationDecision;
  };
}

export function usageRequestTarget(
  msg: Pick<ReportUsageRequest, 'domain' | 'url'>,
): { host: string; path: string } {
  let host = msg.domain;
  let path = '';
  try {
    const url = new URL(msg.url || '', `https://${msg.domain}`);
    host = url.hostname;
    path = url.pathname;
  } catch {
    // Keep the reported domain and an empty path for malformed URLs.
  }
  return { host, path };
}

export function buildUsagePayload(msg: ReportUsageRequest, context: UsageContext): Record<string, unknown> {
  const { host, path } = usageRequestTarget(msg);

  return {
    usage_schema_version: 2,
    request_id: crypto.randomUUID(),
    device_id: context.deviceID,
    hostname: context.hostname,
    username: context.username,
    app_id: context.appID,
    source: 'extension',
    version: context.extensionVersion,
    provider: msg.domain,
    model: msg.model,
    host,
    path,
    status_code: msg.status_code,
    duration_ms: msg.duration_ms,
    input_tokens: msg.input_tokens,
    output_tokens: msg.output_tokens,
    total_tokens: (msg.input_tokens || 0) + (msg.output_tokens || 0),
    ...(context.captureContent !== false ? {
      user_prompt: msg.user_prompt,
      ai_response: msg.ai_response,
    } : {}),
    streaming: msg.streaming,
    ...(msg.capture_protocol ? {
      capture_protocol: msg.capture_protocol,
      capture_request_status: msg.capture_request_status,
      capture_response_status: msg.capture_response_status,
    } : {}),
    verdict: context.policyEvidence?.verdict ?? 'allow',
    detection: context.policyEvidence?.detection ?? '',
    matched_rules: context.policyEvidence?.matchedRules ?? [],
    ...(context.policyEvidence ? {
      policy_version: context.policyEvidence.policyVersion,
      bundle_version: context.policyEvidence.bundleVersion,
      rule_outcomes: context.policyEvidence.ruleOutcomes,
      evidence_proof: context.policyEvidence.evidenceProof,
    } : {}),
    ...(context.policyEvidence ? {
      application_policy_version:
        context.policyEvidence.applicationDecision.policy_version,
      application_id: context.policyEvidence.applicationDecision.service_id,
      application_intent: context.policyEvidence.applicationDecision.intent,
      application_disposition:
        context.policyEvidence.applicationDecision.disposition,
      application_reason: context.policyEvidence.applicationDecision.reason_code,
    } : {}),
  };
}
