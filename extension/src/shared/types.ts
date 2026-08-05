// types.ts — shared type definitions for WCF Sensor.

export interface SensorBundle {
  app_id: string;
  version: string;
  bundle_version: string;
  policy_version: string;
  assigned_role: string;
  rules: string;        // base64-encoded YAML
  compiled_rules: CompiledRuleSet;
  roles: SensorRole[];
  adapters: { ai_domains: string[] };
  normalizer: NormalizerPolicy;
  application_policy: ApplicationPolicy;
  managed_rule_pack_version: string;
  managed_rules: ManagedRuleControl[];
  custom_rules: CustomRule[];
  evidence_proof: EvidenceProof;
}

export interface EvidenceProof {
  version: '1';
  key_id: string;
  signature: string;
}

export type PolicyRuleAction = 'monitor' | 'block';

export type ApplicationDependencyCapability =
  | 'main_frame'
  | 'sub_frame'
  | 'stylesheet'
  | 'script'
  | 'image'
  | 'font'
  | 'xmlhttprequest'
  | 'ping'
  | 'media'
  | 'websocket'
  | 'webtransport';

export interface ApplicationDependency {
  domain: string;
  capabilities: ApplicationDependencyCapability[];
}

export interface ApplicationService {
  id: string;
  domain: string;
  aliases: string[];
  dependencies: ApplicationDependency[];
  intent: 'inherit' | 'allow' | 'block';
}

export interface ApplicationPolicy {
  version: string;
  mode: 'allowlist' | 'denylist' | 'monitor_only';
  services: ApplicationService[];
}

export interface ApplicationDecision {
  disposition: 'allow' | 'block' | 'monitor';
  reason_code: 'application_allowlisted' | 'application_not_allowlisted' |
    'application_denylisted' | 'application_not_denylisted' | 'application_monitor_only';
  policy_version: string;
  service_id: string;
  service_domain: string;
  intent: 'inherit' | 'allow' | 'block';
  listed: boolean;
  matched: boolean;
  dependency: boolean;
}

export interface RuleConditions {
  applications: string[];
  roles: string[];
  data_types: Array<'api_key' | 'ssn' | 'credit_card' | 'prompt_injection'>;
  keywords: string[];
}

export interface ManagedRuleControl {
  id: string;
  version: string;
  status: 'active' | 'disabled';
  configured_action: PolicyRuleAction;
  effective_action: PolicyRuleAction;
  override_locked: boolean;
  priority: number;
}

export interface CustomRule {
  id: string;
  version: number;
  status: 'active';
  configured_action: PolicyRuleAction;
  effective_action: PolicyRuleAction;
  priority: number;
  conditions: RuleConditions;
  exceptions: RuleConditions;
}

export interface RuleOutcome {
  rule_id: string;
  rule_version: string;
  configured_action: PolicyRuleAction;
  effective_action: PolicyRuleAction;
  outcome: PolicyRuleAction;
  override_applied: boolean;
}

export interface NormalizerPolicy {
  lowercase: boolean;
  confusables: Record<string, string>;
}

export interface SignedSensorBundle {
  app_id: string;
  version: string;
  key_id: string;
  signed_payload: string;
  signature: string;
}

export interface CompiledRuleSet {
  regex: Rule[];
  combos: ComboRule[];
}

export interface SensorRole {
  name: string;
  sensitive: boolean;
  when?: string;
}

export interface SensorEvent {
  id?: string;
  type: 'discovery' | 'block' | 'allow';
  domain: string;
  timestamp: string;
  tenant: string;
  device_id?: string;
  user_email?: string;
  role?: string;
  rule_ids?: string[];
  verdict?: 'allow' | 'block';
  model?: string;
  // For a locally blocked submission these identify the top-level page where
  // the user attempted to send. status_code=403 is the local enforcement
  // result; it does not claim that a provider request reached the network.
  host?: string;
  path?: string;
  status_code?: number;
  version?: string;
  policy_version?: string;
  bundle_version?: string;
  application_policy_version?: string;
  application_id?: string;
  application_intent?: 'inherit' | 'allow' | 'block';
  application_disposition?: 'allow' | 'block' | 'monitor';
  application_reason?: string;
  rule_outcomes?: RuleOutcome[];
  evidence_proof?: EvidenceProof;
}

export interface DetectionVerdict {
  action: 'allow' | 'block';
  matched_rules: string[];
  redactions: Redaction[];
  rule_outcomes?: RuleOutcome[];
  application_decision?: ApplicationDecision;
  policy_version?: string;
  bundle_version?: string;
}

export interface Redaction {
  start: number;
  end: number;
  rule_id: string;
}

export interface Rule {
  id: string;
  pattern: string;   // RE2-compatible regex
  severity: string;
  action: 'block' | 'flag';
  description?: string;
}

export interface ComboRule {
  id: string;
  all: string[];
  severity: string;
  action: 'block' | 'flag';
}

// Message types between content scripts and service worker.
export type MessageType = 'CHECK_VERDICT' | 'GET_APPLICATION_DECISION' | 'REPORT_DISCOVERY' | 'REPORT_APPLICATION_DECISION' | 'REPORT_BLOCK' | 'REPORT_FLAG' | 'REPORT_USAGE' | 'GET_STATUS' | 'ACTIVATE_ENROLLMENT' | 'SYNC_BUNDLE' | 'QA_TELEMETRY_BARRIER' | 'UNENROLL';

export interface CheckVerdictRequest {
  type: 'CHECK_VERDICT';
  text: string;
  domain: string;
}

export interface CheckVerdictResponse {
  verdict: DetectionVerdict;
}

export interface GetApplicationDecisionRequest {
  type: 'GET_APPLICATION_DECISION';
  domain: string;
}

export interface GetApplicationDecisionResponse {
  decision: ApplicationDecision;
  policy_version: string;
  bundle_version: string;
  // Enrolled tenant's display name ("Meridian Bank"), for the block overlay.
  tenant_display_name?: string;
}

export interface ReportApplicationDecisionRequest {
  type: 'REPORT_APPLICATION_DECISION';
  domain: string;
  decision: ApplicationDecision;
  // Client-minted reference ID for a blocked navigation, recorded on the event
  // so IT can look it up in the activity log.
  reference_id?: string;
}

export interface ReportDiscoveryRequest {
  type: 'REPORT_DISCOVERY';
  domain: string;
  account_type: 'corporate' | 'personal' | 'unknown';
}

export interface ReportBlockRequest {
  type: 'REPORT_BLOCK';
  domain: string;
  rule_ids: string[];
  rule_outcomes?: RuleOutcome[];
  // Client-minted reference ID shown to the user, recorded on the event so IT
  // can look it up in the activity log.
  reference_id?: string;
}

export interface ReportFlagRequest {
  type: 'REPORT_FLAG';
  domain: string;
  rule_ids: string[];
  rule_outcomes?: RuleOutcome[];
}

export interface ReportUsageRequest {
  type: 'REPORT_USAGE';
  domain: string;
  url: string;
  model: string;
  user_prompt: string;
  ai_response: string;
  input_tokens: number;
  output_tokens: number;
  status_code: number;
  duration_ms: number;
  streaming: boolean;
  capture_protocol?: string;
  capture_request_status?: 'parsed' | 'missing';
  capture_response_status?: 'parsed' | 'missing' | 'http_error';
}

export interface GetStatusRequest {
  type: 'GET_STATUS';
}

export interface GetStatusResponse {
  enrolled: boolean;
  enforcement_ready: boolean;
  last_sync: string | null;
  version: string;
  policy_version: string;
  published_policy_version: string;
  missing_application_origins: string[];
}

export interface SyncBundleRequest {
  type: 'SYNC_BUNDLE';
}

export interface SyncBundleResponse {
  ok: boolean;
  error?: string;
}

export interface QATelemetryBarrierRequest {
  type: 'QA_TELEMETRY_BARRIER';
}

export interface QATelemetryBarrierResponse {
  ok: boolean;
  pending_usage_posts: number;
  queued_sensor_events: number;
  sensor_flushes: number;
  error?: string;
}

export interface ActivateEnrollmentRequest {
  type: 'ACTIVATE_ENROLLMENT';
  app_id: string;
  gateway_url: string;
  access_token: string;
  refresh_token: string;
  tenant_id: string;
  username: string;
  hostname: string;
  gateway_permission_origin: string;
  newly_granted_application_origins: string[];
}

export interface ActivateEnrollmentResponse extends SyncBundleResponse {
  enrollment_saved: boolean;
  identity_changed: boolean;
  protection_active?: boolean;
}

export interface UnenrollRequest {
  type: 'UNENROLL';
}

export type SensorMessage =
  | CheckVerdictRequest
  | GetApplicationDecisionRequest
  | ReportDiscoveryRequest
  | ReportApplicationDecisionRequest
  | ReportBlockRequest
  | ReportFlagRequest
  | ReportUsageRequest
  | GetStatusRequest
  | ActivateEnrollmentRequest
  | SyncBundleRequest
  | QATelemetryBarrierRequest
  | UnenrollRequest;
