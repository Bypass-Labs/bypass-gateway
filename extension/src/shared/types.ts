// types.ts — shared type definitions for WCF Sensor.

export interface SensorBundle {
  version: string;
  rules: string;        // base64-encoded YAML
  roles: SensorRole[];
  adapters: { ai_domains: string[] };
  normalizer: { lowercase: boolean };
  signature: string;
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
}

export interface DetectionVerdict {
  action: 'allow' | 'block';
  matched_rules: string[];
  redactions: Redaction[];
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

// Message types between content scripts and service worker.
export type MessageType = 'CHECK_VERDICT' | 'REPORT_DISCOVERY' | 'REPORT_BLOCK' | 'REPORT_USAGE' | 'GET_STATUS';

export interface CheckVerdictRequest {
  type: 'CHECK_VERDICT';
  text: string;
  domain: string;
}

export interface CheckVerdictResponse {
  verdict: DetectionVerdict;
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
}

export interface GetStatusRequest {
  type: 'GET_STATUS';
}

export interface GetStatusResponse {
  enrolled: boolean;
  last_sync: string | null;
  version: string;
}

export type SensorMessage =
  | CheckVerdictRequest
  | ReportDiscoveryRequest
  | ReportBlockRequest
  | ReportUsageRequest
  | GetStatusRequest;
