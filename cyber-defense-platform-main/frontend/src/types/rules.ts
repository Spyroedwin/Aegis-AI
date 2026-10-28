// src/types/rules.ts
import type { ApiId } from "./auth";

export type RuleTriggerType =
  | "dos"
  | "brute_force"
  | "port_scan"
  | "c2"
  | "malware"
  | "insider"
  | "honeypot"
  | "anomaly";

export type RuleAction =
  | "block_ip"
  | "honeypot_redirect"
  | "counter_scan"
  | "alert_only";

export interface Rule {
  id: ApiId;
  name: string;
  trigger_type: RuleTriggerType;
  action: RuleAction;
  enabled: boolean;
  require_hitl: boolean;
  auto_generated: boolean;
  created_at?: string;
}

export interface RuleListResponse {
  data: Rule[];
}
