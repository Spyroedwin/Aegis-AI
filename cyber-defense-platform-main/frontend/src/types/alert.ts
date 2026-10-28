// src/types/alert.ts
//
// AlertType values MUST match the backend ML model's label encoder classes exactly.
// Source of truth: app/ml/models/label_encoders.pkl → enc['type'].classes_
//   ['brute_force', 'c2', 'dos', 'insider', 'malware', 'normal', 'port_scan']
//
// Additional types emitted by the decision engine / WebSocket (not from ML):
//   'honeypot'    — OpenCanary hit, routed via decision engine
//   'anomaly'     — Isolation Forest flagged, no XGBoost class
//   'hitl_pending'— synthetic WS event type, never stored in DB

import type { ApiId } from "./auth";

export type AlertSeverity = "critical" | "high" | "medium" | "low";

// ML model classes (from label_encoders.pkl)
export type MLAlertType =
  | "brute_force"
  | "c2"
  | "dos"
  | "insider"
  | "malware"
  | "normal"
  | "port_scan";

// Full set including engine-generated types
export type AlertType = MLAlertType | "honeypot" | "anomaly" | "hitl_pending";

export interface Alert {
  id: ApiId;
  timestamp: string; // ISO 8601 UTC
  severity: AlertSeverity;
  type: AlertType;
  src_ip: string;
  dst_ip: string;
  src_port?: number;
  dst_port?: number;
  confidence: number; // 0.0 – 1.0
  description?: string;
  rule_triggered?: string; // Suricata rule ID
  mitre_tactic?: string; // e.g. "TA0001"
  is_resolved?: boolean;
  created_at?: string; // ISO 8601 — backend alias for timestamp
}

export interface AlertListResponse {
  data: Alert[];
  total: number;
  page: number;
  pages: number;
}
