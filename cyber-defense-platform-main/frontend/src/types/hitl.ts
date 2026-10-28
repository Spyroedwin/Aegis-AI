// src/types/hitl.ts

import type { ApiId } from "./auth";

// FIX 3: Updated to match actual backend actions from rl_agent.py + decision_engine.py
// Backend sends: block_ip, rate_limit, isolate_host, alert_admin, none
// Legacy mock actions retained so mock data still renders safely.
export type HitlAction =
  | "block_ip"       // backend: rl_agent + RESPONSE_MAP
  | "rate_limit"     // backend: dos response
  | "isolate_host"   // backend: c2/malware response
  | "alert_admin"    // backend: insider/anomaly/unknown response
  | "none"           // backend: normal/no-action
  | "counter_scan"   // legacy mock — kept for mock mode compatibility
  | "redirect_honeypot" // legacy mock
  | "fingerprint"    // legacy mock
  | "recon";         // legacy mock

export interface HitlQueueItem {
  id: ApiId;
  action: HitlAction;
  target: string; // IP or hostname
  risk_score: number; // 0.0 – 1.0
  triggered_by: string; // alert ID that triggered this (stringified int for now)
  expires_at: string; // ISO 8601 — auto-expires after 30 min
  status: string;
}

export interface HitlQueueResponse {
  data: HitlQueueItem[];
}

// POST /hitl/:id/approve
// Backend resolves approved_by from the JWT — we just send an optional note.
export interface HitlApproveRequest {
  note?: string;
}

// POST /hitl/:id/deny
export interface HitlDenyRequest {
  reason: string; // required for audit log
}
