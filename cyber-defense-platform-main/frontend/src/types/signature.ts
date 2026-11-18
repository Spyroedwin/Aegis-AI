// src/types/signature.ts
import type { ApiId } from "./auth";

// pending -> (validated) -> approve -> canary -> active | rolled_back ; rejected ; validation_failed
// "approved" is kept only for mock data / older backends.
export type SignatureStatus =
  | "pending"
  | "validation_failed"
  | "canary"
  | "active"
  | "rolled_back"
  | "rejected"
  | "approved";

export interface Signature {
  id: ApiId;
  rule: string; // raw Suricata rule text
  status: SignatureStatus;
  generated_from: string; // origin tag, e.g. "template:brute_force:22" or "evidence:incident_12"
  created_at: string; // ISO 8601
  sid?: number;
  version?: number;
  origin?: "evidence" | "llm" | "template";
  incident_id?: number | null;
  validated?: boolean;
  validation_failures?: string[];
  approved_by?: string | null;
  deployed_at?: string | null;
  rolled_back_at?: string | null;
  status_reason?: string | null;
}

export interface SignatureListResponse {
  data: Signature[];
}

export interface EngineCheck {
  name: string;
  ok: boolean;
  detail?: unknown;
  fix?: string | null;
}

export interface EngineStatus {
  ready: boolean;
  prefix: string | null;
  checks: EngineCheck[];
  rules_file?: { path: string; exists: boolean; rules_in_file: number };
  engine_counts?: { loaded: number; failed: number } | null;
}
