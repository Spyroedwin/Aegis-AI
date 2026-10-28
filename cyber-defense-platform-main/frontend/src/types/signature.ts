// src/types/signature.ts
import type { ApiId } from "./auth";

export type SignatureStatus = "pending" | "approved" | "rejected" | "active";

export interface Signature {
  id: ApiId;
  rule: string; // raw Suricata rule text
  status: SignatureStatus;
  generated_from: string; // Cuckoo sandbox report ID
  created_at: string; // ISO 8601
}

export interface SignatureListResponse {
  data: Signature[];
}
