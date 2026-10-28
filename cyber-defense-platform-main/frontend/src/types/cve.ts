// src/types/cve.ts
import type { ApiId } from "./auth";

export type CVESeverity = "critical" | "high" | "medium" | "low";

export interface CVE {
  id?: ApiId;
  cve_id: string;
  severity: CVESeverity;
  component: string;
  current_version: string;
  fix_version: string;
  patchable: boolean;
  created_at?: string;
}

export interface CVEListResponse {
  data: CVE[];
}
