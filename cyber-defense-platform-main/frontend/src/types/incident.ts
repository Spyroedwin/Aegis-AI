// src/types/incident.ts

import type { ApiId } from "./auth";

export type IncidentStatus = "open" | "investigating" | "resolved";
export type IncidentSeverity = "critical" | "high" | "medium" | "low";

export interface Incident {
  id: ApiId;
  title: string;
  status: IncidentStatus;
  severity: IncidentSeverity;
  alert_ids: ApiId[]; // linked alert IDs (ints for now, UUIDs later)
  created_at: string; // ISO 8601 UTC
}

export interface IncidentListResponse {
  data: Incident[];
  total: number;
  page: number;
  pages: number;
}
