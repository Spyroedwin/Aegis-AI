// src/api/cves.ts
import type { CVEListResponse } from "../types/cve";
import { authHeaders, BASE_URL } from "./apiClient";

function extractError(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null) {
    const d = data as Record<string, unknown>;
    return String(d.detail ?? d.message ?? `Request failed (${status})`);
  }
  return `Request failed (${status})`;
}

export interface CVEsQuery {
  severity?: "critical" | "high" | "medium" | "low";
  patchable?: boolean;
}

export async function getCVEs(query: CVEsQuery = {}): Promise<CVEListResponse> {
  const params = new URLSearchParams();
  if (query.severity) params.set("severity", query.severity);
  if (query.patchable !== undefined)
    params.set("patchable", String(query.patchable));

  const res = await fetch(`${BASE_URL}/cves?${params}`, {
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data as CVEListResponse;
}

export async function patchCVE(
  cveId: string,
): Promise<{
  status: "patching" | "done" | "failed";
  cve_id: string;
  message?: string;
  manual_command?: string;
  restart_required?: boolean;
}> {
  const res = await fetch(`${BASE_URL}/cves/${cveId}/patch`, {
    method: "POST",
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}
