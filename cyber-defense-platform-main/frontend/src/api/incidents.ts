// src/api/incidents.ts
import type { IncidentListResponse, IncidentStatus } from "../types/incident";
import type { ApiId } from "../types/auth";
import { authHeaders, BASE_URL } from "./apiClient";

// FastAPI returns { detail: "..." } on errors, not { message: "..." }
function extractError(data: unknown, status: number): string {
  if (typeof data === "object" && data !== null) {
    const d = data as Record<string, unknown>;
    return String(d.detail ?? d.message ?? `Request failed (${status})`);
  }
  return `Request failed (${status})`;
}

export interface IncidentsQuery {
  page?: number;
  limit?: number;
  status?: IncidentStatus;
}

export async function getIncidents(
  query: IncidentsQuery = {},
): Promise<IncidentListResponse> {
  const params = new URLSearchParams();
  if (query.page) params.set("page", String(query.page));
  if (query.limit) params.set("limit", String(query.limit));
  if (query.status) params.set("status", query.status);

  const res = await fetch(`${BASE_URL}/incidents?${params}`, {
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data as IncidentListResponse;
}

export async function getIncident(id: ApiId) {
  const res = await fetch(`${BASE_URL}/incidents/${id}`, {
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}

export async function getIncidentChain(id: ApiId) {
  const res = await fetch(`${BASE_URL}/incidents/${id}/chain`, {
    headers: authHeaders(),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(extractError(data, res.status));
  return data;
}

export async function exportIncident(
  id: ApiId,
  format: "pcap" | "json" | "pdf",
) {
  const res = await fetch(
    `${BASE_URL}/incidents/${id}/export?format=${format}`,
    { headers: authHeaders() },
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(extractError(err, res.status));
  }
  return res.blob();
}
