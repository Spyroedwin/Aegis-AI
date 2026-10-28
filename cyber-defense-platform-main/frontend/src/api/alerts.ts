// src/api/alerts.ts
import type {
  AlertListResponse,
  AlertSeverity,
  AlertType,
} from "../types/alert";
import { authHeaders, BASE_URL } from "./apiClient";

export interface AlertsQuery {
  page?: number;
  limit?: number;
  severity?: AlertSeverity;
  type?: AlertType;
  from?: string; // ISO 8601
  to?: string;
}

export async function getAlerts(
  query: AlertsQuery = {},
): Promise<AlertListResponse> {
  const params = new URLSearchParams();
  if (query.page) params.set("page", String(query.page));
  if (query.limit) params.set("limit", String(query.limit));
  if (query.severity) params.set("severity", query.severity);
  if (query.type) params.set("type", query.type);
  if (query.from) params.set("from", query.from);
  if (query.to) params.set("to", query.to);

  const res = await fetch(`${BASE_URL}/alerts?${params}`, {
    headers: authHeaders(),
  });

  const data = await res.json();
  if (!res.ok)
    // FastAPI returns { detail: "..." }, not { message: "..." }
    throw new Error(
      String(
        (data as Record<string, unknown>).detail ??
          (data as Record<string, unknown>).message ??
          `Failed to fetch alerts (${res.status})`,
      ),
    );
  return data as AlertListResponse;
}
